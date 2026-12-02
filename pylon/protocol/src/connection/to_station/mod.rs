//! What a server asks a station, and what each request is answered with.

mod job_report;
mod weight;

pub use job_report::{JobFailure, JobReport};
pub use weight::{NotAWeight, Weight, WeightStatus, WeightUnit};

use std::num::NonZeroU32;

use koinon_commons::mime_type::MimeType;
use serde::{Deserialize, Serialize};

use crate::json_forms::base64_bytes;

/// A request a server sends a station, down the connection the station dialled, in a frame of
/// at most [`crate::MAX_REQUEST_TO_STATION_LEN`]. A request that carries a field it does not
/// define does not read, so that the station never ignores part of what it was asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum RequestToStation {
    /// Prints a document on one of the station's printers. Answered with the job's
    /// [`JobReport`].
    ///
    /// The station records the job in its journal before it hands it to the printer. A
    /// repeat of a job it already sent prints nothing a second time: the station answers it
    /// with the job's report. A repeat of a job whose latest attempt failed is tried once
    /// more, unless Pylon 0.1.0 recorded that failure of an attempt that may have printed:
    /// that repeat is answered with the failure as it stands, and prints nothing, and a caller
    /// that wants the document printed sends it under a new job id. A request under the job's
    /// id that asks for something else, another device, document format, number of copies or
    /// document, is refused as a bad request.
    Print {
        /// The server's id for the job: the id of the server's own record of it, as text.
        /// With the server it came from, it names one job in the station's journal, however
        /// often the server sends it.
        job: String,
        /// The id of the printer's `Device` record, in the base64 text Ankurah writes an
        /// entity's id in.
        device: String,
        /// What the caller called the job, by which a person recognises it in a list.
        name: String,
        /// Who asked for the job, in the caller's own terms, passed on as the caller gave it
        /// and never checked.
        asked_by: Option<String>,
        /// The document's MIME type, which the printer's `document_formats` must list: the
        /// station refuses any other as `unsupported`. A document in raw bytes
        /// (`application/vnd.cups-raw`) or in a printer's own language, such as
        /// `application/x-zpl2`, reaches the printer untouched; one in another format, such as
        /// `application/pdf`, goes to the print system as that format.
        document_format: MimeType,
        copies: NonZeroU32,
        /// As base64 text in JSON.
        #[serde(with = "base64_bytes")]
        document: Vec<u8>,
    },
    /// Reads one of the station's scales. Answered with a [`Weight`].
    Weigh {
        /// The id of the scale's `Device` record, as for a print.
        device: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{read_frame, write_frame, MAX_REQUEST_TO_STATION_LEN};
    use serde_json::{json, Value};

    fn print() -> RequestToStation {
        RequestToStation::Print {
            job: "Vb3P0kq1nXuYk0fJ8m2cQe9Zs4tH6aLwR7dN5yG1xUo".into(),
            device: "lZ0qJm3vXcT8sR2bW6nK9eY4fH1uA7pD5gI0oL3kM8w".into(),
            name: "label 42".into(),
            asked_by: Some("packer-7".into()),
            document_format: MimeType::new("application/x-zpl2").unwrap(),
            copies: NonZeroU32::new(2).unwrap(),
            document: b"^XA^XZ".to_vec(),
        }
    }

    /// The JSON of [`print`], to change one field of at a time.
    fn print_json() -> Value {
        json!({
            "op": "print",
            "job": "Vb3P0kq1nXuYk0fJ8m2cQe9Zs4tH6aLwR7dN5yG1xUo",
            "device": "lZ0qJm3vXcT8sR2bW6nK9eY4fH1uA7pD5gI0oL3kM8w",
            "name": "label 42",
            "asked_by": "packer-7",
            "document_format": "application/x-zpl2",
            "copies": 2,
            "document": "XlhBXlha",
        })
    }

    #[test]
    fn a_print_has_this_json_shape_with_its_document_in_base64() {
        assert_eq!(serde_json::to_value(print()).unwrap(), print_json());
        assert_eq!(serde_json::from_value::<RequestToStation>(print_json()).unwrap(), print());
    }

    #[test]
    fn a_weigh_has_this_json_shape() {
        let weigh = RequestToStation::Weigh { device: "pT4cN8xW1qZ6vB3mK0sJ5hF9yR2uE7gA4dL1oI6kM3n".into() };
        let value = json!({ "op": "weigh", "device": "pT4cN8xW1qZ6vB3mK0sJ5hF9yR2uE7gA4dL1oI6kM3n" });
        assert_eq!(serde_json::to_value(&weigh).unwrap(), value);
        assert_eq!(serde_json::from_value::<RequestToStation>(value).unwrap(), weigh);
    }

    #[test]
    fn a_print_of_no_copies_a_format_that_is_no_mime_type_or_a_document_not_in_base64_does_not_read() {
        let changes = [
            ("copies", json!(0)),
            ("document_format", json!("raw")),
            ("document_format", json!("Application/PDF")),
            ("document", json!("^XA^XZ")),
        ];
        for (field, value) in changes {
            let mut request = print_json();
            request[field] = value;
            assert!(serde_json::from_value::<RequestToStation>(request.clone()).is_err(), "{request}");
        }
    }

    #[test]
    fn a_request_with_a_field_it_does_not_define_does_not_read() {
        let mut print = print_json();
        print["extra"] = json!(1);
        for mut request in [json!({ "op": "weigh", "device": "d", "extra": 1 }), print] {
            assert!(serde_json::from_value::<RequestToStation>(request.clone()).is_err(), "{request}");
            request.as_object_mut().unwrap().remove("extra");
            assert!(serde_json::from_value::<RequestToStation>(request.clone()).is_ok(), "{request}");
        }
    }

    #[tokio::test]
    async fn a_print_crosses_a_frame_with_every_byte_of_its_document() {
        let RequestToStation::Print { job, device, name, asked_by, document_format, copies, .. } = print() else { unreachable!() };
        let print = RequestToStation::Print { job, device, name, asked_by, document_format, copies, document: (0..=255).collect() };
        let mut wire = Vec::new();
        write_frame(&mut wire, &print, MAX_REQUEST_TO_STATION_LEN).await.unwrap();

        let read: RequestToStation = read_frame(&mut wire.as_slice(), MAX_REQUEST_TO_STATION_LEN).await.unwrap();

        assert_eq!(read, print);
    }
}
