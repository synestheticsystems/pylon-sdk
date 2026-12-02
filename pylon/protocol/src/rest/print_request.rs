use std::num::NonZeroU32;

use koinon_commons::mime_type::MimeType;
use serde::{Deserialize, Serialize};

use crate::json_forms::base64_bytes;

/// A request to print a document on a printer, at [`super::PRINT_PATH`], answered with the
/// job's [`crate::JobReport`]. A request that carries a field it does not define does not
/// read, so that the server never ignores part of what it was asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrintRequest {
    /// The printer's id, as a [`super::ListedDevice`] gives it.
    pub device: String,
    /// The asker's id for the job. One id names one job within the placement of the
    /// credential that sends it, however often the request is repeated: a repeat of a job
    /// already sent prints nothing a second time, and is answered with the job's report.
    pub job_id: String,
    /// What the asker calls the job, by which a person recognises it in a list.
    pub name: String,
    /// Who asked for the job, in the caller's own terms, such as a user of the caller's own
    /// system. Passed on to the station with the job, and never checked.
    pub asked_by: Option<String>,
    /// The document's MIME type, one of the printer's `document_formats`, such as
    /// `application/x-zpl2` for a label in the printer's own language, which reaches it
    /// untouched, or `application/pdf`. A format they do not list is refused as
    /// `unsupported`.
    pub document_format: MimeType,
    pub copies: NonZeroU32,
    /// As standard base64 text, with padding.
    #[serde(with = "base64_bytes")]
    pub document: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn request() -> PrintRequest {
        PrintRequest {
            device: "lZ0qJm3vXcT8sR2bW6nK9eY4fH1uA7pD5gI0oL3kM8w".into(),
            job_id: "order-42-label".into(),
            name: "label 42".into(),
            asked_by: None,
            document_format: MimeType::new("application/pdf").unwrap(),
            copies: NonZeroU32::new(1).unwrap(),
            document: b"%PDF-1.7".to_vec(),
        }
    }

    fn request_json() -> Value {
        json!({
            "device": "lZ0qJm3vXcT8sR2bW6nK9eY4fH1uA7pD5gI0oL3kM8w",
            "job_id": "order-42-label",
            "name": "label 42",
            "asked_by": null,
            "document_format": "application/pdf",
            "copies": 1,
            "document": "JVBERi0xLjc=",
        })
    }

    #[test]
    fn a_print_request_has_this_json_shape() {
        assert_eq!(serde_json::to_value(request()).unwrap(), request_json());
        assert_eq!(serde_json::from_value::<PrintRequest>(request_json()).unwrap(), request());
    }

    #[test]
    fn a_caller_may_leave_out_who_asked() {
        let mut body = request_json();
        body.as_object_mut().unwrap().remove("asked_by");
        assert_eq!(serde_json::from_value::<PrintRequest>(body).unwrap(), request());
    }

    #[test]
    fn a_request_that_breaks_a_rule_or_carries_a_field_it_does_not_define_does_not_read() {
        let changes = [
            ("copies", json!(0)),
            ("document_format", json!("pdf")),
            ("document_format", json!("Application/PDF")),
            ("document", json!("JVBERi0xLjc")),
            ("document", json!("not base64!")),
            ("priority", json!("high")),
        ];
        for (field, value) in changes {
            let mut body = request_json();
            body[field] = value;
            assert!(serde_json::from_value::<PrintRequest>(body.clone()).is_err(), "{body}");
        }
    }
}
