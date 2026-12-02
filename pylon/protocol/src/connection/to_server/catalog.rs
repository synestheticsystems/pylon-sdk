//! What a server tells a station of printers and their stock.

use koinon_commons::mime_type::MimeTypes;
use serde::{Deserialize, Serialize};

use crate::{EnvelopeRefused, InEnvelope, StockSide};

/// The answer to [`crate::RequestToServer::GetCatalog`]: the stock a person can pick for a
/// printer, and how to tell from a printer's driver which formats of document it takes as it
/// stands. A server keeps both so that it can add a stock or recognise a new printer without
/// any station being updated. Under version 2 each stock and each fingerprint is the Commons'
/// component of its kind, in the registry's order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Catalog {
    /// The stock the server offers, from which a person picks what a printer is loaded with.
    pub media: Vec<StockChoice>,
    /// How to recognise a printer by its driver, in the server's order: the first whose
    /// `driver_text` the name of a printer's driver contains decides, compared by their letters
    /// and digits alone, without regard to case, with the text beginning and ending where a word
    /// of the name does, as the model's `names_driver` compares them.
    pub fingerprints: Vec<Fingerprint>,
}

/// The catalog under version 2, read from the bytes of its frame.
impl InEnvelope for Catalog {
    fn envelope_with_id(&self, id: ankurah_commons::property::Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        use ankurah_commons::envelope::EntityRows;
        use koinon_commons::catalog::{Catalog as Shared, PrinterFingerprint};
        let mut rows = EntityRows::builder();
        for stock in &self.media {
            rows.push(Some(ankurah::EntityId::random()), crate::connection::rows::media(&stock.name, stock.width_mm, stock.height_mm)?)
                .map_err(crate::connection::envelope::malformed)?;
        }
        for fingerprint in &self.fingerprints {
            rows.push(
                Some(ankurah::EntityId::random()),
                PrinterFingerprint { driver: fingerprint.driver_text.clone(), document_formats: fingerprint.document_formats.clone() },
            )
            .map_err(crate::connection::envelope::malformed)?;
        }
        crate::connection::envelope::answer(id, Shared { entries: rows.build() })
    }
    fn read(received: &[u8]) -> Result<Self, EnvelopeRefused> {
        use koinon_commons::{
            catalog::{Catalog as Shared, PrinterFingerprint},
            devices::Media,
        };
        let catalog: Shared = crate::connection::envelope::read_answer(received)?;
        let rows = catalog.read(&ankurah_commons::envelope::Limits::default()).map_err(crate::connection::envelope::malformed)?;
        let mut answer = Self { media: vec![], fingerprints: vec![] };
        for row in rows.iter() {
            let (media, fingerprint) = row.get::<(Option<Media>, Option<PrinterFingerprint>)>()?;
            if let Some(media) = media {
                let stock = crate::connection::rows::stock(media)?;
                answer.media.push(StockChoice { name: stock.name, width_mm: stock.width_mm, height_mm: stock.height_mm });
            }
            if let Some(fingerprint) = fingerprint {
                answer.fingerprints.push(Fingerprint { driver_text: fingerprint.driver, document_formats: fingerprint.document_formats });
            }
        }
        Ok(answer)
    }
}

/// A stock the server offers. A person's pick is copied whole into the `Media` on the
/// printer's entity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StockChoice {
    /// What people call the stock, such as "4x6".
    pub name: String,
    pub width_mm: StockSide,
    /// None for continuous stock, which has no fixed length.
    pub height_mm: Option<StockSide>,
}

/// That a printer whose driver's name contains `driver_text` takes documents in these formats
/// as it stands, sent to it untouched: its own languages, such as `application/x-zpl2` for
/// ZPL II. A station adds them to the printer's `document_formats` when its print system takes
/// raw bytes (`application/vnd.cups-raw`), since that is how they reach the printer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprint {
    /// What the driver's name contains, such as "LP 2844" or "ZPL".
    pub driver_text: String,
    /// The formats, as MIME types, in the order the server prefers them.
    pub document_formats: MimeTypes,
}

#[cfg(test)]
mod tests {
    use super::*;
    use koinon_commons::mime_type::MimeType;
    use serde_json::{json, Value};

    fn catalog_json() -> Value {
        json!({
            "media": [
                { "name": "4x6", "width_mm": 101.6, "height_mm": 152.4 },
                { "name": "80mm Continuous", "width_mm": 80.0, "height_mm": null },
            ],
            "fingerprints": [{ "driver_text": "TLP 2824 Plus", "document_formats": ["application/x-zpl2", "application/x-epl2"] }],
        })
    }

    #[test]
    fn a_catalog_has_this_json_shape() {
        let millimeters = |side| StockSide::from_millimeters(side).unwrap();
        let formats = ["application/x-zpl2", "application/x-epl2"].map(|format| MimeType::new(format).unwrap());
        let catalog = Catalog {
            media: vec![
                StockChoice { name: "4x6".into(), width_mm: millimeters(101.6), height_mm: Some(millimeters(152.4)) },
                StockChoice { name: "80mm Continuous".into(), width_mm: millimeters(80.0), height_mm: None },
            ],
            fingerprints: vec![Fingerprint {
                driver_text: "TLP 2824 Plus".into(),
                document_formats: MimeTypes::new(formats.to_vec()).unwrap(),
            }],
        };
        assert_eq!(serde_json::to_value(&catalog).unwrap(), catalog_json());
        assert_eq!(serde_json::from_value::<Catalog>(catalog_json()).unwrap(), catalog);
    }

    #[test]
    fn a_catalog_with_a_side_that_measures_nothing_or_a_list_that_is_no_mime_types_does_not_read() {
        let changes: [(&str, &str, Value); 5] = [
            ("media", "width_mm", json!(0.0)),
            ("media", "height_mm", json!(-152.4)),
            ("fingerprints", "document_formats", json!([])),
            ("fingerprints", "document_formats", json!(["ZPL"])),
            ("fingerprints", "document_formats", json!(["application/x-zpl2", "application/x-zpl2"])),
        ];
        for (list, field, value) in changes {
            let mut catalog = catalog_json();
            catalog[list][0][field] = value;
            assert!(serde_json::from_value::<Catalog>(catalog.clone()).is_err(), "{catalog}");
        }
    }
}
