use koinon_commons::mime_type::MimeTypes;
use serde::{Deserialize, Serialize};

use crate::{authority::ApplicationKey, StockSide};

/// What a credential reaches, at [`super::SCOPES_PATH`]: for a person, every scope they are a
/// member of; for a caller's key, the scope of its placement. Each scope comes with its
/// sub-scopes and the stations that serve them, with their devices. Every id is the id of a
/// record, in the base64 text Ankurah writes an entity's id in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScopeListing {
    pub scopes: Vec<ListedScope>,
}

/// A scope the credential reaches.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ListedScope {
    pub id: String,
    pub name: String,
    /// Whether the credential reaches the scope as a whole, and so every one of its
    /// sub-scopes. A person or a key placed in sub-scopes alone reaches those, and the scope
    /// lists only them and the stations that serve them.
    pub whole_scope: bool,
    pub sub_scopes: Vec<ListedSubScope>,
    pub stations: Vec<ListedStation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedSubScope {
    pub id: String,
    pub name: String,
}

/// A station that serves the scope, with the devices it offers. A registry lists a station once in
/// each scope the credential reaches, however many of its applications the station shares with.
///
/// A registry of Pylon 0.1.0 lists neither the station's key nor its applications, and its
/// listing reads as one with both left out, so that a client of this version reads it whole: it
/// shows the station and its devices, takes jobs for them through the registry, and offers
/// nothing that needs the key, such as dialing it on
/// the direct path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ListedStation {
    pub id: String,
    /// The station's key, in the text [`crate::public_key_text`] writes: what a party dials on the direct path. None from a
    /// registry of Pylon 0.1.0, which does not list it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub name: String,
    /// Whether the station is connected to the server now. The server passes a job only to
    /// a station that is.
    pub connected: bool,
    /// The applications of this registry the station shares its devices with that the credential
    /// may see, by their keys: those whose callers' jobs it takes,
    /// each listed once. None from a registry that hosts no application, as Pylon 0.1.0's does,
    /// which passes the jobs of its callers on as its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shares_with: Option<Vec<ApplicationKey>>,
    pub devices: Vec<ListedDevice>,
}

/// A printer or a scale that a station offers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ListedDevice {
    /// The id a caller names the device by in a print or a weigh.
    pub id: String,
    pub name: String,
    pub kind: DeviceKind,
    /// The name of a printer's driver, as the station's print system gives it. None for a
    /// scale.
    pub driver: Option<String>,
    /// The formats of document a printer takes, as MIME types: its `document_formats`, which
    /// a caller chooses what to send by. A print in a format they do not list is refused as
    /// `unsupported`. None for a scale.
    pub document_formats: Option<MimeTypes>,
    /// What a person last said the printer is loaded with. None until someone has, and for
    /// a scale.
    pub media: Option<LoadedStock>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Printer,
    Scale,
}

/// The stock loaded in a printer, as a person last said: the `Media` on the printer's
/// entity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadedStock {
    /// What people call the stock, such as "4x6".
    pub name: String,
    pub width_mm: StockSide,
    /// None for continuous stock, which has no fixed length.
    pub height_mm: Option<StockSide>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::examples;
    use koinon_commons::mime_type::MimeType;
    use serde_json::{json, Value};

    fn listing() -> ScopeListing {
        let millimeters = |side| StockSide::from_millimeters(side).unwrap();
        let formats = ["application/pdf", "application/vnd.cups-raw", "application/x-zpl2"].map(|format| MimeType::new(format).unwrap());
        ScopeListing {
            scopes: vec![ListedScope {
                id: "c2NvcGUtYWNtZS0wMDAwMDAwMDAwMDAwMDAwMDAwMDA".into(),
                name: "Acme".into(),
                whole_scope: true,
                sub_scopes: vec![ListedSubScope { id: "c3ViLXNjb3BlLWVhc3QtMDAwMDAwMDAwMDAwMDAwMDA".into(), name: "East".into() }],
                stations: vec![ListedStation {
                    id: "c3RhdGlvbi1wYWNrLTMtMDAwMDAwMDAwMDAwMDAwMDA".into(),
                    key: Some(examples::station().to_string()),
                    name: "Pack bench 3".into(),
                    connected: true,
                    shares_with: Some(vec![examples::application()]),
                    devices: vec![
                        ListedDevice {
                            id: "ZGV2aWNlLWxhYmVscy0zLTAwMDAwMDAwMDAwMDAwMDA".into(),
                            name: "Pack bench 3 labels".into(),
                            kind: DeviceKind::Printer,
                            driver: Some("Zebra ZPL Label Printer".into()),
                            document_formats: Some(MimeTypes::new(formats.to_vec()).unwrap()),
                            media: Some(LoadedStock {
                                name: "4x6".into(),
                                width_mm: millimeters(101.6),
                                height_mm: Some(millimeters(152.4)),
                            }),
                        },
                        ListedDevice {
                            id: "ZGV2aWNlLXNjYWxlLTMtMDAwMDAwMDAwMDAwMDAwMDA".into(),
                            name: "Pack bench 3 scale".into(),
                            kind: DeviceKind::Scale,
                            driver: None,
                            document_formats: None,
                            media: None,
                        },
                    ],
                }],
            }],
        }
    }

    fn listing_json() -> Value {
        json!({ "scopes": [{
            "id": "c2NvcGUtYWNtZS0wMDAwMDAwMDAwMDAwMDAwMDAwMDA",
            "name": "Acme",
            "whole_scope": true,
            "sub_scopes": [{ "id": "c3ViLXNjb3BlLWVhc3QtMDAwMDAwMDAwMDAwMDAwMDA", "name": "East" }],
            "stations": [{
                "id": "c3RhdGlvbi1wYWNrLTMtMDAwMDAwMDAwMDAwMDAwMDA",
                "key": examples::station().to_string(),
                "name": "Pack bench 3",
                "connected": true,
                "shares_with": [examples::application().text()],
                "devices": [
                    {
                        "id": "ZGV2aWNlLWxhYmVscy0zLTAwMDAwMDAwMDAwMDAwMDA",
                        "name": "Pack bench 3 labels",
                        "kind": "printer",
                        "driver": "Zebra ZPL Label Printer",
                        "document_formats": ["application/pdf", "application/vnd.cups-raw", "application/x-zpl2"],
                        "media": { "name": "4x6", "width_mm": 101.6, "height_mm": 152.4 },
                    },
                    {
                        "id": "ZGV2aWNlLXNjYWxlLTMtMDAwMDAwMDAwMDAwMDAwMDA",
                        "name": "Pack bench 3 scale",
                        "kind": "scale",
                        "driver": null,
                        "document_formats": null,
                        "media": null,
                    },
                ],
            }],
        }] })
    }

    #[test]
    fn a_scope_listing_has_this_json_shape() {
        assert_eq!(serde_json::to_value(listing()).unwrap(), listing_json());
        assert_eq!(serde_json::from_value::<ScopeListing>(listing_json()).unwrap(), listing());
    }

    #[test]
    fn a_listing_with_stock_whose_side_measures_nothing_or_formats_that_are_no_mime_types_does_not_read() {
        let changes: [(&str, Value); 4] = [
            ("/media/width_mm", json!(0.0)),
            ("/media/height_mm", json!(-152.4)),
            ("/document_formats", json!([])),
            ("/document_formats", json!(["pdf"])),
        ];
        for (field, value) in changes {
            let mut listing = listing_json();
            *listing.pointer_mut(&format!("/scopes/0/stations/0/devices/0{field}")).unwrap() = value;
            assert!(serde_json::from_value::<ScopeListing>(listing.clone()).is_err(), "{listing}");
        }
    }

    /// What a registry of Pylon 0.1.0 answered at the scope listing, as recorded from the released
    /// server (tag `pylon-v0.1.0`) for a station with one printer.
    const RELEASED: &str = include_str!("scope-listing-from-pylon-0.1.0.json");

    // A client must still read what released registries answer, though they list no station key
    // and no application, and keep the devices they do list.
    #[test]
    fn a_listing_from_a_registry_of_pylon_0_1_0_reads_with_no_key_and_no_applications() {
        let listing: ScopeListing = serde_json::from_str(RELEASED).unwrap();

        let station = &listing.scopes[0].stations[0];
        assert_eq!((station.name.as_str(), station.connected), ("Pack bench 3", true));
        assert_eq!((&station.key, &station.shares_with), (&None, &None));
        let printer = &station.devices[0];
        assert_eq!((printer.name.as_str(), printer.kind), ("Labels", DeviceKind::Printer));
        assert_eq!(printer.media.as_ref().map(|stock| stock.name.as_str()), Some("4x6"));
        assert_eq!(
            serde_json::to_value(&listing).unwrap(),
            serde_json::from_str::<Value>(RELEASED).unwrap(),
            "and writes it back as it was"
        );
    }

    #[test]
    fn every_device_kind_has_this_json_name() {
        for (kind, name) in [(DeviceKind::Printer, "printer"), (DeviceKind::Scale, "scale")] {
            assert_eq!(serde_json::to_value(kind).unwrap(), json!(name));
            assert_eq!(serde_json::from_value::<DeviceKind>(json!(name)).unwrap(), kind);
        }
    }
}
