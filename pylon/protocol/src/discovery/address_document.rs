use std::{collections::HashSet, fmt};

use serde::{
    de::{Error, IgnoredAny, MapAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};

use super::ApplicationPointer;
use crate::rest::WellKnown;

/// What an application's address serves at [`crate::rest::WELL_KNOWN_PATH`], the path a registry
/// serves its own document at: that document, when the registry serves at the address itself, or a
/// pointer to the registry. In JSON either one as it stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum AddressDocument {
    /// The registry serves at the address itself. The application is the one its document lists
    /// at this address.
    Registry(WellKnown),
    /// The address names its registry elsewhere, and the application's key.
    Pointer(ApplicationPointer),
}

impl AddressDocument {
    /// The member that marks a pointer: `registry`. It is reserved, so that no registry's document
    /// ever has a member of that name, in this version or a later one; a document that has it is a
    /// pointer, and is read as one alone.
    pub const POINTER_MEMBER: &'static str = "registry";

    /// Reads what an address served, as the bytes came: a document with a [`Self::POINTER_MEMBER`]
    /// is a pointer, which takes no member it does not define, and any other is a registry's
    /// document, which passes over the members it does not know, as Pylon 0.1.0's stations read
    /// it. So a document that fails to read says why, and one that mixes the two is refused,
    /// rather than read as one with the other's members dropped.
    ///
    /// A document that names any of its members twice is refused, as is one whose pointer, registry
    /// or application names a member of its own twice: JSON leaves open which of the two a reader
    /// takes, so a document that named two registries, or an application under two keys, could
    /// lead one reader to one and another reader to the other. The members are read from the bytes
    /// themselves, never from a value that has already kept one of each name.
    pub fn read(json: &[u8]) -> Result<AddressDocument, serde_json::Error> {
        let members: Members = serde_json::from_slice(json)?;
        if members.pointer {
            serde_json::from_slice(json).map(AddressDocument::Pointer)
        } else {
            serde_json::from_slice(json).map(AddressDocument::Registry)
        }
    }
}

/// What [`AddressDocument::read`] learns of a document before it reads it as either kind: whether
/// it has a [`AddressDocument::POINTER_MEMBER`], having refused it if it is no object or names a
/// member twice.
struct Members {
    pointer: bool,
}

impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(MembersVisitor)
    }
}

struct MembersVisitor;

impl<'de> Visitor<'de> for MembersVisitor {
    type Value = Members;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON object, each of whose members is named once")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members, A::Error> {
        let mut named = HashSet::new();
        while let Some(member) = map.next_key::<String>()? {
            map.next_value::<IgnoredAny>()?;
            if !named.insert(member.clone()) {
                return Err(A::Error::custom(format_args!("the document names its member {member:?} twice")));
            }
        }
        Ok(Members { pointer: named.contains(AddressDocument::POINTER_MEMBER) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{authority::examples, rest::StationSignIn};
    use serde_json::{json, Value};

    fn registry_json() -> Value {
        json!({
            "name": "Acme registry",
            "endpoint_id": examples::station().to_string(),
            "addresses": [],
            "relay_url": null,
            "station_sign_in": { "issuer": "https://id.example.com", "client_id": "app_stations", "oidc_scopes": ["openid"] },
        })
    }

    fn read(document: &Value) -> Result<AddressDocument, serde_json::Error> {
        AddressDocument::read(document.to_string().as_bytes())
    }

    #[test]
    fn a_document_with_a_registry_member_is_a_pointer_and_any_other_a_registrys_document() {
        let pointer = json!({ "registry": "registry.acme.example.com", "application": examples::application().text() });
        assert_eq!(
            read(&pointer).unwrap(),
            AddressDocument::Pointer(ApplicationPointer {
                registry: "registry.acme.example.com".into(),
                application: examples::application()
            })
        );
        assert_eq!(serde_json::to_value(read(&pointer).unwrap()).unwrap(), pointer);

        let registry = WellKnown {
            station_event_version: None,
            principal: None,
            name: "Acme registry".into(),
            endpoint_id: examples::station().to_string(),
            addresses: Vec::new(),
            relay_url: None,
            station_sign_in: StationSignIn {
                public_client_secret: None,
                redirect_mode: Default::default(),
                issuer: "https://id.example.com".into(),
                client_id: "app_stations".into(),
                oidc_scopes: vec!["openid".into()],
            },
            applications: Vec::new(),
        };
        assert_eq!(read(&registry_json()).unwrap(), AddressDocument::Registry(registry));
    }

    #[test]
    fn a_document_that_mixes_a_pointer_with_a_registrys_document_is_refused() {
        let mut mixed = registry_json();
        mixed["registry"] = json!("registry.acme.example.com");
        mixed["application"] = json!(examples::application().text());
        assert!(read(&mixed).is_err());
    }

    // JSON text can name a member twice, which a reader that keeps one of each name would let
    // through as whichever came last.
    #[test]
    fn a_document_that_names_a_member_twice_is_refused_whichever_member_and_wherever() {
        let application = examples::application().text();
        let other = examples::endpoint(7).to_string();
        let station = examples::station().to_string();
        let sign_in = r#"{"issuer":"https://id.example.com","client_id":"app_stations","oidc_scopes":["openid"]}"#;
        let listed = serde_json::to_string(&examples::statement(b"a hosting's envelope".to_vec())).unwrap();
        let refused = [
            format!(r#"{{"registry":"registry.acme.example.com","registry":"evil.example.com","application":"{application}"}}"#),
            format!(r#"{{"registry":"registry.acme.example.com","application":"{application}","application":"{other}"}}"#),
            format!(
                r#"{{"name":"Acme registry","endpoint_id":"{station}","endpoint_id":"{other}","addresses":[],"relay_url":null,"station_sign_in":{sign_in}}}"#
            ),
            format!(
                r#"{{"name":"Acme registry","endpoint_id":"{station}","addresses":[],"relay_url":null,"station_sign_in":{sign_in},"extra":1,"extra":2}}"#
            ),
            format!(
                r#"{{"name":"Acme registry","endpoint_id":"{station}","addresses":[],"relay_url":null,"station_sign_in":{sign_in},"applications":[{}]}}"#,
                listed.replacen(r#""content":"#, r#""content":"YQ==","content":"#, 1)
            ),
        ];
        for document in refused {
            let error = AddressDocument::read(document.as_bytes()).unwrap_err().to_string();
            assert!(error.contains("twice") || error.contains("duplicate field"), "{document}: {error}");
        }

        let once = format!(
            r#"{{"name":"Acme registry","endpoint_id":"{station}","addresses":[],"relay_url":null,"station_sign_in":{sign_in},"applications":[{listed}]}}"#
        );
        let AddressDocument::Registry(document) = AddressDocument::read(once.as_bytes()).unwrap() else {
            panic!("not a registry's document")
        };
        assert_eq!(document.applications.len(), 1, "the same document, each member named once, reads");
    }

    // Were a registry's document to gain a member named as the pointer's, a station would read
    // that registry's document as a pointer.
    #[test]
    fn no_member_of_a_registrys_document_is_named_as_the_pointers() {
        let document = WellKnown {
            station_event_version: None,
            principal: None,
            name: "Acme registry".into(),
            endpoint_id: examples::station().to_string(),
            addresses: vec!["203.0.113.5:4433".into()],
            relay_url: Some("https://relay.example.com/".into()),
            station_sign_in: StationSignIn {
                public_client_secret: None,
                redirect_mode: Default::default(),
                issuer: "https://id.example.com".into(),
                client_id: "c".into(),
                oidc_scopes: Vec::new(),
            },
            applications: vec![examples::statement(b"a hosting's envelope".to_vec())],
        };
        let written = serde_json::to_value(&document).unwrap();
        assert!(written.get(AddressDocument::POINTER_MEMBER).is_none(), "{written}");
        assert_eq!(read(&written).unwrap(), AddressDocument::Registry(document));
    }

    // A reading that tried each kind in turn would say only that the document matched neither.
    #[test]
    fn a_registrys_document_that_fails_to_read_says_why() {
        let mut document = registry_json();
        document["endpoint_id"] = json!(7);
        let refused = read(&document).unwrap_err().to_string();
        assert!(refused.contains("expected a string"), "{refused}");
    }
}
