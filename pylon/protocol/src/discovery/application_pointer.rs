use serde::{Deserialize, Serialize};

use crate::{authority::ApplicationKey, KeyTextError};

/// The label the name of an application's TXT record begins with, before the application's
/// address: `_koinon-pylon`, as `_koinon-pylon.acme.example.com`.
pub const TXT_RECORD_LABEL: &str = "_koinon-pylon";

/// What the text of an application's TXT record begins with: the format the rest is in, so that a
/// record in a later format, or another program's record under the same name, is never misread.
pub const TXT_RECORD_VERSION: &str = "v=koinon-pylon1";

/// The name of the TXT record that may hold the pointer of the application at the host `host`, an
/// address reduced to its host name, such as `acme.example.com`: [`TXT_RECORD_LABEL`], a dot, then
/// the host.
pub fn txt_record_name(host: &str) -> String {
    format!("{TXT_RECORD_LABEL}.{host}")
}

/// What an application's address says of where the application's registry is, so that Pylon,
/// given only the address a person typed, finds the registry: in JSON, the file the address
/// serves at [`crate::rest::WELL_KNOWN_PATH`] ([`super::AddressDocument::Pointer`]); or, in the
/// text of its TXT record, [`TXT_RECORD_VERSION`], then `registry=` and `application=` fields,
/// each once and in either order, all separated by semicolons and any spaces:
///
/// ```text
/// v=koinon-pylon1; registry=registry.acme.example.com; application=d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
/// ```
///
/// A pointer vouches for nothing the person is asked to trust. Pylon fetches the registry's own
/// document from its address over HTTPS, and takes the application from it, by the key the pointer
/// names: a registry whose document does not list that key does not host the application. A
/// member that it does not define does not read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationPointer {
    /// The registry's address, such as `registry.acme.example.com` or
    /// `https://registry.acme.example.com`: reached over HTTPS alone. A pointer comes from a file
    /// on a remote host or from DNS, so it never names this computer, as only an address the person
    /// typed may.
    pub registry: String,
    /// The application's key.
    pub application: ApplicationKey,
}

impl ApplicationPointer {
    /// Reads the text of a TXT record as a pointer. The strings of a record of several are first
    /// joined with nothing between them, as a record of SPF's is. A text that does not begin with
    /// [`TXT_RECORD_VERSION`] is no pointer of Pylon's, and Pylon passes over it, among the other
    /// records under the name; a text that begins so and names a field twice, leaves one out, or
    /// names any other field, is refused.
    pub fn from_txt_record(text: &str) -> Result<Self, TxtRecordError> {
        let mut parts = text.split(';').map(str::trim);
        if parts.next() != Some(TXT_RECORD_VERSION) {
            return Err(TxtRecordError::NotPylons);
        }
        let (mut registry, mut application) = (None, None);
        for part in parts {
            let (field, value) = part.split_once('=').ok_or_else(|| TxtRecordError::Unknown(part.into()))?;
            match field.trim() {
                "registry" => {
                    if registry.replace(value.trim().to_string()).is_some() {
                        return Err(TxtRecordError::Twice("registry"));
                    }
                }
                "application" => {
                    if application.replace(value.trim().to_string()).is_some() {
                        return Err(TxtRecordError::Twice("application"));
                    }
                }
                other => return Err(TxtRecordError::Unknown(other.into())),
            }
        }
        let registry = registry.filter(|r| !r.is_empty()).ok_or(TxtRecordError::Missing("registry"))?;
        let application = ApplicationKey::try_from(application.ok_or(TxtRecordError::Missing("application"))?)?;
        Ok(Self { registry, application })
    }

    /// The text of the pointer's TXT record, with its fields in the order the example shows.
    pub fn txt_record(&self) -> String {
        format!("{TXT_RECORD_VERSION}; registry={}; application={}", self.registry, self.application.text())
    }
}

/// Why the text of a TXT record is no pointer.
#[derive(Debug, thiserror::Error)]
pub enum TxtRecordError {
    /// The text does not begin with [`TXT_RECORD_VERSION`]: it is another program's record, or
    /// one of a format this version of Pylon does not read.
    #[error("the record is not one of Pylon's, as it does not begin with {TXT_RECORD_VERSION}")]
    NotPylons,
    #[error("the record names no {0}")]
    Missing(&'static str),
    #[error("the record names its {0} twice")]
    Twice(&'static str),
    #[error("the record names a field Pylon does not read: {0:?}")]
    Unknown(String),
    #[error("the record's application is no key")]
    Key(#[from] KeyTextError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::examples;
    use serde_json::json;

    #[test]
    fn a_pointer_in_json_has_this_shape_and_takes_no_other_member() {
        let pointer = ApplicationPointer { registry: "registry.acme.example.com".into(), application: examples::application() };
        let value = json!({ "registry": "registry.acme.example.com", "application": examples::application().text() });
        assert_eq!(serde_json::to_value(&pointer).unwrap(), value);
        assert_eq!(serde_json::from_value::<ApplicationPointer>(value.clone()).unwrap(), pointer);

        let mut refused = value;
        refused["name"] = json!("Acme");
        assert!(serde_json::from_value::<ApplicationPointer>(refused).is_err());
    }

    #[test]
    fn a_records_name_is_the_label_then_the_host() {
        assert_eq!(txt_record_name("acme.example.com"), "_koinon-pylon.acme.example.com");
    }
}
