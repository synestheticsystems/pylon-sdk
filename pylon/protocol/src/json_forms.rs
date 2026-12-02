//! How the messages write in JSON the values that have no JSON form of their own here: a
//! document's bytes, and the unit enums the store keeps by name.

/// A document's bytes as standard base64 text with padding (RFC 4648, section 4), which
/// takes four bytes of JSON for every three of the document. Text in another alphabet, or
/// without its padding, does not read.
pub(crate) mod base64_bytes {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        STANDARD.decode(text).map_err(D::Error::custom)
    }
}
