use std::fmt;

use iroh_base::PublicKey;
use serde::{Deserialize, Serialize};

use crate::{public_key_from_text, public_key_text, KeyTextError};

/// An Ed25519 key used in discovery and legacy JSON. Application identity is the
/// shared Principal entity ID; local KeyOwnership records bind that identity to this key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ApplicationKey(PublicKey);

impl ApplicationKey {
    pub fn new(key: PublicKey) -> Self {
        ApplicationKey(key)
    }

    /// The key, as iroh checks a signature with it.
    pub fn public_key(&self) -> &PublicKey {
        &self.0
    }

    /// The key's text: its 32 bytes as 64 lower-case hexadecimal digits, as a record that names
    /// the application holds it.
    pub fn text(&self) -> String {
        public_key_text(&self.0)
    }

    /// The first ten hexadecimal digits of the key's text, as iroh writes a key short, by which a
    /// person tells apart two applications of one name.
    pub fn short_text(&self) -> String {
        self.0.fmt_short().to_string()
    }
}

impl fmt::Display for ApplicationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text())
    }
}

impl TryFrom<String> for ApplicationKey {
    type Error = KeyTextError;

    fn try_from(text: String) -> Result<Self, KeyTextError> {
        public_key_from_text(&text).map(ApplicationKey)
    }
}

impl From<ApplicationKey> for String {
    fn from(key: ApplicationKey) -> Self {
        key.text()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh_base::SecretKey;
    use serde_json::json;

    #[test]
    fn an_application_key_is_its_keys_text_in_json_and_its_short_text_ten_digits() {
        let key = ApplicationKey::new(SecretKey::from_bytes(&[7; 32]).public());

        assert_eq!(serde_json::to_value(key).unwrap(), json!(key.text()));
        assert_eq!(serde_json::from_value::<ApplicationKey>(json!(key.text())).unwrap(), key);
        assert_eq!(key.short_text(), key.text()[..10]);
        assert!(serde_json::from_value::<ApplicationKey>(json!(key.text().to_uppercase())).is_err());
    }
}
