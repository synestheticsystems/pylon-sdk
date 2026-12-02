//! The canonical text of an endpoint key, used by station records and discovery.

use iroh_base::{KeyParsingError, PublicKey};

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// The text of `key`: its 32 bytes as 64 lower-case hexadecimal digits. A key has exactly
/// one text, so two texts name the same key exactly when they are equal, and a server finds
/// the records of the station on a connection by the text of the connection's key.
pub fn public_key_text(key: &PublicKey) -> String {
    lower_hex(key.as_bytes())
}

/// `bytes` as lower-case hexadecimal digits, two to a byte: how the protocol writes a key or a hash
/// as text.
pub(crate) fn lower_hex(bytes: &[u8]) -> String {
    bytes.iter().flat_map(|byte| [HEX_DIGITS[usize::from(byte >> 4)], HEX_DIGITS[usize::from(byte & 0xf)]]).map(char::from).collect()
}

/// Reads the text [`public_key_text`] writes, and no other: a key written in upper case or
/// in another encoding is refused, so that each key is read from one text only.
pub fn public_key_from_text(text: &str) -> Result<PublicKey, KeyTextError> {
    let is_key_text = text.len() == 64 && text.bytes().all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'));
    if !is_key_text {
        return Err(KeyTextError::NotHexDigits(text.to_owned()));
    }
    text.parse().map_err(|source| KeyTextError::NotAPublicKey { text: text.to_owned(), source })
}

/// Why a text names no key.
#[derive(Debug, thiserror::Error)]
pub enum KeyTextError {
    #[error("{0:?} is not 64 lower-case hexadecimal digits")]
    NotHexDigits(String),
    #[error("{text} is the text of no public key")]
    NotAPublicKey {
        text: String,
        #[source]
        source: KeyParsingError,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh_base::SecretKey;

    fn key(seed: u8) -> PublicKey {
        SecretKey::from_bytes(&[seed; 32]).public()
    }

    #[test]
    fn a_keys_text_is_its_bytes_as_lower_case_hexadecimal_digits() {
        let key = key(7);
        let expected: String = key.as_bytes().iter().map(|byte| format!("{byte:02x}")).collect();

        assert_eq!(public_key_text(&key), expected);
        assert_eq!(public_key_text(&key), key.to_string(), "iroh writes a key the same way");
    }

    #[test]
    fn a_keys_text_reads_back_as_the_key() {
        for seed in [0, 1, 7, 255] {
            let key = key(seed);
            assert_eq!(public_key_from_text(&public_key_text(&key)).unwrap(), key);
        }
    }

    #[test]
    fn a_key_written_any_other_way_is_refused() {
        let key = key(7);
        let text = public_key_text(&key);
        for other in
            [text.to_uppercase(), key.to_z32(), text[..62].to_owned(), format!("{text}00"), format!(" {}", &text[1..]), String::new()]
        {
            assert!(matches!(public_key_from_text(&other), Err(KeyTextError::NotHexDigits(refused)) if refused == other), "{other:?}");
        }
    }

    #[test]
    fn digits_that_encode_no_key_are_refused() {
        // Not every 32 bytes are a key: they must name a point of the curve.
        let bytes = (0..=u8::MAX).map(|byte| [byte; 32]).find(|bytes| PublicKey::from_bytes(bytes).is_err()).unwrap();
        let text: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();

        assert!(matches!(public_key_from_text(&text), Err(KeyTextError::NotAPublicKey { text: refused, .. }) if refused == text));
    }
}
