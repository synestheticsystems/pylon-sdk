//! The name a person gives what they make: a scope, a sub-scope, an API key, an application, or
//! a paired application.

use std::fmt;

use serde::{Deserialize, Serialize};

/// A name a person gives a scope, a sub-scope, an API key, an application or the party of a
/// paired application, by which people tell it from the others in a list: text with at least one
/// character that is not white space, kept as it was given. In JSON a string, and a string with
/// nothing to show does not read.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Name(String);

impl Name {
    pub fn new(text: impl Into<String>) -> Result<Self, BlankName> {
        let text = text.into();
        if text.chars().all(char::is_whitespace) {
            Err(BlankName(text))
        } else {
            Ok(Name(text))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A text that is no [`Name`], because it is empty or white space alone. It holds the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlankName(pub String);

impl fmt::Display for BlankName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} shows nothing to tell it by, so it is no name", self.0)
    }
}

impl std::error::Error for BlankName {}

impl TryFrom<String> for Name {
    type Error = BlankName;

    fn try_from(text: String) -> Result<Self, BlankName> {
        Name::new(text)
    }
}

impl From<Name> for String {
    fn from(name: Name) -> Self {
        name.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_name_is_a_string_in_json_kept_as_given() {
        let name = Name::new(" Acme East ").unwrap();
        assert_eq!(name.as_str(), " Acme East ");
        assert_eq!(serde_json::to_value(&name).unwrap(), json!(" Acme East "));
        assert_eq!(serde_json::from_value::<Name>(json!(" Acme East ")).unwrap(), name);
    }

    #[test]
    fn text_that_is_empty_or_white_space_alone_is_no_name() {
        for refused in ["", " ", "\t\n", "\u{3000}"] {
            assert_eq!(Name::new(refused), Err(BlankName(refused.to_owned())), "{refused:?}");
            assert!(serde_json::from_value::<Name>(json!(refused)).is_err(), "{refused:?}");
        }
    }
}
