use std::fmt;

use serde::{Deserialize, Serialize};

/// A device operation name for legacy JSON. Shared Grant permissions name the
/// corresponding operation component by its full minted entity ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    /// Printing a document on a printer.
    Print,
    /// Reading a scale.
    Weigh,
}

/// Writes the kind as its JSON carries it.
impl fmt::Display for JobKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.serialize(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_kind_has_this_json_name() {
        for (kind, name) in [(JobKind::Print, "print"), (JobKind::Weigh, "weigh")] {
            assert_eq!(serde_json::to_value(kind).unwrap(), json!(name));
            assert_eq!(serde_json::from_value::<JobKind>(json!(name)).unwrap(), kind);
            assert_eq!(kind.to_string(), name);
        }
    }
}
