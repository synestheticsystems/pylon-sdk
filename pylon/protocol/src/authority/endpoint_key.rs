use std::fmt;

use iroh_base::PublicKey;
use serde::{Deserialize, Serialize};

use crate::{public_key_from_text, public_key_text, KeyTextError};

/// An endpoint's transport key, kept distinct from an application entity ID.
/// The iroh connection proves possession of this key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct EndpointKey(PublicKey);

impl EndpointKey {
    pub fn new(key: PublicKey) -> Self {
        EndpointKey(key)
    }

    /// The key, as iroh knows the endpoint by it.
    pub fn public_key(&self) -> &PublicKey {
        &self.0
    }
}

impl fmt::Display for EndpointKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&public_key_text(&self.0))
    }
}

impl TryFrom<String> for EndpointKey {
    type Error = KeyTextError;

    fn try_from(text: String) -> Result<Self, KeyTextError> {
        public_key_from_text(&text).map(EndpointKey)
    }
}

impl From<EndpointKey> for String {
    fn from(key: EndpointKey) -> Self {
        public_key_text(&key.0)
    }
}
