use crate::{json_forms::base64_bytes, EnvelopeRefused};
use ankurah_commons::envelope::Envelope;
use serde::{Deserialize, Serialize};
/// An envelope in a JSON document. Signatures remain in the top-level envelope, over its exact body.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedStatement {
    #[serde(with = "base64_bytes")]
    pub content: Vec<u8>,
}
impl std::fmt::Debug for SignedStatement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedStatement").field("bytes", &self.content.len()).finish()
    }
}
impl SignedStatement {
    pub fn envelope(&self) -> Result<Envelope, EnvelopeRefused> {
        crate::connection::envelope::decode(&self.content)
    }
    pub fn of(envelope: &Envelope) -> Self {
        Self { content: envelope.bytes().to_vec() }
    }
}
