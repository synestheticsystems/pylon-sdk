use ankurah::Component;
use ankurah_commons::envelope::EnvelopeComponent;
use serde::{Deserialize, Serialize};

/// Temporary Pylon event transport until Ankurah provides the peer synchronization path.
/// Sent as its own envelope, separately from the connection hello. The protocol validates
/// and imports these serialized Ankurah events under the authenticated peer's authority.
#[derive(Component, EnvelopeComponent, Debug, Clone, PartialEq, Serialize, Deserialize)]
#[component(mint = "temp_event_sync.evpack")]
#[component(no_ffi)]
#[envelope(must_understand)]
pub struct TempEventSync {
    pub events: Vec<u8>,
}
