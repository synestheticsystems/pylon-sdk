use super::{
    envelope::decode,
    to_registry::{encode_events, read_events},
};
use crate::{authority::SignedRequest, EnvelopeRefused, InEnvelope};
use ankurah::proto::{Attested, Event};
use ankurah_commons::property::Ulid;
use koinon_pylon_model::TempEventSync;
#[derive(Debug, Clone, PartialEq)]
pub enum RequestFromRegistry {
    Job(SignedRequest),
    PushEvents { events: Vec<Attested<Event>> },
}
impl InEnvelope for RequestFromRegistry {
    fn envelope_with_id(&self, id: Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        match self {
            Self::Job(request) => request.envelope_with_id(id),
            Self::PushEvents { events } => encode_events(id, events),
        }
    }
    fn read(received: &[u8]) -> Result<Self, EnvelopeRefused> {
        let envelope = decode(received)?;
        if envelope.has::<TempEventSync>() {
            Ok(Self::PushEvents { events: read_events(&envelope)? })
        } else {
            Ok(Self::Job(SignedRequest::read(received)?))
        }
    }
}
