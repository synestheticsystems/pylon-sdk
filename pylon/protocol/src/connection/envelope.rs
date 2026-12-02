//! The shared envelope codec. Decoding preserves the bytes that signatures cover.
use ankurah::EntityId;
use ankurah_commons::{
    envelope::{ComponentTuple, Envelope, Limits, ReadError},
    property::Ulid,
    requests::{Request, Response},
};

pub trait InEnvelope: Sized {
    fn envelope(&self) -> Result<Vec<u8>, EnvelopeRefused> {
        self.envelope_with_id(Ulid::new())
    }
    /// Replies use the request's correlation id; a forwarded signed request keeps its original id.
    fn envelope_with_id(&self, id: Ulid) -> Result<Vec<u8>, EnvelopeRefused>;
    fn read(received: &[u8]) -> Result<Self, EnvelopeRefused>;
}
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeRefused {
    #[error("the message is no envelope: {reason}")]
    Malformed { reason: String },
    #[error("the message requires unknown components: {components:?}")]
    NotUnderstood { components: Vec<EntityId> },
    #[error("the message lacks component {component}")]
    Missing { component: EntityId },
    #[error("component {component} holds an invalid value")]
    Invalid { component: EntityId },
    #[error("the message names conflicting operations or facts")]
    Contradictory,
}
impl From<ReadError> for EnvelopeRefused {
    fn from(error: ReadError) -> Self {
        match error {
            ReadError::NotUnderstood { components } => Self::NotUnderstood { components },
            ReadError::MissingComponent { component } => Self::Missing { component },
            other => malformed(other),
        }
    }
}
pub(crate) fn malformed(error: impl std::fmt::Display) -> EnvelopeRefused {
    EnvelopeRefused::Malformed { reason: error.to_string() }
}
pub(crate) fn decode(received: &[u8]) -> Result<Envelope, EnvelopeRefused> {
    if received.len() > super::MAX_REQUEST_TO_REGISTRY_LEN {
        return Err(malformed("envelope exceeds 1 MiB"));
    }
    Envelope::decode(received.to_vec().into(), &Limits::default()).map_err(malformed)
}
pub(crate) fn encode<C: ComponentTuple>(components: C) -> Result<Vec<u8>, EnvelopeRefused> {
    Ok(Envelope::new(components).map_err(malformed)?.bytes().to_vec())
}
pub(crate) fn answer<C: ComponentTuple>(id: Ulid, components: C) -> Result<Vec<u8>, EnvelopeRefused> {
    encode((Response { request_id: id }, components))
}
pub(crate) fn read_answer<C: ComponentTuple>(received: &[u8]) -> Result<C, EnvelopeRefused> {
    let envelope = decode(received)?;
    if envelope.has::<Request>() {
        return Err(EnvelopeRefused::Contradictory);
    }
    let (_, components) = envelope.get::<(Response, C)>()?;
    Ok(components)
}
pub fn request_id(received: &[u8]) -> Result<Ulid, EnvelopeRefused> {
    let (request, _) = decode(received)?.get_and_not_understood::<Request>()?;
    Ok(request.request_id)
}
pub fn response_id(received: &[u8]) -> Result<Ulid, EnvelopeRefused> {
    let (response, _) = decode(received)?.get_and_not_understood::<Response>()?;
    Ok(response.request_id)
}
pub(crate) fn entity(text: &str) -> Result<EntityId, EnvelopeRefused> {
    EntityId::from_base64(text).map_err(malformed)
}
pub(crate) fn operation(envelope: &Envelope) -> Result<EntityId, EnvelopeRefused> {
    if envelope.has::<Response>() {
        return Err(EnvelopeRefused::Contradictory);
    }
    koinon_commons::requests::request_operation(envelope).map_err(|error| match error {
        koinon_commons::requests::RequestShapeError::NotUnderstood { components } => EnvelopeRefused::NotUnderstood { components },
        koinon_commons::requests::RequestShapeError::MultipleOperations => EnvelopeRefused::Contradictory,
        koinon_commons::requests::RequestShapeError::Read(error) => error.into(),
        other => malformed(other),
    })
}
