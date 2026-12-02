//! Requests to a registry. Event synchronization is a separate private operation.
mod registered;
mod registry_hello;
use super::envelope::{decode, encode, entity, malformed, operation};
use crate::{EnvelopeRefused, InEnvelope, Name, RegistrationScope};
use ankurah::{
    property::Ref,
    proto::{Attested, Event},
    EntityId,
};
use ankurah_commons::{envelope::EnvelopeComponent, property::Ulid, requests::Request};
use koinon_commons::{
    authority::ForApplication,
    catalog::operations::DoListCatalog,
    registry::{
        operations::{DoListRegistrations, DoRegister},
        FirstScope, IdTokenSignIn, ScopeMember, StationAssignment,
    },
};
use koinon_pylon_model::TempEventSync;
pub use registered::Registered;
pub use registry_hello::RegistryHello;

#[derive(Clone, PartialEq)]
pub enum RequestToRegistry {
    Hello,
    SignIn {
        id_token: String,
        nonce_seed: String,
    },
    Register {
        station: String,
        scope: RegistrationScope,
        application: EntityId,
    },
    /// Attestations are preserved. The receiving node's policy must authorize every imported event.
    PushEvents {
        events: Vec<Attested<Event>>,
    },
    GetCatalog,
}
impl InEnvelope for RequestToRegistry {
    fn envelope_with_id(&self, id: Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        let request = Request { request_id: id };
        match self {
            Self::Hello => encode((request, DoListRegistrations {})),
            Self::SignIn { id_token, nonce_seed } => {
                encode((request, IdTokenSignIn { id_token: id_token.clone(), nonce_seed: nonce_seed.clone() }))
            }
            Self::Register { station, scope, application } => {
                let common = (
                    request,
                    DoRegister {},
                    StationAssignment { station: Ref::new(entity(station)?) },
                    ForApplication { application: Ref::new(*application) },
                );
                match scope {
                    RegistrationScope::Listed { id, sub_scope } => {
                        encode((common, ScopeMember { scope: Ref::new(entity(sub_scope.as_deref().unwrap_or(id))?) }))
                    }
                    RegistrationScope::First { name } => {
                        encode((common, FirstScope { name: koinon_commons::name::Name::new(name.as_str()).map_err(malformed)? }))
                    }
                }
            }
            Self::PushEvents { events } => encode_events(id, events),
            Self::GetCatalog => encode((request, DoListCatalog {})),
        }
    }
    fn read(received: &[u8]) -> Result<Self, EnvelopeRefused> {
        let envelope = decode(received)?;
        if envelope.has::<TempEventSync>() {
            return Ok(Self::PushEvents { events: read_events(&envelope)? });
        }
        let op = operation(&envelope)?;
        if op == DoListRegistrations::id() {
            envelope.get::<(Request, DoListRegistrations)>()?;
            Ok(Self::Hello)
        } else if op == IdTokenSignIn::id() {
            let (_, sign_in) = envelope.get::<(Request, IdTokenSignIn)>()?;
            Ok(Self::SignIn { id_token: sign_in.id_token, nonce_seed: sign_in.nonce_seed })
        } else if op == DoRegister::id() {
            DoRegister::check_scope(&envelope).map_err(malformed)?;
            let (_, _, station, application, scope, first) =
                envelope.get::<(Request, DoRegister, StationAssignment, ForApplication, Option<ScopeMember>, Option<FirstScope>)>()?;
            let scope = match (scope, first) {
                (Some(scope), None) => RegistrationScope::Listed { id: scope.scope.id().to_base64(), sub_scope: None },
                (None, Some(first)) => RegistrationScope::First { name: Name::new(first.name.as_str()).map_err(malformed)? },
                _ => return Err(EnvelopeRefused::Contradictory),
            };
            Ok(Self::Register { station: station.station.id().to_base64(), application: application.application.id(), scope })
        } else if op == DoListCatalog::id() {
            envelope.get::<(Request, DoListCatalog)>()?;
            Ok(Self::GetCatalog)
        } else {
            Err(EnvelopeRefused::Contradictory)
        }
    }
}
pub(crate) fn encode_events(id: Ulid, events: &[Attested<Event>]) -> Result<Vec<u8>, EnvelopeRefused> {
    for event in events {
        event.payload.validate_structure().map_err(malformed)?;
    }
    encode((Request { request_id: id }, TempEventSync { events: serde_json::to_vec(events).map_err(malformed)? }))
}
pub(crate) fn read_events(envelope: &ankurah_commons::envelope::Envelope) -> Result<Vec<Attested<Event>>, EnvelopeRefused> {
    event_operation(envelope)?;
    let (_, sync) = envelope.get::<(Request, TempEventSync)>()?;
    let events: Vec<Attested<Event>> = serde_json::from_slice(&sync.events).map_err(malformed)?;
    for event in &events {
        event.payload.validate_structure().map_err(malformed)?;
    }
    Ok(events)
}

pub(crate) fn event_operation(envelope: &ankurah_commons::envelope::Envelope) -> Result<(), EnvelopeRefused> {
    use koinon_commons::requests::{request_operation, RequestShapeError};
    if envelope.has::<ankurah_commons::requests::Response>() {
        return Err(EnvelopeRefused::Contradictory);
    }
    match request_operation(envelope) {
        // The strict typed tuple read that follows preserves any unknown mandatory IDs.
        Err(RequestShapeError::NoOperation | RequestShapeError::NotUnderstood { .. }) => Ok(()),
        Err(RequestShapeError::Read(error)) => Err(error.into()),
        _ => Err(EnvelopeRefused::Contradictory),
    }
}

impl std::fmt::Debug for RequestToRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Hello => f.write_str("Hello"),
            Self::SignIn { .. } => f.write_str("SignIn { .. }"),
            Self::Register { station, scope, application } => {
                f.debug_struct("Register").field("station", station).field("scope", scope).field("application", application).finish()
            }
            Self::PushEvents { events } => f.debug_struct("PushEvents").field("count", &events.len()).finish(),
            Self::GetCatalog => f.write_str("GetCatalog"),
        }
    }
}
