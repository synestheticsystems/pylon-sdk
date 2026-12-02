mod device_listing;
mod paired;
use super::envelope::{decode, encode, malformed, operation};
use crate::{authority::SignedRequest, pairing::InvitationSecret, EnvelopeRefused, InEnvelope, JobRequest, Name};
use ankurah::{property::Ref, EntityId};
use ankurah_commons::{
    envelope::EnvelopeComponent,
    property::Ulid,
    requests::{AuthToken, Request},
};
pub use device_listing::DeviceListing;
use koinon_commons::authority::{ForApplication, InvitationClaim};
pub use paired::Paired;
#[derive(Debug, Clone, PartialEq)]
pub enum DirectRequest {
    Job(JobRequest),
    PushEvents { events: Vec<ankurah::proto::Attested<ankurah::proto::Event>>, secret: InvitationSecret },
    ClaimInvitation { secret: InvitationSecret, name: Name, application: EntityId },
}
impl InEnvelope for DirectRequest {
    fn envelope_with_id(&self, id: Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        match self {
            Self::Job(JobRequest::Signed(request)) => request.envelope_with_id(id),
            Self::PushEvents { events, secret } => {
                for event in events {
                    event.payload.validate_structure().map_err(malformed)?;
                }
                encode((
                    Request { request_id: id },
                    AuthToken { format: InvitationClaim::id(), credential: secret.as_bytes().to_vec() },
                    koinon_pylon_model::TempEventSync { events: serde_json::to_vec(events).map_err(malformed)? },
                ))
            }
            Self::ClaimInvitation { secret, name, application } => encode((
                Request { request_id: id },
                ForApplication { application: Ref::new(*application) },
                InvitationClaim {
                    secret: koinon_commons::authority::InvitationSecret::from_bytes(*secret.as_bytes()),
                    name: koinon_commons::name::Name::new(name.as_str()).map_err(malformed)?,
                },
            )),
        }
    }
    fn read(received: &[u8]) -> Result<Self, EnvelopeRefused> {
        let envelope = decode(received)?;
        if envelope.has::<koinon_pylon_model::TempEventSync>() {
            super::to_registry::event_operation(&envelope)?;
            let (_, token, sync) = envelope.get::<(Request, AuthToken, koinon_pylon_model::TempEventSync)>()?;
            if token.format != InvitationClaim::id() {
                return Err(malformed("event import requires an invitation"));
            }
            let secret = InvitationSecret::from_bytes(token.credential.try_into().map_err(|_| malformed("invalid invitation credential"))?);
            let events: Vec<ankurah::proto::Attested<ankurah::proto::Event>> = serde_json::from_slice(&sync.events).map_err(malformed)?;
            for event in &events {
                event.payload.validate_structure().map_err(malformed)?;
            }
            return Ok(Self::PushEvents { events, secret });
        }
        if operation(&envelope)? == InvitationClaim::id() {
            let (_, application, claim) = envelope.get::<(Request, ForApplication, InvitationClaim)>()?;
            Ok(Self::ClaimInvitation {
                application: application.application.id(),
                secret: InvitationSecret::from_bytes(*claim.secret.as_bytes()),
                name: Name::new(claim.name.as_str()).map_err(malformed)?,
            })
        } else {
            Ok(Self::Job(JobRequest::Signed(SignedRequest::read(received)?)))
        }
    }
}
