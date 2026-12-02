use crate::connection::envelope::{answer, read_answer};
use crate::{EnvelopeRefused, InEnvelope};
use ankurah::{property::Ref, EntityId};
use ankurah_commons::property::{Timestamp, Ulid};
use koinon_commons::{authority::ForApplication, registry::Registration};
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    pub application: EntityId,
    pub grant: EntityId,
    pub registered_ms: i64,
}
impl Registered {
    pub(crate) fn components(&self) -> (ForApplication, Registration) {
        (
            ForApplication { application: Ref::new(self.application) },
            Registration { grant: Ref::new(self.grant), registered: Timestamp::from_unix_millis(self.registered_ms) },
        )
    }
    pub(crate) fn from_components((application, registration): (ForApplication, Registration)) -> Self {
        Self {
            application: application.application.id(),
            grant: registration.grant.id(),
            registered_ms: registration.registered.unix_millis(),
        }
    }
}
impl InEnvelope for Registered {
    fn envelope_with_id(&self, id: Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        answer(id, self.components())
    }
    fn read(received: &[u8]) -> Result<Self, EnvelopeRefused> {
        Ok(Self::from_components(read_answer(received)?))
    }
}
