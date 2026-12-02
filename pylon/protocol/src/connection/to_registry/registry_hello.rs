use super::Registered;
use crate::connection::envelope::{answer, malformed, read_answer};
use crate::{EnvelopeRefused, InEnvelope};
use ankurah_commons::{
    envelope::{EntityRows, Limits},
    identity::{Principal, PrincipalKind},
    property::Ulid,
};
use koinon_commons::{
    authority::ForApplication,
    registry::{KeptRegistrations, Registration},
};
/// Registration summary only. Ordinary Ankurah event synchronization uses its own request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryHello {
    pub registry_name: String,
    pub registered: Vec<Registered>,
}
impl InEnvelope for RegistryHello {
    fn envelope_with_id(&self, id: Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        let mut rows = EntityRows::builder();
        for registered in &self.registered {
            rows.push(None, registered.components()).map_err(malformed)?;
        }
        answer(
            id,
            (
                Principal { kind: PrincipalKind::Application, handle: String::new(), display_name: self.registry_name.clone() },
                KeptRegistrations { registrations: rows.build() },
            ),
        )
    }
    fn read(received: &[u8]) -> Result<Self, EnvelopeRefused> {
        let (principal, kept): (Principal, KeptRegistrations) = read_answer(received)?;
        if principal.kind != PrincipalKind::Application {
            return Err(malformed("a registry must be an application"));
        }
        let rows = kept.registrations.decode(&Limits::default()).map_err(malformed)?;
        let registered = rows
            .iter()
            .map(|row| row.get::<(ForApplication, Registration)>().map(Registered::from_components).map_err(EnvelopeRefused::from))
            .collect::<Result<Vec<_>, _>>()?;
        let mut applications = std::collections::HashSet::new();
        if registered.iter().any(|r| !applications.insert(r.application)) {
            return Err(malformed("the registration summary repeats an application"));
        }
        Ok(Self { registry_name: principal.display_name, registered })
    }
}
