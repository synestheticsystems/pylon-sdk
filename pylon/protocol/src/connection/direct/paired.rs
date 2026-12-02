use crate::connection::{
    envelope::{answer, malformed, read_answer},
    rows,
};
use crate::{authority::EndpointKey, rest::ListedDevice, EnvelopeRefused, InEnvelope};
use ankurah::{property::Ref, EntityId};
use ankurah_commons::property::Ulid;
use koinon_commons::{
    authority::ForApplication,
    devices::{DeviceListing, Station},
    public_key::PublicKey,
    registry::{ForGrant, StationAssignment},
};
#[derive(Debug, Clone, PartialEq)]
pub struct Paired {
    pub station: EntityId,
    pub station_key: EndpointKey,
    pub station_name: String,
    pub application: EntityId,
    pub grant: EntityId,
    pub devices: Vec<ListedDevice>,
}
impl InEnvelope for Paired {
    fn envelope_with_id(&self, id: Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        answer(
            id,
            (
                StationAssignment { station: Ref::new(self.station) },
                Station {
                    public_key: PublicKey::from_bytes(*self.station_key.public_key().as_bytes()).map_err(malformed)?,
                    name: self.station_name.clone(),
                },
                ForApplication { application: Ref::new(self.application) },
                ForGrant { grant: Ref::new(self.grant) },
                rows::devices(self.station, &self.devices)?,
            ),
        )
    }
    fn read(received: &[u8]) -> Result<Self, EnvelopeRefused> {
        let (assignment, station, application, grant, devices): (StationAssignment, Station, ForApplication, ForGrant, DeviceListing) =
            read_answer(received)?;
        Ok(Self {
            station: assignment.station.id(),
            station_key: EndpointKey::new(iroh_base::PublicKey::from_bytes(station.public_key.as_bytes()).map_err(malformed)?),
            station_name: station.name,
            application: application.application.id(),
            grant: grant.grant.id(),
            devices: rows::listed(assignment.station.id(), devices)?,
        })
    }
}
