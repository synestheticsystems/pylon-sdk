use crate::connection::{
    envelope::{answer, read_answer},
    rows,
};
use crate::{rest::ListedDevice, EnvelopeRefused, InEnvelope};
use ankurah::{property::Ref, EntityId};
use ankurah_commons::property::Ulid;
use koinon_commons::{devices::DeviceListing as Shared, registry::StationAssignment};
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceListing {
    pub station: EntityId,
    pub devices: Vec<ListedDevice>,
}
impl InEnvelope for DeviceListing {
    fn envelope_with_id(&self, id: Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        answer(id, (StationAssignment { station: Ref::new(self.station) }, rows::devices(self.station, &self.devices)?))
    }
    fn read(received: &[u8]) -> Result<Self, EnvelopeRefused> {
        let (station, listing): (StationAssignment, Shared) = read_answer(received)?;
        Ok(Self { station: station.station.id(), devices: rows::listed(station.station.id(), listing)? })
    }
}
