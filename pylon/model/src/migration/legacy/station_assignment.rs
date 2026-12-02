use ankurah::property::Ref;
use ankurah::Component;
use koinon_commons::devices::Station;
use serde::{Deserialize, Serialize};

#[derive(Component, Debug, Clone, Serialize, Deserialize)]
#[component(mint = "station_assignment.evpack", no_ffi)]
pub struct ScopeAssignment {
    pub station: Ref<Station>,
}
