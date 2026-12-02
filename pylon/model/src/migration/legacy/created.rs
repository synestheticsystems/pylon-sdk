use super::principal::Principal;
use ankurah::property::Ref;
use ankurah::Component;
use ankurah_commons::property::Timestamp;
use serde::{Deserialize, Serialize};

#[derive(Component, Debug, Clone, Serialize, Deserialize)]
#[component(mint = "created.evpack", no_ffi)]
pub struct Created {
    pub created: Timestamp,

    pub by: Ref<Principal>,
}
