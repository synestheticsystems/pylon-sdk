use super::principal::Principal;
use ankurah::property::Ref;
use ankurah::Component;
use ankurah_commons::property::Timestamp;
use serde::{Deserialize, Serialize};

#[derive(Component, Debug, Clone, Serialize, Deserialize)]
#[component(mint = "closed.evpack", no_ffi)]
pub struct Closed {
    #[active_type(LWW)]
    pub closed: Option<Timestamp>,
    #[active_type(LWW)]
    pub by: Option<Ref<Principal>>,

    #[active_type(LWW)]
    pub outcome: Option<String>,
    #[active_type(LWW)]
    pub reason: Option<String>,
}
