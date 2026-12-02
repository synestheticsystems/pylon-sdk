use super::scope::Scope;
use ankurah::property::Ref;
use ankurah::Component;
use serde::{Deserialize, Serialize};

#[derive(Component, Debug, Clone, Serialize, Deserialize)]
#[component(mint = "placement.evpack", no_ffi)]
pub struct Placement {
    pub scope: Ref<Scope>,

    #[active_type(LWW)]
    pub sub_scope: Option<Ref<Scope>>,
}
