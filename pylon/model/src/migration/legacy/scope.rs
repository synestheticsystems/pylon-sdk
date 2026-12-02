use ankurah::property::Ref;
use ankurah::Component;
use serde::{Deserialize, Serialize};

#[derive(Component, Debug, Clone, Serialize, Deserialize)]
#[component(mint = "scope.evpack", no_ffi)]
pub struct Scope {
    #[active_type(LWW)]
    pub name: String,

    #[active_type(LWW)]
    pub parent: Option<Ref<Scope>>,
}
