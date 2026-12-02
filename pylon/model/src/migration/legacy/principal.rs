use ankurah::Component;
use serde::{Deserialize, Serialize};

#[derive(Component, Debug, Clone, Serialize, Deserialize)]
#[component(mint = "principal.evpack", no_ffi)]
pub struct Principal {
    #[active_type(LWW)]
    pub kind: String,

    #[active_type(LWW)]
    pub handle: String,
    #[active_type(LWW)]
    pub display_name: String,
}
