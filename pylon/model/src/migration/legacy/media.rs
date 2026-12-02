use ankurah::Component;
use serde::{Deserialize, Serialize};

#[derive(Component, Debug, Clone, Serialize, Deserialize)]
#[component(mint = "media.evpack", no_ffi)]
pub struct Media {
    #[active_type(LWW)]
    pub name: String,

    pub width: f64,

    #[active_type(LWW)]
    pub height: Option<f64>,
}
