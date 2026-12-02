use ankurah::Component;
use serde::{Deserialize, Serialize};

#[derive(Component, Debug, Clone, Serialize, Deserialize)]
#[component(mint = "media_choice.evpack", no_ffi)]
pub struct MediaChoice {
    #[active_type(LWW)]
    pub name: String,

    pub width: f64,

    #[active_type(LWW)]
    pub height: Option<f64>,
}
