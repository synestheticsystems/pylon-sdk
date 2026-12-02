use super::principal::Principal;
use ankurah::property::Ref;
use ankurah::Component;
use serde::{Deserialize, Serialize};

#[derive(Component, Debug, Clone, Serialize, Deserialize)]
#[component(mint = "identity_binding.evpack", no_ffi)]
pub struct IdentityBinding {
    pub principal: Ref<Principal>,

    #[active_type(LWW)]
    pub subject: String,
}
