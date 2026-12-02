use ankurah::Component;
use serde::{Deserialize, Serialize};

/// A released v1 registration, never interpreted as a delegable shared Grant.
#[derive(Component, Debug, Clone, Serialize, Deserialize)]
#[component(mint = "node_grant.evpack", no_ffi)]
pub struct NodeGrant {
    #[active_type(LWW)]
    pub public_key: String,
}
