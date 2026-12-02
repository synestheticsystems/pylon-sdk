use ankurah::Component;
use serde::{Deserialize, Serialize};

/// A machine caller's credential for the REST API, good for the scope its `ScopeMember`
/// names, and, on a registry that hosts applications, for the one application its
/// `ForApplication` names: the registry signs its caller's jobs with that application's key, and
/// reaches stations for it through that application's grants alone.
///
/// Who issued it is the Ankurah Commons' `Created`, and its revocation `Closed`, on the
/// same entity.
#[derive(Component, Debug, Clone, Serialize, Deserialize)]
#[component(mint = "api_key.evpack")]
#[component(no_ffi)]
pub struct ApiKey {
    /// What a person calls the key.
    #[active_type(LWW)]
    pub name: String,
    /// A hash of the key's secret. The secret itself is shown once and not kept.
    #[active_type(LWW)]
    pub secret_hash: String,
}
