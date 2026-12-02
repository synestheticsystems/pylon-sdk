use ankurah::{property::Ref, Component};
use ankurah_commons::identity::Principal;
use serde::{Deserialize, Serialize};

/// That a person acts in the scope its `ScopeMember` names.
///
/// Who admitted them is the Ankurah Commons' `Created`, and its end `Closed`, on the same
/// entity.
#[derive(Component, Debug, Clone, Serialize, Deserialize)]
#[component(mint = "membership.evpack")]
#[component(no_ffi)]
pub struct Membership {
    pub principal: Ref<Principal>,
}
