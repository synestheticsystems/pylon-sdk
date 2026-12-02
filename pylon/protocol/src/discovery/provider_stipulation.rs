//! How an identity provider may name the registry that a person's sign-in registers a station
//! with, so that the app can start from the provider and configure itself with whatever registry
//! the provider stipulates. Each way names the registry; what a person is asked to trust still
//! comes from that registry's own well-known document, fetched over HTTPS from its address.
//!
//! - Before the sign-in: the member [`PROVIDER_REGISTRY_MEMBER`] of the provider's discovery
//!   document. The station then knows the registry when it asks the provider for the token, and
//!   ties the sign-in to the registry's key and its own by the nonce,
//!   [`crate::registry_sign_in_nonce`], as it does for a registry it found from an application's
//!   address.
//! - In the sign-in's answer: the ID token's claim [`REGISTRY_CLAIM`]. The station learns the
//!   registry only from the token, so it could not make the nonce from the registry's key: it makes
//!   it from its own key and its seed, [`crate::provider_named_sign_in_nonce`], and the claim ties
//!   the token to the registry instead. Every registry refuses a token whose claim names another
//!   registry, whatever its nonce ([`crate::check_sign_in_binding`]).
//! - After the sign-in: the domain of the email the token names, looked up as an application's
//!   address is, by the file at `https://<domain>/.well-known/koinon-pylon` and the TXT record
//!   `_koinon-pylon.<domain>`. The token was not made for that registry, so the station hands it
//!   no registry: it signs the person in again, at once and with no page shown (`prompt=none`),
//!   with the nonce made from the registry's key and its own.

use serde::{Deserialize, Serialize};

use crate::authority::EndpointKey;

/// The member of an identity provider's discovery document, at its issuer followed by
/// `/.well-known/openid-configuration`, whose value is the address of the registry the provider
/// names for the sign-ins of Pylon's stations: `koinon_pylon_registry`.
pub const PROVIDER_REGISTRY_MEMBER: &str = "koinon_pylon_registry";

/// The claim of an ID token in which the provider names the registry the sign-in registers with:
/// `koinon_pylon_registry`, whose value is a [`RegistryClaim`].
pub const REGISTRY_CLAIM: &str = "koinon_pylon_registry";

/// The value of [`REGISTRY_CLAIM`]: where the registry is, and which key it holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryClaim {
    /// The registry's address, from which the station fetches its well-known document over HTTPS
    /// alone: a provider's claim never names this computer, as only an address the person typed
    /// may.
    pub address: String,
    /// The registry's key, which its document must name, and which the registry checks against
    /// its own: a registry refuses a token whose claim names another key.
    pub key: EndpointKey,
}
