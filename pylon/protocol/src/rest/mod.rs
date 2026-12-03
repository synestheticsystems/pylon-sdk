//! Registry HTTP routes and legacy JSON DTOs. Discovery carries signed top-level envelopes.

mod api_error;
mod api_keys;
mod hosted_application;
mod new_scope;
mod print_request;
#[cfg(test)]
mod pylon_0_1_0;
mod routes;
mod scope_listing;
mod session;
mod signed_statement;
mod weigh_request;
mod well_known;

pub use api_error::{ApiError, ApiErrorCode};
pub use api_keys::{IssuedKey, KeyListing, ListedKey, NewKey};
pub use hosted_application::{HostedApplication, Unendorsed, UnfitName};
pub use new_scope::NewScope;
pub use print_request::PrintRequest;
pub use routes::{
    key_path, keys_path, sub_scopes_path, HEALTH_PATH, KEYS_PATH, KEY_PATH, PRINT_PATH, SCOPES_PATH, SESSION_PATH, SUB_SCOPES_PATH,
    WEBSOCKET_PATH, WEIGH_PATH, WELL_KNOWN_PATH,
};
pub use scope_listing::{DeviceKind, ListedDevice, ListedScope, ListedStation, ListedSubScope, LoadedStock, ScopeListing};
pub use session::{Person, Session, SessionRequest, SESSION_REFUSED_ON_WEBSOCKET};
pub use signed_statement::SignedStatement;
pub use weigh_request::WeighRequest;
pub use well_known::{PublicClientSecret, StationRedirectMode, StationSignIn, WellKnown, MAX_WELL_KNOWN_LEN, STATION_REDIRECT_URI};
