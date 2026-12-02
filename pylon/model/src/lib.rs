//! Pylon registry records: access credentials and registration metadata,
//! catalog schema, and gateway job records. Shared identities, grants,
//! scopes and device records come from the Ankurah and Koinon Commons.
//!
//! Each component embeds its checked-in definitions through `#[component(mint = "…")]`.
//! Ankurah installs those definitions locally when the component is first used.

pub mod access;
pub mod catalog;
mod device_list;
pub mod jobs;
pub mod migration;
pub mod registry;
mod temp_event_sync;

pub use device_list::{DeviceList, NotADeviceList};
pub use temp_event_sync::*;
