//! The stations' side of the server: the connections stations dial over iroh, what they ask on
//! them, and what the server asks them in turn.

mod asking;
mod authority_events;
mod catalog;
mod connected;
mod legacy_values;
mod pushed;
#[cfg(test)]
mod pylon_0_1_0;
mod requests;
mod service;
#[cfg(test)]
pub(crate) mod test_station;

pub(crate) use asking::{ask, ask_v2, AskError};
pub(crate) use catalog::{catalog, CatalogError};
pub(crate) use connected::ConnectedStations;
pub(crate) use pushed::{OwnRecords, UndeclaredIds};
#[cfg(test)]
pub(crate) use service::Waits;
pub(crate) use service::{endpoint_builder, StationService};

#[cfg(test)]
mod tests;
