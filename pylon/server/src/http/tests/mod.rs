//! The API's routes, each sent requests through axum as a client would send them, against a
//! server whose node runs on SQLite, with a test identity provider and, for prints and weighs,
//! a station dialled in over iroh.

mod devices;
mod keys;
mod pylon_0_1_0;
mod scopes;
mod surface;
