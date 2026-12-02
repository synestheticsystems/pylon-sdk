//! What crosses an iroh connection to a station: the frames that carry each message, the requests
//! each side sends, their answers, the refusal either side may give instead, and why a registry
//! closes a station's connection.
//!
//! A station's connection to its registry speaks version 1 (`to_server`, `to_station`), as Pylon
//! 0.1.0 does, in JSON, or version 2 (`to_registry`, `from_registry`); a party's own connection to
//! a station speaks the direct path's requests (`direct`). Every message of version 2 and the
//! direct path is an envelope of the Koinon Commons' components (`envelope`), and a request for a
//! job is the same on both (`job_request`). Each kind of connection carries one request to a
//! stream, in a frame, and its reply on the same stream.

mod close;
mod direct;
pub(crate) mod envelope;
mod frame;
mod from_registry;
mod job_request;
#[cfg(test)]
mod pylon_0_1_0;
mod reply;
mod rows;
mod to_registry;
mod to_server;
mod to_station;

pub use close::CloseCode;
pub use direct::{DeviceListing, DirectRequest, Paired};
pub use envelope::{request_id, response_id, EnvelopeRefused, InEnvelope};
pub use frame::{
    read_frame, read_frame_bytes, write_frame, write_frame_bytes, FrameError, MAX_DOCUMENT_LEN, MAX_ENVELOPE_TO_STATION_LEN, MAX_REPLY_LEN,
    MAX_REQUEST_TO_REGISTRY_LEN, MAX_REQUEST_TO_SERVER_LEN, MAX_REQUEST_TO_STATION_LEN,
};
pub use from_registry::RequestFromRegistry;
pub use job_request::{Asked, AskedPrint, JobRequest};
pub use reply::{Acknowledged, Refusal, RefusalCode, Reply};
pub use to_registry::{Registered, RegistryHello, RequestToRegistry};
pub use to_server::{
    check_sign_in_binding, provider_named_sign_in_nonce, registry_sign_in_nonce, station_sign_in_nonce, Catalog, Fingerprint, HelloReply,
    Pushed, RegistrationScope, RequestToServer, ScopeChoice, SignInBindingRefused, SignInChecked, StockChoice,
};
pub use to_station::{JobFailure, JobReport, NotAWeight, RequestToStation, Weight, WeightStatus, WeightUnit};
