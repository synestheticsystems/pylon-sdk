//! Pylon transport adapters for shared Ankurah and Koinon components.
pub mod authority;
mod connection;
pub mod discovery;
pub mod event_validation;
mod json_forms;
mod key_text;
mod name;
pub mod pairing;
pub mod rest;
mod stock_side;

pub use connection::{
    check_sign_in_binding, provider_named_sign_in_nonce, read_frame, read_frame_bytes, registry_sign_in_nonce, request_id, response_id,
    station_sign_in_nonce, write_frame, write_frame_bytes, Acknowledged, Asked, AskedPrint, Catalog, CloseCode, DeviceListing,
    DirectRequest, EnvelopeRefused, Fingerprint, FrameError, HelloReply, InEnvelope, JobFailure, JobReport, JobRequest, NotAWeight, Paired,
    Pushed, Refusal, RefusalCode, Registered, RegistrationScope, RegistryHello, Reply, RequestFromRegistry, RequestToRegistry,
    RequestToServer, RequestToStation, ScopeChoice, SignInBindingRefused, SignInChecked, StockChoice, Weight, WeightStatus, WeightUnit,
    MAX_DOCUMENT_LEN, MAX_ENVELOPE_TO_STATION_LEN, MAX_REPLY_LEN, MAX_REQUEST_TO_REGISTRY_LEN, MAX_REQUEST_TO_SERVER_LEN,
    MAX_REQUEST_TO_STATION_LEN,
};
pub use key_text::{public_key_from_text, public_key_text, KeyTextError};
/// Where a job stands, as every report of it says: the meaning the store keeps, which the Koinon
/// Commons is to hold.
pub use koinon_commons::jobs::AttemptState as TaskState;
pub use name::{BlankName, Name};
pub use stock_side::{NotAStockSide, StockSide};

/// Names this protocol in the connection's handshake, where both sides must offer the same name,
/// so that two sides that would misread each other part there, before either asks anything.
/// Until the station is first released, as a GitHub Release tagged `pylon-v` and its version,
/// the protocol changes in place under this name, since no released station speaks an earlier
/// form of it. From that release on, a change that an earlier station or server could not read
/// takes a new number.
///
/// This is version 1, which Pylon 0.1.0 speaks: [`RequestToServer`] and [`RequestToStation`],
/// in JSON, with a server that a station trusts whole and jobs that carry no signature.
pub const ALPN: &[u8] = b"koinon/pylon/1";

/// Names version 2 of the protocol between a station and its registry: [`RequestToRegistry`]
/// and [`RequestFromRegistry`] in place of version 1's two kinds of request, each an envelope of
/// the Koinon Commons' components. A station registers for each application on its own, and takes
/// from its registry only the jobs signed whole by an application it shares its devices with,
/// whose bytes the registry passes on as the signer encoded them. Every message differs from
/// version 1's in a way a Pylon 0.1.0 station or server could not read, so version 2 has a name of
/// its own.
///
/// A registry serves both names on its one endpoint while stations of Pylon 0.1.0 remain, with a
/// handler of its own for each on the endpoint's router, and a station's handshake picks one. On
/// version 1 the registry carries on as Pylon 0.1.0's server did: such a station signs in and
/// registers with no application named, the registry records the registration as one for the
/// application its settings name for version 1, and it sends the station that application's
/// jobs unsigned, as the station expects. A station of this version dials version 2 alone, and
/// never takes an unsigned job. The registry stops serving version 1 once no station that speaks
/// only version 1 holds an open grant there.
pub const ALPN_2: &[u8] = b"koinon/pylon/2";

/// Names the direct path: a party's own connection to a station, on which it sends the station
/// [`DirectRequest`]s, each an envelope of the Koinon Commons' components, with no registry
/// between them, under the authority of an application the station shares its devices with, and
/// on which a computer claims an invitation to pair with the station. A station takes it from any
/// endpoint, on its local network, where a party finds it by its key
/// ([`discovery::LOCAL_NETWORK_SERVICE`]), or from anywhere through the relay it is homed on, which
/// is one of those every Pylon app knows ([`discovery::KOINON_RELAYS`]), and checks each request's
/// authority by itself, on a small first frame ([`MAX_ENVELOPE_TO_STATION_LEN`]) before it takes
/// in anything larger.
pub const DIRECT_ALPN: &[u8] = b"koinon/pylon/direct/1";
