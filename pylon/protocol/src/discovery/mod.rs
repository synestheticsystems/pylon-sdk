//! How Pylon finds an application's registry from the application's address, the place a person
//! logs in to it, such as `acme.example.com`, which is all a person types; how an identity provider
//! may name a registry instead; and how a party finds a station by its key alone: on the station's
//! local network ([`LOCAL_NETWORK_SERVICE`]), and from anywhere through the relays every Pylon app
//! is built with ([`KOINON_RELAYS`]).
//!
//! Given an application's address, Pylon tries, in this order:
//!
//! 1. The file at `https://<address>/.well-known/koinon-pylon` ([`AddressDocument`]): the
//!    registry's own document, when the registry serves at that address, or an
//!    [`ApplicationPointer`] that names the registry and the application's key. The address's own
//!    certificate vouches for the file, so it comes first.
//! 2. Only when the address answers over HTTPS that it serves no such file, with status 404 or
//!    410, or when its host has no address in DNS: the TXT record named by [`txt_record_name`],
//!    `_koinon-pylon.<address>`, which holds the same pointer, for a business that sets a DNS
//!    record more readily than it serves a file. Pylon reads it through DNS over HTTPS, from a
//!    resolver it names and with no other to fall back on, so that no one on the local network can
//!    forge it. A timeout, a refused connection, a failed TLS handshake or any other status ends
//!    the lookup with nothing found, so that no one between Pylon and the address can steer it to
//!    a DNS record, perhaps a stale one, by making the file unreachable. A name that holds more than
//!    one record of Pylon's names no registry.
//!
//! Either way, what the person is asked to trust, the application's name and key, the address its
//! people log in at, the login it signs in with, and the registry's key and endpoint, comes from
//! the registry's own well-known document, [`crate::rest::WellKnown`], fetched over HTTPS from the
//! registry's address, and never from DNS alone; and the station takes the application's name, key
//! and address from the application's own endorsement of the registry's listing of it, which the
//! application's key signed ([`crate::rest::HostedApplication::check`]). A pointer is followed
//! once: one whose registry's address serves another pointer leads nowhere.
//!
//! Every fetch on the way follows no redirect and reads at most [`crate::rest::MAX_WELL_KNOWN_LEN`]
//! bytes, so that each document Pylon reads came, over HTTPS, from the host it asked, and so that
//! no host, which may be any web server, can make Pylon hold more. Only an address the person typed
//! may name this computer over plain http; a registry a pointer or a provider names is reached over
//! HTTPS alone.
//!
//! Two addresses come out of a lookup, and they stay apart. The application's address is the one a
//! person knows it by: the address they typed, or `koinon.cloud` for Koinon's own button. Pylon
//! goes on only when the registry's listing of the application, which the application's key signed,
//! gives that same address, and the same key as the pointer that led there when one did, so that
//! what led the lookup and what the application vouches for agree. It is the only address a person
//! sees: the station's question names it in parentheses after the application, and the station's
//! list, warnings and notices name the application by it. The registry's address, where its
//! document was fetched, is the station's own business: the station reaches the registry there and
//! names it in its log, never in its window, since a registry may serve many applications from a
//! host no person needs to know.

mod address_document;
mod application_pointer;
mod local_network;
mod provider_stipulation;
mod relays;

pub use address_document::AddressDocument;
pub use application_pointer::{txt_record_name, ApplicationPointer, TxtRecordError, TXT_RECORD_LABEL, TXT_RECORD_VERSION};
pub use local_network::LOCAL_NETWORK_SERVICE;
pub use provider_stipulation::{RegistryClaim, PROVIDER_REGISTRY_MEMBER, REGISTRY_CLAIM};
pub use relays::KOINON_RELAYS;
