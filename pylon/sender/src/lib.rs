//! Pair with Pylon once, then send jobs under the resulting device grant.
//!
//! [`Sender`] keeps its identity and pairing records in a private directory. Documents are
//! never saved by this library. Every print needs a stable job ID chosen by the application;
//! keep it and the original document when recovering an [`Error::OutcomeUnknown`].
#![doc = include_str!("../README.md")]
mod state;

pub use ankurah::EntityId;
pub use koinon_commons::mime_type::MimeType;
pub use koinon_pylon_protocol::{rest::ListedDevice, DeviceListing, JobReport, TaskState, Weight};

use ankurah::proto::{Attested, Event};
use ankurah_storage_sled::SledStorageEngine;
use iroh::{endpoint::presets, endpoint::Connection, Endpoint, EndpointAddr, RelayConfig, RelayMap, RelayMode, SecretKey, TransportAddr};
use koinon_pylon_protocol::{
    self as protocol, authority::sign_request, pairing::Invitation, Acknowledged, Asked, AskedPrint, DirectRequest, InEnvelope, JobRequest,
    Name, Paired, Reply,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Failures distinguish a request that was not sent from one whose result is unknown.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("request was not sent: {0}")]
    BeforeSend(String),
    #[error("outcome unknown: {0}; a print may have reached its printer, so retain its job ID and original content")]
    OutcomeUnknown(String),
    #[error(transparent)]
    Refused(#[from] protocol::Refusal),
    #[error("Pylon does not understand required components: {0:?}")]
    NotUnderstood(Vec<EntityId>),
    #[error("pairing succeeded but could not be saved: {0}; keep this sender directory, remove the existing application approval in Pylon, then create a fresh invitation to pair again")]
    PairingNotSaved(String),
}
fn before(error: impl std::fmt::Display) -> Error {
    Error::BeforeSend(error.to_string())
}
fn uncertain(error: impl std::fmt::Display) -> Error {
    Error::OutcomeUnknown(error.to_string())
}

/// Networking settings. Defaults find Pylon over local mDNS and its known encrypted relays.
#[derive(Clone, Debug)]
pub struct Options {
    /// Disable relay use and require a local/direct IP path.
    pub local_only: bool,
    /// Optional explicit UDP address, useful when multicast discovery is unavailable.
    pub address: Option<SocketAddr>,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
}
impl Default for Options {
    fn default() -> Self {
        Self { local_only: false, address: None, connect_timeout: Duration::from_secs(15), request_timeout: Duration::from_secs(60) }
    }
}

/// The persistent result of a pairing. Pylon validates this grant for every request.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Station {
    pub endpoint: String,
    pub name: String,
    pub station: EntityId,
    pub application: EntityId,
    pub grant: EntityId,
}

/// A print's stable identity and metadata. Document length and digest are computed by the sender.
pub struct PrintJob {
    /// Keep the same ID, metadata and content for a retry after an uncertain outcome.
    pub id: String,
    pub device: EntityId,
    pub name: String,
    pub format: MimeType,
    pub copies: NonZeroU32,
}

/// One application's persistent signing identity and connections to its paired stations.
/// Open a separate directory per application identity; do not share it between processes.
pub struct Sender {
    endpoint: Endpoint,
    key: SecretKey,
    name: Name,
    application: EntityId,
    events: Vec<Attested<Event>>,
    stations: BTreeMap<String, Station>,
    directory: PathBuf,
    options: Options,
    relays: RelayMap,
    // Keeps the local database lock for this sender's lifetime.
    _storage: Arc<SledStorageEngine>,
}

impl Sender {
    /// Opens or creates a sender. Back up this directory; losing it loses the paired identity.
    pub async fn open(directory: impl AsRef<Path>, application_name: &str) -> Result<Self, Error> {
        Self::with_options(directory, application_name, Options::default()).await
    }

    pub async fn with_options(directory: impl AsRef<Path>, application_name: &str, options: Options) -> Result<Self, Error> {
        let name = Name::new(application_name).map_err(before)?;
        let directory = directory.as_ref().to_owned();
        state::private_directory(&directory)?;
        let key = state::load_key(&directory.join("identity.key"))?;
        let stations = state::load_stations(&directory.join("stations.json"))?;
        let (application, events, storage) = state::own_principal(&directory, &key, name.as_str()).await?;
        let relays = if options.local_only { RelayMap::empty() } else { known_relays() };
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(key.clone())
            .relay_mode(RelayMode::Custom(relays.clone()))
            .clear_address_lookup();
        if options.address.is_none() {
            builder = builder.address_lookup(
                iroh_mdns_address_lookup::MdnsAddressLookup::builder()
                    .service_name(protocol::discovery::LOCAL_NETWORK_SERVICE)
                    .advertise(false),
            );
        }
        let endpoint = builder.bind().await.map_err(before)?;
        Ok(Self { endpoint, key, name, application, events, stations, directory, options, relays, _storage: storage })
    }

    pub fn stations(&self) -> impl Iterator<Item = &Station> {
        self.stations.values()
    }

    /// Claims the text copied from Sharing > Add computer in Pylon. The invitation is one-use;
    /// the persistent grant permits only the devices its owner selected.
    pub async fn pair(&mut self, invitation: &str) -> Result<Station, Error> {
        let invitation = Invitation::read(invitation).map_err(before)?;
        let key = *invitation.station.public_key();
        let connection = self.connect(key).await?;
        let outcome = async {
            self.ask::<Acknowledged>(
                &connection,
                &DirectRequest::PushEvents { events: self.events.clone(), secret: invitation.secret.clone() },
                None,
            )
            .await?;
            let paired: Paired = self
                .ask(
                    &connection,
                    &DirectRequest::ClaimInvitation { secret: invitation.secret, name: self.name.clone(), application: self.application },
                    None,
                )
                .await?;
            if paired.application != self.application || paired.station_key.public_key() != &key {
                return Err(uncertain("pairing answer names another application or station"));
            }
            let station = Station {
                endpoint: protocol::public_key_text(&key),
                name: paired.station_name,
                station: paired.station,
                application: paired.application,
                grant: paired.grant,
            };
            let mut stations = self.stations.clone();
            stations.insert(station.endpoint.clone(), station.clone());
            state::save_stations(&self.directory.join("stations.json"), &stations)
                .map_err(|error| Error::PairingNotSaved(error.to_string()))?;
            self.stations = stations;
            Ok(station)
        }
        .await;
        connection.close(0u32.into(), b"done");
        outcome
    }

    pub async fn devices(&self, station: &Station) -> Result<DeviceListing, Error> {
        let listing: DeviceListing = self.job(station, Asked::ListDevices, None).await?;
        if listing.station != station.station {
            return Err(uncertain("device listing names another station"));
        }
        Ok(listing)
    }

    /// Returns the scale's reported value/status; it does not assume the scale is ready.
    pub async fn weigh(&self, station: &Station, device: EntityId) -> Result<Weight, Error> {
        self.job(station, Asked::Weigh { device }, None).await
    }

    /// Sends once and reports Pylon's journal state. A successful exchange does not necessarily
    /// mean a physical print completed: inspect [`JobReport::state`] and its failure details.
    pub async fn print(&self, station: &Station, job: PrintJob, document: &[u8]) -> Result<JobReport, Error> {
        if job.id.trim().is_empty() {
            return Err(before("a print needs a stable, nonempty job ID"));
        }
        if document.len() as u64 > protocol::MAX_DOCUMENT_LEN {
            return Err(before("document exceeds 48 MiB"));
        }
        let asked = Asked::Print(AskedPrint {
            job: job.id,
            device: job.device,
            name: job.name,
            asked_by: None,
            document_format: job.format,
            copies: job.copies,
            document_sha256: Sha256::digest(document).into(),
            document_len: document.len() as u64,
        });
        self.job(station, asked, Some(document)).await
    }

    pub async fn close(self) {
        self.endpoint.close().await;
    }

    async fn connect(&self, station: iroh::PublicKey) -> Result<Connection, Error> {
        let mut addresses: Vec<TransportAddr> = self.options.address.map(TransportAddr::Ip).into_iter().collect();
        addresses.extend(self.relays.urls::<Vec<_>>().into_iter().map(TransportAddr::Relay));
        let target = EndpointAddr::from_parts(station, addresses);
        tokio::time::timeout(self.options.connect_timeout, self.endpoint.connect(target, protocol::DIRECT_ALPN))
            .await
            .map_err(|_| before("station could not be reached before the connection timeout"))?
            .map_err(before)
    }

    async fn job<A: InEnvelope>(&self, station: &Station, asked: Asked, document: Option<&[u8]>) -> Result<A, Error> {
        if station.application != self.application {
            return Err(before("station belongs to another sender identity"));
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(before)?.as_millis();
        let expires = i64::try_from(now + 5 * 60 * 1000).map_err(before)?;
        let signed = sign_request(&asked, station.application, station.grant, station.station, expires, &self.key).map_err(before)?;
        let connection = self.connect(protocol::public_key_from_text(&station.endpoint).map_err(before)?).await?;
        let result = self.ask(&connection, &DirectRequest::Job(JobRequest::Signed(signed)), document).await;
        connection.close(0u32.into(), b"done");
        result
    }

    async fn ask<A: InEnvelope>(&self, connection: &Connection, request: &DirectRequest, document: Option<&[u8]>) -> Result<A, Error> {
        let bytes = request.envelope().map_err(before)?;
        if bytes.len() > protocol::MAX_ENVELOPE_TO_STATION_LEN {
            return Err(before("request exceeds 64 KiB"));
        }
        let id = protocol::request_id(&bytes).map_err(before)?;
        let (mut send, mut recv) = tokio::time::timeout(self.options.request_timeout, connection.open_bi())
            .await
            .map_err(|_| before("opening the request stream timed out"))?
            .map_err(before)?;
        tokio::time::timeout(self.options.request_timeout, async {
            let upload = async {
                protocol::write_frame_bytes(&mut send, &bytes, protocol::MAX_ENVELOPE_TO_STATION_LEN).await.map_err(uncertain)?;
                if let Some(document) = document {
                    send.write_all(document).await.map_err(uncertain)?;
                }
                send.finish().map_err(uncertain)?;
                Ok::<(), Error>(())
            };
            let response = async {
                let bytes = protocol::read_frame_bytes(&mut recv, protocol::MAX_REPLY_LEN).await.map_err(uncertain)?;
                if protocol::response_id(&bytes).map_err(uncertain)? != id {
                    return Err(uncertain("reply belongs to another request"));
                }
                match Reply::<A>::read(&bytes).map_err(uncertain)? {
                    Reply::Answer(answer) => Ok(answer),
                    Reply::Refusal(error) => Err(Error::Refused(error)),
                    Reply::NotUnderstood { components } => Err(Error::NotUnderstood(components)),
                }
            };
            tokio::pin!(response);
            // A station can refuse authority before reading the document and stop our
            // upload. Only its correlated reply establishes refusal; a stopped upload
            // or connection close on its own still leaves the outcome unknown.
            tokio::select! {
                result = &mut response => result,
                _ = upload => response.await,
            }
        })
        .await
        .map_err(|_| uncertain("Pylon's reply timed out"))?
    }
}

fn known_relays() -> RelayMap {
    let relays = iroh::defaults::prod::default_relay_map();
    for address in protocol::discovery::KOINON_RELAYS {
        let url: iroh::RelayUrl = address.parse().expect("protocol relay URL");
        relays.insert(url.clone(), Arc::new(RelayConfig::new(url, None)));
    }
    relays
}

#[cfg(test)]
mod tests;
