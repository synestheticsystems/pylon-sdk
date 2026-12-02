//! The server's end of the connections stations dial: each connection is kept, by the key it
//! proves, while it stays open, and each request a station sends on it is read from a stream of
//! its own and answered on that stream.
//!
//! Any endpoint that reaches the server's port can dial it, so what a connection can make the
//! server hold is bounded: a few requests open at once, each given a while to arrive, on a
//! connection given a while to sign a person in or to show that its key holds a grant.

use std::{
    fmt,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use ankurah::{storage::StorageEngine, Context, Node};
use ankurah_jwt_auth::JwtAgent;
use iroh::{
    endpoint::{self, presets, Connection, QuicTransportConfig, RecvStream, SendStream, VarInt},
    protocol::{AcceptError, ProtocolHandler, Router},
    Endpoint, SecretKey,
};
use koinon_pylon_protocol::{
    public_key_text, read_frame, write_frame, Acknowledged, Catalog, CloseCode, FrameError, Refusal, RefusalCode, Reply, RequestToServer,
    ALPN, MAX_REPLY_LEN, MAX_REQUEST_TO_SERVER_LEN,
};
use serde::Serialize;
use tokio::task::JoinSet;
use tracing::{debug, error, info, warn};

use super::{pushed::OwnRecords, ConnectedStations};
use crate::{
    records::StoreError,
    registry::registrations,
    sign_in::{SignIn, SignedIn},
};

#[cfg(test)]
mod tests;
mod v2;

/// How many requests a station may have open on its connection at once. A station asks one
/// request at a time and waits for its answer; four leave room for one that asks a few at once,
/// and bound what a connection can make the server hold to four requests of at most
/// [`MAX_REQUEST_TO_SERVER_LEN`] each.
const OPEN_REQUESTS: u32 = 4;

/// The builder of the iroh endpoint that stations dial, under the server's key `secret_key`, set
/// up with what every server's endpoint shares: QUIC settings that bound what a connection can
/// make the server hold before the server has read any of it, [`OPEN_REQUESTS`] requests open at
/// once and no one-way stream, which the protocol does not use and the server would never read.
/// Its caller adds where the endpoint binds and through which relays stations reach it.
pub(crate) fn endpoint_builder(secret_key: SecretKey) -> endpoint::Builder {
    let transport = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(OPEN_REQUESTS))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .build();
    Endpoint::builder(presets::Minimal).secret_key(secret_key).transport_config(transport)
}

/// How long the server waits on what a station sends before it gives up on it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Waits {
    /// For a request's frame to arrive whole, from the opening of its stream. A stream whose
    /// request has not arrived by then is dropped, so that a peer that sends slowly, or stops
    /// partway, holds a task and the buffer it filled no longer.
    pub request: Duration,
    /// For a person's sign-in to be accepted on a connection, or for the connection to show that
    /// the server holds a grant for its key, from its opening. A connection that has done
    /// neither by then is closed, so that an endpoint that is no station holds nothing for long.
    pub sign_in: Duration,
}

impl Waits {
    /// The waits the server keeps. A request of the longest a station sends, a push of 1 MiB,
    /// crosses a link of 300 kbit/s in 30 seconds. A station dials to sign a person in only once
    /// the person has signed in in the browser, and sends the sign-in as soon as it has
    /// connected, whose check waits on the identity provider for 20 seconds at most, 10 for its
    /// discovery document and 10 for its keys; a station signed in holds its grant before it
    /// dials. 30 seconds allow for both.
    const STATIONS: Waits = Waits { request: Duration::from_secs(30), sign_in: Duration::from_secs(30) };
}

/// Takes the connections stations dial, on the server's endpoint.
pub(crate) struct StationService<SE: StorageEngine + Send + Sync + 'static> {
    shared: Arc<Shared<SE>>,
}

/// What answering stations needs, shared by every connection's streams.
pub(super) struct Shared<SE: StorageEngine + Send + Sync + 'static> {
    /// The server's node, which imports the events stations push.
    pub node: Node<SE, JwtAgent>,
    /// The server's own context, which no policy limits.
    pub context: Context,
    pub sign_in: Arc<SignIn>,
    pub connected: Arc<ConnectedStations>,
    pub catalog: Catalog,
    pub server_name: String,
    pub own_records: OwnRecords,
    pub registry: Arc<crate::registry::hosting::RegistryIdentity>,
    /// Held while a registration is decided and written, so that a key has at most one open
    /// registration even when two requests to register it arrive at once.
    pub registering: tokio::sync::Mutex<()>,
    /// Serialize authority validation with import so concurrent streams cannot validate stale ownership or expiry.
    pub importing: tokio::sync::Mutex<()>,
    waits: Waits,
}

/// One station's connection: the key it proves, and the person whose sign-in the server
/// accepted on it, who may register the station.
pub(super) struct StationConnection {
    /// The key's text, as the protocol, the station's record and its registration write it.
    pub key: String,
    pub connection: Connection,
    signed_in: Mutex<Option<SignedIn>>,
}

impl StationConnection {
    pub fn signed_in(&self) -> Option<SignedIn> {
        self.signed_in.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub fn set_signed_in(&self, signed_in: Option<SignedIn>) {
        *self.signed_in.lock().unwrap_or_else(PoisonError::into_inner) = signed_in;
    }
}

impl<SE: StorageEngine + Send + Sync + 'static> StationService<SE> {
    pub fn new(
        node: Node<SE, JwtAgent>,
        context: Context,
        sign_in: Arc<SignIn>,
        connected: Arc<ConnectedStations>,
        catalog: Catalog,
        own_records: OwnRecords,
        registry: Arc<crate::registry::hosting::RegistryIdentity>,
    ) -> Self {
        let server_name = registry.name.clone();
        let registering = tokio::sync::Mutex::new(());
        let shared = Shared {
            node,
            context,
            sign_in,
            connected,
            catalog,
            server_name,
            own_records,
            registry,
            registering,
            importing: tokio::sync::Mutex::new(()),
            waits: Waits::STATIONS,
        };
        StationService { shared: Arc::new(shared) }
    }

    /// Takes each connection a station dials to `endpoint` under the protocol's name, [`ALPN`],
    /// and keeps it as [`ProtocolHandler::accept`] says, until the router it answers with is shut
    /// down. The server's binary takes stations through this, and so does the tests' server, so
    /// that a test dialling under the name a released station offers meets the server as that
    /// station does.
    pub fn accept_on(self, endpoint: Endpoint) -> Router {
        Router::builder(endpoint)
            .accept(ALPN, StationService { shared: Arc::clone(&self.shared) })
            .accept(koinon_pylon_protocol::ALPN_2, self)
            .spawn()
    }

    /// The service, waiting on stations for `waits` rather than for the server's own, so that a
    /// test sees a wait end.
    #[cfg(test)]
    pub fn waiting(mut self, waits: Waits) -> Self {
        Arc::get_mut(&mut self.shared).expect("the service has taken no connection yet").waits = waits;
        self
    }
}

impl<SE: StorageEngine + Send + Sync + 'static> fmt::Debug for StationService<SE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StationService").field("server_name", &self.shared.server_name).finish_non_exhaustive()
    }
}

impl<SE: StorageEngine + Send + Sync + 'static> ProtocolHandler for StationService<SE> {
    /// Keeps the connection, and answers each stream the station opens on it, until it closes,
    /// or until it has been open for [`Waits::sign_in`] without signing a person in or showing
    /// that its key holds a grant. iroh has proved that the station holds the key of the id it
    /// presents, so that key is the station's identity here.
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let station = Arc::new(StationConnection {
            key: public_key_text(&connection.remote_id()),
            connection: connection.clone(),
            signed_in: Mutex::new(None),
        });
        self.shared.connected.insert(connection.clone());
        info!(station = %station.key, "a station connected");
        let mut answering = JoinSet::new();
        let sign_in_ends = tokio::time::sleep(self.shared.waits.sign_in);
        tokio::pin!(sign_in_ends);
        let mut signing_in = true;
        let reason = loop {
            tokio::select! {
                accepted = connection.accept_bi() => match accepted {
                    Ok((send, recv)) => {
                        let (shared, station) = (Arc::clone(&self.shared), Arc::clone(&station));
                        answering.spawn(async move { shared.answer(&station, send, recv).await });
                    }
                    Err(reason) => break reason,
                },
                Some(answered) = answering.join_next(), if !answering.is_empty() => {
                    if let Err(error) = answered {
                        warn!(station = %station.key, %error, "answering a station's request failed");
                    }
                }
                () = &mut sign_in_ends, if signing_in => {
                    signing_in = false;
                    match self.shared.has_signed_in(&station).await {
                        Ok(true) => {}
                        Ok(false) => connection.close(CloseCode::NotSignedInInTime.code().into(), b"no one signed in in time"),
                        Err(error) => {
                            error!(station = %station.key, %error, "whether a station's key holds a grant could not be read");
                            connection.close(
                                CloseCode::InternalFailure.code().into(),
                                b"the server could not tell whether this station is signed in",
                            );
                        }
                    }
                }
            }
        };
        self.shared.connected.remove(&connection);
        info!(station = %station.key, %reason, "a station's connection closed");
        Ok(())
    }
}

impl<SE: StorageEngine + Send + Sync + 'static> Shared<SE> {
    /// Whether `station` has shown that it is one: a person's sign-in was accepted on its
    /// connection, or the server holds an open grant for its key.
    async fn has_signed_in(&self, station: &StationConnection) -> Result<bool, StoreError> {
        if station.signed_in().is_some() {
            return Ok(true);
        }
        if station.connection.alpn() == koinon_pylon_protocol::ALPN_2 {
            Ok(registrations::open_for(&self.context, &station.key, self.registry.principal).await?.is_some())
        } else {
            Ok(registrations::open_for_key(&self.context, &station.key).await?.is_some())
        }
    }

    /// Reads one request from a stream and writes its reply. A stream that fails before its
    /// request has arrived, or whose request does not arrive within [`Waits::request`], is
    /// dropped: there is no one to answer.
    async fn answer(&self, station: &StationConnection, mut send: SendStream, mut recv: RecvStream) {
        if station.connection.alpn() == koinon_pylon_protocol::ALPN_2 {
            return self.answer_v2(station, send, recv).await;
        }
        let arriving = tokio::time::timeout(self.waits.request, read_frame(&mut recv, MAX_REQUEST_TO_SERVER_LEN));
        let request: RequestToServer = match arriving.await {
            Ok(Ok(request)) => request,
            Ok(Err(FrameError::Io(error))) => {
                debug!(station = %station.key, %error, "a station's request stream failed before its request arrived");
                return;
            }
            Ok(Err(error)) => {
                let refusal = Refusal { code: RefusalCode::BadRequest, message: format!("the request does not read as one: {error}") };
                return reply::<Acknowledged>(&mut send, station, Err(refusal)).await;
            }
            Err(_elapsed) => {
                debug!(station = %station.key, wait = ?self.waits.request, "a station's request did not arrive in time, so its stream was dropped");
                return;
            }
        };
        match request {
            RequestToServer::Hello {} => reply(&mut send, station, self.hello(station).await).await,
            RequestToServer::SignIn { id_token, nonce_seed } => {
                reply(&mut send, station, self.sign_in(station, &id_token, &nonce_seed).await).await
            }
            RequestToServer::Register { station: record, scope } => {
                reply(&mut send, station, self.register(station, &record, scope).await).await
            }
            RequestToServer::PushEvents { events } => reply(&mut send, station, self.push_events(station, &events).await).await,
            RequestToServer::GetCatalog {} => reply(&mut send, station, Ok(self.catalog.clone())).await,
            RequestToServer::SignOut {} => reply(&mut send, station, self.sign_out(station).await).await,
        }
    }
}

/// Writes the reply to a request, and finishes the stream.
async fn reply<A: Serialize>(send: &mut SendStream, station: &StationConnection, answer: Result<A, Refusal>) {
    let reply = match answer {
        Ok(answer) => Reply::Answer(answer),
        Err(refusal) => Reply::Refusal(refusal),
    };
    if let Err(error) = write_frame(send, &reply, MAX_REPLY_LEN).await {
        warn!(station = %station.key, %error, "a reply to a station could not be sent");
        return;
    }
    if let Err(error) = send.finish() {
        debug!(station = %station.key, %error, "a station stopped reading before its reply was finished");
    }
}
