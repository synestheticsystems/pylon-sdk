//! A whole registration server for tests: its node on SQLite, in memory unless a test gives it a
//! store, a test identity provider, the iroh endpoint the server's binary makes, bound on the
//! loopback address with no relay, and the API's routes, to which a test sends requests without
//! a socket.

use std::{net::Ipv4Addr, path::Path, sync::Arc};

use ankurah::{Context, EntityId};
use ankurah_storage_sqlite::SqliteStorageEngine;
use axum::{
    body::Body,
    http::{header, HeaderValue, Method, Request, StatusCode},
    Router,
};
use iroh::{
    endpoint::{self, presets, Connection},
    Endpoint, EndpointAddr, RelayMode, SecretKey, TransportAddr,
};
use koinon_pylon_protocol::ALPN;
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::{
    config::{Provider, Relays},
    dispatch::Dispatch,
    http::{self, Api},
    node,
    sign_in::{http_client, test_provider::TestProvider, SignIn},
    stations::{self, catalog, ConnectedStations, OwnRecords, StationService, Waits},
    test_keys,
};

/// The client of the web app the test provider issues tokens to.
pub(crate) const WEB_CLIENT: &str = "app_web";
/// The client of stations the test provider issues tokens to.
pub(crate) const STATION_CLIENT: &str = "app_stations";
/// The origin of the web app the test server takes requests from in the browser.
pub(crate) const WEB_ORIGIN: &str = "https://koinon.cloud";
pub(crate) const SERVER_NAME: &str = "Test registration server";

pub(crate) struct TestServer {
    pub provider: TestProvider,
    pub context: Context,
    pub endpoint: Endpoint,
    app: Router,
    /// Takes the stations' connections until the server is dropped.
    _taking_stations: iroh::protocol::Router,
}

impl TestServer {
    /// A server that waits on stations as the server does.
    pub async fn start() -> TestServer {
        TestServer::started(None, Relays::Disabled, SqliteStorageEngine::open_in_memory().await.unwrap()).await
    }

    /// A server that waits on stations for `waits`, short enough for a test to see one end.
    pub async fn start_waiting(waits: Waits) -> TestServer {
        TestServer::started(Some(waits), Relays::Disabled, SqliteStorageEngine::open_in_memory().await.unwrap()).await
    }

    /// A server set to use `relays`, whose endpoint has reached none of them, as a server's has
    /// not before it first reaches its relay: this one's is bound with no relay.
    pub async fn start_with_relays(relays: Relays) -> TestServer {
        TestServer::started(None, relays, SqliteStorageEngine::open_in_memory().await.unwrap()).await
    }

    /// A server on the records of the SQLite file at `store`, which it opens as the server opens
    /// its own.
    pub async fn start_on(store: &Path) -> TestServer {
        TestServer::started(None, Relays::Disabled, SqliteStorageEngine::open(store).await.unwrap()).await
    }

    async fn started(waits: Option<Waits>, relays: Relays, engine: SqliteStorageEngine) -> TestServer {
        let provider = TestProvider::start().await;
        let (node, context) = node::open(engine, &test_keys::session_keys()).await.unwrap();
        let settings = Provider {
            station_public_client_secret: None,
            station_redirect_mode: Default::default(),
            issuer: provider.issuer.clone(),
            web_client_ids: vec![WEB_CLIENT.into()],
            station_client_id: STATION_CLIENT.into(),
        };
        let secret_key = SecretKey::generate();
        let registry = Arc::new(
            crate::registry::hosting::RegistryIdentity::load(&context, secret_key.clone(), SERVER_NAME, "koinon.cloud").await.unwrap(),
        );
        let sign_in =
            Arc::new(SignIn::new(&settings, secret_key.public(), http_client().unwrap(), context.clone(), test_keys::session_keys()));
        let connected = Arc::new(ConnectedStations::default());
        let endpoint = on_loopback(stations::endpoint_builder(secret_key)).await;
        let stations = StationService::new(
            node.clone(),
            context.clone(),
            Arc::clone(&sign_in),
            Arc::clone(&connected),
            catalog().unwrap(),
            OwnRecords::new().unwrap(),
            Arc::clone(&registry),
        );
        let stations = match waits {
            Some(waits) => stations.waiting(waits),
            None => stations,
        };
        let taking_stations = stations.accept_on(endpoint.clone());
        let api = Arc::new(Api {
            registry: Arc::clone(&registry),
            dispatch: Dispatch::new(context.clone(), Arc::clone(&connected), Arc::clone(&registry)),
            context: context.clone(),
            sign_in,
            connected,
            name: SERVER_NAME.into(),
            endpoint: endpoint.clone(),
            advertised_addresses: vec!["203.0.113.5:443".parse().unwrap()],
            relays,
        });
        let app = http::router(api, node, vec![HeaderValue::from_static(WEB_ORIGIN)]);
        TestServer { provider, context, endpoint, app, _taking_stations: taking_stations }
    }

    /// The API's routes.
    pub fn app(&self) -> Router {
        self.app.clone()
    }

    /// Where a station dials the server's endpoint.
    pub fn address(&self) -> EndpointAddr {
        let port = self.endpoint.bound_sockets()[0].port();
        EndpointAddr { id: self.endpoint.id(), addrs: [TransportAddr::Ip((Ipv4Addr::LOCALHOST, port).into())].into() }
    }

    /// Sends a request to the API, with `bearer` as its credential, and answers with the status
    /// and the JSON body of its answer: null for an answer without one.
    pub async fn request(&self, method: Method, path: &str, bearer: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(bearer) = bearer {
            request = request.header(header::AUTHORIZATION, format!("Bearer {bearer}"));
        }
        let request = match body {
            Some(body) => request.header(header::CONTENT_TYPE, "application/json").body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        };
        self.send(request.unwrap()).await
    }

    /// Sends `request` to the API, and answers as [`TestServer::request`] does.
    pub async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap() };
        (status, body)
    }

    /// Signs the person whose account is `subject` in through the web app's route, and answers
    /// with their session token.
    pub async fn session(&self, subject: &str) -> String {
        let id_token = self.provider.id_token(&self.provider.claims(WEB_CLIENT, "web nonce", subject));
        let (status, session) =
            self.request(Method::POST, "/api/session", None, Some(json!({ "id_token": id_token, "nonce": "web nonce" }))).await;
        assert_eq!(status, StatusCode::OK, "{session}");
        session["token"].as_str().unwrap().to_owned()
    }

    /// Makes a scope named `name` as the person whose session is `token`, and answers with its id.
    pub async fn scope(&self, token: &str, name: &str) -> String {
        let (status, scope) = self.request(Method::POST, "/api/scopes", Some(token), Some(json!({ "name": name }))).await;
        assert_eq!(status, StatusCode::OK, "{scope}");
        scope["id"].as_str().unwrap().to_owned()
    }

    /// Dials the server as a station whose key is `secret_key`.
    pub async fn dial(&self, secret_key: SecretKey) -> (Endpoint, Connection) {
        self.dial_under(secret_key, ALPN).await
    }

    /// Dials the server as a station whose key is `secret_key`, offering `protocol` in the
    /// handshake as the name of the protocol it speaks.
    pub async fn dial_under(&self, secret_key: SecretKey, protocol: &[u8]) -> (Endpoint, Connection) {
        let endpoint = on_loopback(Endpoint::builder(presets::Minimal).secret_key(secret_key)).await;
        let connection = endpoint.connect(self.address(), protocol).await.unwrap();
        (endpoint, connection)
    }
}

/// The principal a session token names.
pub(crate) fn principal(session: &str) -> EntityId {
    EntityId::from_base64(&ankurah_jwt_auth::parse_claims_unverified(session).unwrap().sub).unwrap()
}

/// The endpoint `builder` sets up, bound on the loopback address with no relay. A builder from
/// iroh's minimal preset adds no address lookup, so the endpoint is reached at its address alone.
async fn on_loopback(builder: endpoint::Builder) -> Endpoint {
    builder.relay_mode(RelayMode::Disabled).bind_addr((Ipv4Addr::LOCALHOST, 0)).unwrap().bind().await.unwrap()
}
