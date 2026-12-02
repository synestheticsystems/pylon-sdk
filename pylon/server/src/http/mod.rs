//! The server's HTTP surface, as the protocol's `rest` module sets it out: the well-known
//! document stations find the server by, the web app's sign-in, scopes, sub-scopes and API keys,
//! printing and weighing, the websocket of the server's Ankurah node, and a health check.

mod credential;
mod devices;
mod failure;
mod keys;
mod scopes;
mod session;

use std::{net::SocketAddr, sync::Arc};

use ankurah::{storage::StorageEngine, Context, Node};
use ankurah_jwt_auth::JwtAgent;
use ankurah_websocket_server::WebsocketServer;
use axum::{
    extract::{DefaultBodyLimit, State},
    http::{
        header::{AUTHORIZATION, CONTENT_TYPE},
        HeaderValue, Method, StatusCode,
    },
    routing::{delete, get, post},
    Json, Router,
};
use iroh::Endpoint;
use koinon_pylon_protocol::{
    public_key_text,
    rest::{
        ApiErrorCode, WellKnown, HEALTH_PATH, KEYS_PATH, KEY_PATH, PRINT_PATH, SCOPES_PATH, SESSION_PATH, SUB_SCOPES_PATH, WEBSOCKET_PATH,
        WEIGH_PATH, WELL_KNOWN_PATH,
    },
    MAX_REQUEST_TO_STATION_LEN,
};
use tower_http::cors::{AllowOrigin, CorsLayer};

use self::failure::ApiFailure;
use crate::{config::Relays, dispatch::Dispatch, sign_in::SignIn, stations::ConnectedStations};

/// What the API answers from.
pub(crate) struct Api {
    pub registry: Arc<crate::registry::hosting::RegistryIdentity>,
    /// The server's own context, which no policy limits.
    pub context: Context,
    pub sign_in: Arc<SignIn>,
    pub dispatch: Dispatch,
    pub connected: Arc<ConnectedStations>,
    /// What the server calls itself.
    pub name: String,
    /// The server's iroh endpoint, whose key and home relay the well-known document gives.
    pub endpoint: Endpoint,
    /// Where stations reach the endpoint directly, as the well-known document says.
    pub advertised_addresses: Vec<SocketAddr>,
    /// The relays the endpoint was opened with, which say whether the well-known document can name
    /// its home relay before iroh has chosen it.
    pub relays: Relays,
}

/// The API's routes, answered from `api`, with the websocket of `node`, and open to pages of
/// `web_origins` in the browser.
pub(crate) fn router<SE: StorageEngine + Send + Sync + 'static>(
    api: Arc<Api>,
    node: Node<SE, JwtAgent>,
    web_origins: Vec<HeaderValue>,
) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(web_origins))
        .allow_methods([Method::GET, Method::POST, Method::DELETE])
        .allow_headers([AUTHORIZATION, CONTENT_TYPE]);
    Router::new()
        .route(WELL_KNOWN_PATH, get(well_known))
        .route(SESSION_PATH, post(session::create))
        .route(SCOPES_PATH, get(scopes::list).post(scopes::make))
        .route(SUB_SCOPES_PATH, post(scopes::make_sub_scope))
        .route(KEYS_PATH, get(keys::list).post(keys::issue))
        .route(KEY_PATH, delete(keys::revoke))
        // A print carries its document in its body, as base64 text: a body any longer than the
        // longest request a station takes could not be passed on.
        .route(PRINT_PATH, post(devices::print).layer(DefaultBodyLimit::max(MAX_REQUEST_TO_STATION_LEN)))
        .route(WEIGH_PATH, post(devices::weigh))
        .route(HEALTH_PATH, get(|| async { StatusCode::OK }))
        .fallback(|| async { ApiFailure::new(ApiErrorCode::NotFound, "The API has no such route.") })
        .with_state(api)
        .route(WEBSOCKET_PATH, get(WebsocketServer::new(node).route_handler()))
        .layer(cors)
}

/// `GET` the well-known document: the server's name and key, where its endpoint is reached, and
/// how a station signs a person in to it.
async fn well_known(State(api): State<Arc<Api>>) -> Json<WellKnown> {
    // A station reads a document that names no relay as a server that uses none, and dials it
    // through none, so a server with one relay of its own names it from the start, before the
    // endpoint has first reached it: a copy of the document taken then, as koinon.cloud keeps one,
    // would otherwise send no station through the relay until it is taken again. Otherwise it is
    // the relay the endpoint has made its home now, which iroh chose from those it was given.
    let relay = api.relays.home_from_the_start().cloned().or_else(|| api.endpoint.addr().relay_urls().next().cloned());
    Json(WellKnown {
        station_event_version: Some(2),
        principal: Some(api.registry.principal),
        name: api.name.clone(),
        endpoint_id: public_key_text(&api.endpoint.id()),
        addresses: api.advertised_addresses.iter().map(SocketAddr::to_string).collect(),
        relay_url: relay.as_ref().map(ToString::to_string),
        station_sign_in: api.sign_in.station_sign_in(),
        applications: vec![api.registry.statement.clone()],
    })
}

#[cfg(test)]
pub(crate) mod tests;

/// Discovery is the only registry HTTP surface needed by a station.
pub(crate) fn public_router(api: Arc<Api>) -> Router {
    Router::new().route(WELL_KNOWN_PATH, get(well_known)).route(HEALTH_PATH, get(|| async { StatusCode::OK })).with_state(api)
}
