//! A registration server: where stations sign in over iroh and push their devices' records,
//! where people make scopes and sub-scopes and issue API keys, and where callers print and weigh
//! through its REST API, each job passed down the connection its station dialled.
//!
//! It reads its settings from the environment (the server's README lists them), opens its
//! node's store, and serves stations on its iroh endpoint and everyone else over HTTP, until it
//! is told to stop.

mod config;
mod dispatch;
mod http;
mod node;
#[cfg(test)]
mod pylon_0_1_0_run;
mod reach;
mod records;
mod registry;
mod sign_in;
mod stations;
#[cfg(test)]
mod test_keys;
#[cfg(test)]
mod test_server;

use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    process::ExitCode,
    sync::Arc,
};

use ankurah::storage::StorageEngine;
use ankurah_storage_postgres::Postgres;
use ankurah_storage_sqlite::SqliteStorageEngine;
use iroh::endpoint::{BindError, BindOpts, InvalidSocketAddr};
use koinon_pylon_protocol::public_key_text;
use tracing::{error, info};

use crate::{
    config::{Config, ConfigError, Database},
    dispatch::Dispatch,
    http::Api,
    node::OpenError,
    sign_in::SignIn,
    stations::{CatalogError, ConnectedStations, OwnRecords, StationService, UndeclaredIds},
};

/// Why the server stopped other than when it was told to.
#[derive(Debug, thiserror::Error)]
enum ServerError {
    #[error("registry identity could not be opened: {0:#}")]
    Registry(#[source] anyhow::Error),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("the store could not be opened: {0:#}")]
    Store(#[source] anyhow::Error),
    #[error(transparent)]
    Node(#[from] OpenError),
    #[error("the catalog the server tells stations of does not read: {0}")]
    Catalog(#[from] CatalogError),
    #[error(transparent)]
    OwnRecords(#[from] UndeclaredIds),
    #[error("no HTTP client could be made to read the identity provider's documents: {0}")]
    HttpClient(#[from] reqwest::Error),
    #[error("the iroh endpoint's address is not one it can bind: {0}")]
    EndpointAddress(#[from] InvalidSocketAddr),
    #[error("the iroh endpoint could not be opened: {0}")]
    Endpoint(#[from] BindError),
    #[error("the HTTP port could not be listened on, or the HTTP server failed: {0}")]
    Http(#[from] std::io::Error),
    #[error("the iroh endpoint did not close cleanly: {0}")]
    EndpointShutdown(#[from] tokio::task::JoinError),
}

// One thread runs every task in turn. At the revision of Ankurah this server is pinned to, the
// JWT agent's policy sync and a change to the node's catalog take two locks in opposite orders,
// and when two threads run them at once each waits on the other for good: the server hung at
// start, seeding, as the agent bound its own models. The server's load, a few stations and their
// callers, needs no second thread, and its tests run on one as well.
pub async fn run_from_environment() -> ExitCode {
    // What to log is read first, so that the log can report the other settings. A value of it
    // that does not read stops the server as theirs do, reported in a log set up as by default.
    let (filter, refused) = match config::log_filter_from_environment() {
        Ok(filter) => (filter, None),
        Err(refused) => (config::default_log_filter(), Some(refused)),
    };
    tracing_subscriber::fmt().with_env_filter(filter).init();
    let served = match refused {
        None => run().await,
        Some(refused) => Err(refused.into()),
    };
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            error!("{error}");
            ExitCode::FAILURE
        }
    }
}

/// Reads the settings, other than what to log, and serves on the store they name.
async fn run() -> Result<(), ServerError> {
    let config = Config::from_environment()?;
    match &config.database {
        Database::Postgres(url) => serve(Postgres::open(url).await.map_err(ServerError::Store)?, config).await,
        Database::SqliteFile(path) => serve(SqliteStorageEngine::open(path).await.map_err(ServerError::Store)?, config).await,
        Database::SqliteMemory => serve(SqliteStorageEngine::open_in_memory().await.map_err(ServerError::Store)?, config).await,
    }
}

/// Serves stations and the API on `engine`'s store until the process is told to stop.
async fn serve<SE: StorageEngine + Send + Sync + 'static>(engine: SE, config: Config) -> Result<(), ServerError> {
    let (node, context) = node::open(engine, &config.session_keys).await?;
    let registry = Arc::new(
        crate::registry::hosting::RegistryIdentity::load(
            &context,
            config.iroh_secret_key.clone(),
            &config.name,
            &config.application_address,
        )
        .await
        .map_err(ServerError::Registry)?,
    );
    let sign_in = Arc::new(SignIn::new(
        &config.provider,
        config.iroh_secret_key.public(),
        sign_in::http_client()?,
        context.clone(),
        config.session_keys.clone(),
    ));
    let connected = Arc::new(ConnectedStations::default());

    let endpoint = stations::endpoint_builder(config.iroh_secret_key.clone())
        .relay_mode(config.relays.mode())
        .bind_addr((Ipv4Addr::UNSPECIFIED, config.iroh_port))?
        // A computer without IPv6 still serves stations over IPv4.
        .bind_addr_with_opts((Ipv6Addr::UNSPECIFIED, config.iroh_port), BindOpts::default().set_is_required(false))?
        .bind()
        .await?;
    let stations = StationService::new(
        node.clone(),
        context.clone(),
        Arc::clone(&sign_in),
        Arc::clone(&connected),
        stations::catalog()?,
        OwnRecords::new()?,
        Arc::clone(&registry),
    );
    let taking_stations = stations.accept_on(endpoint.clone());

    let api = Arc::new(Api {
        registry: Arc::clone(&registry),
        dispatch: Dispatch::new(context.clone(), Arc::clone(&connected), Arc::clone(&registry)),
        context,
        sign_in,
        connected,
        name: config.name.clone(),
        endpoint: endpoint.clone(),
        advertised_addresses: config.advertised_addresses.clone(),
        relays: config.relays.clone(),
    });
    let public_app = http::public_router(Arc::clone(&api));
    let app = http::router(api, node, config.web_origins.clone());
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, config.http_port)).await?;
    info!(
        name = %config.name,
        mode = ?config.mode,
        endpoint = %public_key_text(&endpoint.id()),
        iroh = ?endpoint.bound_sockets(),
        http = %listener.local_addr()?,
        "the registration server is serving",
    );
    let api_address = std::env::var("PYLON_API_BIND").unwrap_or_else(|_| "127.0.0.1:8081".into());
    let api_listener = tokio::net::TcpListener::bind(&api_address).await?;
    info!(address = %api_address, "internal API listening");
    let (public_result, internal_result) = tokio::join!(
        axum::serve(listener, public_app.into_make_service_with_connect_info::<SocketAddr>()).with_graceful_shutdown(stop_signal()),
        axum::serve(api_listener, app.into_make_service_with_connect_info::<SocketAddr>()).with_graceful_shutdown(stop_signal()),
    );
    let served = public_result.and(internal_result);
    // The endpoint closes whether or not the HTTP server stopped cleanly, so that stations hear
    // that the server has gone.
    let closed = taking_stations.shutdown().await;
    served?;
    closed?;
    info!("the registration server stopped");
    Ok(())
}

/// Resolves when the process is told to stop: an interrupt, or the termination signal with which
/// Kubernetes stops a pod.
async fn stop_signal() {
    let interrupt = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            error!(%error, "the interrupt signal cannot be awaited");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut terminate) => {
                terminate.recv().await;
            }
            Err(error) => {
                error!(%error, "the termination signal cannot be awaited");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => info!("interrupted: stopping"),
        () = terminate => info!("told to terminate: stopping"),
    }
}
