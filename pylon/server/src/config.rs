//! The server's settings, read from the environment once at start. Every value is checked
//! there, so that a server given a bad setting refuses to start and names the variable, rather
//! than failing at the first request that needs it. The variables are listed in the server's
//! README.

#[cfg(test)]
mod tests;

use std::{net::SocketAddr, str::FromStr};

use ankurah_jwt_auth::SigningKeys;
use axum::http::HeaderValue;
use iroh::{RelayConfig, RelayMode, RelayUrl, SecretKey};
use tracing::warn;
use tracing_subscriber::EnvFilter;

/// Whether the server runs in production, where every secret must be given, or on one
/// computer for development, where an absent key is generated at each start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Production,
    Development,
}

/// The settings a server runs with.
pub(crate) struct Config {
    pub mode: Mode,
    /// What the server calls itself, in its well-known document and to the stations that sign
    /// in to it.
    pub name: String,
    /// Product domain named in this registry's signed discovery statement.
    pub application_address: String,
    pub database: Database,
    /// The secret half of the server's iroh key, which is its identity to stations: a station
    /// that signed in once refuses a server that answers under another key.
    pub iroh_secret_key: SecretKey,
    /// The key that signs the server's session tokens, which the web app's Ankurah node also
    /// presents.
    pub session_keys: SigningKeys,
    pub provider: Provider,
    /// The origins of the web app, whose pages may call the API from the browser.
    pub web_origins: Vec<HeaderValue>,
    /// Where stations can reach the server's iroh endpoint directly, as its well-known document
    /// says: the public address and port that lead to `iroh_port`, which may differ from it.
    pub advertised_addresses: Vec<SocketAddr>,
    pub relays: Relays,
    pub http_port: u16,
    pub iroh_port: u16,
}

/// The identity provider whose ID tokens the server accepts, and the clients it issued them to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Provider {
    /// The provider's issuer, such as `https://id.idp.to`. The server reads where the provider
    /// publishes its keys from the discovery document under it.
    pub issuer: String,
    /// The web app's clients, whose ID tokens make a session.
    pub web_client_ids: Vec<String>,
    /// The stations' client, whose ID tokens sign a station in. The well-known document names
    /// it, so that a station signs in as it.
    pub station_client_id: String,
    pub station_redirect_mode: koinon_pylon_protocol::rest::StationRedirectMode,
    pub station_public_client_secret: Option<Box<koinon_pylon_protocol::rest::PublicClientSecret>>,
}

/// Where the server keeps its node's records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Database {
    /// A Postgres database, by its connection URL.
    Postgres(String),
    /// An SQLite file, for a run on one computer.
    SqliteFile(String),
    /// An SQLite database in memory, which is gone when the server stops.
    SqliteMemory,
}

/// The relay servers through which stations reach the server when they cannot reach it
/// directly. iroh makes one of them the endpoint's home relay, the one a station's packets are
/// relayed through, and the well-known document names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Relays {
    /// The server uses no relay.
    Disabled,
    /// The public relays that iroh's makers run, with the settings iroh gives them: iroh homes on
    /// the one that answers its QUIC address discovery fastest.
    IrohPublic,
    /// Relays of the server's own, by URL, such as `https://relay.koinon.cloud`, of which iroh
    /// homes on the one it reaches fastest over HTTPS. Such a relay serves relayed traffic over
    /// HTTPS alone, behind a load balancer that carries no QUIC, so the endpoint does not ask it
    /// for QUIC address discovery, which would wait on a UDP port nothing answers.
    Own(Vec<RelayUrl>),
}

impl Relays {
    /// The relays the endpoint is opened with.
    pub fn mode(&self) -> RelayMode {
        match self {
            Relays::Disabled => RelayMode::Disabled,
            Relays::IrohPublic => RelayMode::Default,
            Relays::Own(urls) => RelayMode::Custom(urls.iter().map(|url| RelayConfig::new(url.clone(), None)).collect()),
        }
    }

    /// The endpoint's home relay before iroh has chosen one, where it is known then: the server's
    /// own relay when it has one alone, since iroh can home the endpoint on no other. Among several
    /// relays, or iroh's public ones, iroh chooses once it has reached and measured them; a server
    /// that uses no relay has no home relay.
    pub fn home_from_the_start(&self) -> Option<&RelayUrl> {
        match self {
            Relays::Own(urls) => match urls.as_slice() {
                [only] => Some(only),
                _ => None,
            },
            Relays::Disabled | Relays::IrohPublic => None,
        }
    }
}

/// A setting the server will not start with, named by its variable.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("{variable}: {problem}")]
pub(crate) struct ConfigError {
    pub variable: &'static str,
    pub problem: String,
}

impl ConfigError {
    fn new(variable: &'static str, problem: impl Into<String>) -> Self {
        ConfigError { variable, problem: problem.into() }
    }
}

pub(crate) const MODE: &str = "PYLON_MODE";
pub(crate) const SERVER_NAME: &str = "PYLON_SERVER_NAME";
pub(crate) const DATABASE_URL: &str = "PYLON_DATABASE_URL";
pub(crate) const IROH_SECRET_KEY: &str = "PYLON_IROH_SECRET_KEY";
pub(crate) const SESSION_SIGNING_KEY: &str = "PYLON_SESSION_SIGNING_KEY";
pub(crate) const OIDC_ISSUER: &str = "PYLON_OIDC_ISSUER";
pub(crate) const WEB_CLIENT_IDS: &str = "PYLON_WEB_CLIENT_IDS";
pub(crate) const STATION_CLIENT_ID: &str = "PYLON_STATION_CLIENT_ID";
pub(crate) const STATION_REDIRECT_MODE: &str = "PYLON_STATION_REDIRECT_MODE";
pub(crate) const STATION_PUBLIC_CLIENT_SECRET: &str = "PYLON_STATION_PUBLIC_CLIENT_SECRET";
pub(crate) const WEB_ORIGINS: &str = "PYLON_WEB_ORIGINS";
pub(crate) const ADVERTISED_ADDRESSES: &str = "PYLON_ADVERTISED_ADDRESSES";
pub(crate) const RELAYS: &str = "PYLON_RELAYS";
pub(crate) const HTTP_PORT: &str = "PYLON_HTTP_PORT";
pub(crate) const IROH_PORT: &str = "PYLON_IROH_PORT";
pub(crate) const LOG_FILTER: &str = "RUST_LOG";

/// What the server logs when `RUST_LOG` is not set.
const DEFAULT_LOG_FILTER: &str = "info";
/// What `PYLON_RELAYS` calls iroh's public relays.
const IROH_PUBLIC_RELAYS: &str = "iroh-public";
/// What `PYLON_RELAYS` says for a server that uses no relay.
const NO_RELAYS: &str = "disabled";
/// What a server in development calls itself when `PYLON_SERVER_NAME` is not set.
const DEVELOPMENT_NAME: &str = "Pylon development server";

/// The value of the process's environment variable `variable`, or None when it is not set.
fn environment_variable(variable: &'static str) -> Result<Option<String>, ConfigError> {
    match std::env::var(variable) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(ConfigError::new(variable, "is not valid UTF-8")),
    }
}

/// What the server logs, from `RUST_LOG` in the process's environment. It is read apart from
/// the other settings, and before them, because the log must be set up to report them.
pub(crate) fn log_filter_from_environment() -> Result<EnvFilter, ConfigError> {
    log_filter(environment_variable(LOG_FILTER)?.as_deref())
}

/// What the server logs: `directives`, as tracing-subscriber reads them, or [`DEFAULT_LOG_FILTER`]
/// when `RUST_LOG` is not set.
fn log_filter(directives: Option<&str>) -> Result<EnvFilter, ConfigError> {
    match directives {
        None => Ok(default_log_filter()),
        Some(directives) => EnvFilter::try_new(directives)
            .map_err(|error| ConfigError::new(LOG_FILTER, format!("{directives:?} does not read as what to log: {error}"))),
    }
}

/// What the server logs when `RUST_LOG` is not set, and until a refused setting has been reported.
pub(crate) fn default_log_filter() -> EnvFilter {
    EnvFilter::new(DEFAULT_LOG_FILTER)
}

impl Config {
    /// Reads the settings from the process's environment.
    pub fn from_environment() -> Result<Config, ConfigError> {
        Config::read(environment_variable)
    }

    /// Reads the settings through `lookup`, which gives each variable's value, or None when it
    /// is not set.
    fn read(lookup: impl Fn(&'static str) -> Result<Option<String>, ConfigError>) -> Result<Config, ConfigError> {
        let mode = match lookup(MODE)?.as_deref() {
            None | Some("production") => Mode::Production,
            Some("development") => Mode::Development,
            Some(other) => return Err(ConfigError::new(MODE, format!("is {other:?}, not production or development"))),
        };
        let required = |variable: &'static str| -> Result<String, ConfigError> {
            match lookup(variable)? {
                Some(value) if !value.trim().is_empty() => Ok(value),
                Some(_) => Err(ConfigError::new(variable, "is empty")),
                None => Err(ConfigError::new(variable, "is not set")),
            }
        };
        // Set in production; in development, given a default when not set.
        let required_in_production = |variable: &'static str| -> Result<Option<String>, ConfigError> {
            match mode {
                Mode::Production => required(variable).map(Some),
                Mode::Development => match lookup(variable)? {
                    Some(value) if value.trim().is_empty() => Err(ConfigError::new(variable, "is empty")),
                    value => Ok(value),
                },
            }
        };

        let name = required_in_production(SERVER_NAME)?.unwrap_or_else(|| DEVELOPMENT_NAME.to_owned());
        let application_address = lookup("PYLON_APPLICATION_ADDRESS")?.unwrap_or_else(|| "koinon.cloud".into());
        let application_address = koinon_commons::authority::HostName::from_typed(&application_address)
            .map_err(|error| ConfigError::new("PYLON_APPLICATION_ADDRESS", error.to_string()))?
            .as_str()
            .to_owned();
        let database = Database::parse(&required(DATABASE_URL)?)?;
        let iroh_secret_key = match required_in_production(IROH_SECRET_KEY)? {
            Some(text) => parse_secret_key(&text)?,
            None => {
                warn!("{IROH_SECRET_KEY} is not set: this development server has a new iroh key, and so a new identity, at every start");
                SecretKey::generate()
            }
        };
        let session_keys = match required_in_production(SESSION_SIGNING_KEY)? {
            Some(pem) => SigningKeys::from_pem(&pem)
                .map_err(|error| ConfigError::new(SESSION_SIGNING_KEY, format!("is not an RSA private key in PEM: {error}")))?,
            None => {
                warn!("{SESSION_SIGNING_KEY} is not set: this development server signs sessions with a key made now, so every session ends when it stops");
                SigningKeys::generate().map_err(|error| ConfigError::new(SESSION_SIGNING_KEY, format!("no key could be made: {error}")))?
            }
        };
        let provider = Provider {
            station_public_client_secret: lookup(STATION_PUBLIC_CLIENT_SECRET)?
                .map(|value| Box::new(koinon_pylon_protocol::rest::PublicClientSecret::new(value))),
            issuer: parse_issuer(&required(OIDC_ISSUER)?)?,
            web_client_ids: parse_list(WEB_CLIENT_IDS, &required(WEB_CLIENT_IDS)?, |id| Ok(id.to_owned()))?,
            station_client_id: required(STATION_CLIENT_ID)?.trim().to_owned(),
            station_redirect_mode: match lookup(STATION_REDIRECT_MODE)?.as_deref() {
                None | Some("custom_scheme") => koinon_pylon_protocol::rest::StationRedirectMode::CustomScheme,
                Some("loopback") => koinon_pylon_protocol::rest::StationRedirectMode::Loopback,
                Some(_) => return Err(ConfigError::new(STATION_REDIRECT_MODE, "must be custom_scheme or loopback")),
            },
        };
        if let Some(value) = &provider.station_public_client_secret {
            if provider.station_redirect_mode != koinon_pylon_protocol::rest::StationRedirectMode::Loopback
                || value.as_str().trim().is_empty()
            {
                return Err(ConfigError::new(STATION_PUBLIC_CLIENT_SECRET, "requires explicit loopback mode and a nonempty public desktop-client value; never use a confidential web-client secret"));
            }
            warn!("{STATION_PUBLIC_CLIENT_SECRET} is deliberately published in discovery for desktop clients; it must not contain a confidential credential");
        }
        let web_origins = match lookup(WEB_ORIGINS)? {
            Some(text) => parse_list(WEB_ORIGINS, &text, parse_origin)?,
            None => Vec::new(),
        };
        let advertised_addresses = match lookup(ADVERTISED_ADDRESSES)? {
            Some(text) => parse_list(ADVERTISED_ADDRESSES, &text, |address| {
                SocketAddr::from_str(address).map_err(|_| format!("{address:?} is not an IP address and a port"))
            })?,
            None => Vec::new(),
        };
        let relays = match required_in_production(RELAYS)? {
            Some(text) => Relays::parse(&text)?,
            None => Relays::IrohPublic,
        };
        Ok(Config {
            mode,
            name: name.trim().to_owned(),
            application_address,
            database,
            iroh_secret_key,
            session_keys,
            provider,
            web_origins,
            advertised_addresses,
            relays,
            http_port: parse_port(HTTP_PORT, lookup(HTTP_PORT)?, 8080)?,
            iroh_port: parse_port(IROH_PORT, lookup(IROH_PORT)?, 4433)?,
        })
    }
}

impl Database {
    /// A Postgres URL (`postgres://` or `postgresql://`), `sqlite:` followed by a file's path,
    /// or `sqlite::memory:`.
    fn parse(url: &str) -> Result<Database, ConfigError> {
        let url = url.trim();
        if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            Ok(Database::Postgres(url.to_owned()))
        } else if url == "sqlite::memory:" {
            Ok(Database::SqliteMemory)
        } else if let Some(path) = url.strip_prefix("sqlite:").filter(|path| !path.is_empty()) {
            Ok(Database::SqliteFile(path.to_owned()))
        } else {
            Err(ConfigError::new(
                DATABASE_URL,
                "is neither a Postgres URL (postgres:// or postgresql://), sqlite: followed by a file's path, nor sqlite::memory:",
            ))
        }
    }
}

impl Relays {
    /// `disabled`, `iroh-public`, or a list of relays of the server's own by their URLs.
    ///
    /// `iroh-public` listed beside a relay of the server's own is refused, because the server
    /// could not do what the list asks. iroh measures relays first by QUIC address discovery,
    /// and stops measuring as soon as enough of iroh's public relays have answered it, so given
    /// both it would never home on a relay of the server's own, which serves none, and the
    /// well-known document would never send a station to it.
    fn parse(text: &str) -> Result<Relays, ConfigError> {
        if text.trim() == NO_RELAYS {
            return Ok(Relays::Disabled);
        }
        // Each item is a relay of the server's own, or None for iroh's public relays.
        let listed = parse_list(RELAYS, text, |relay| match relay {
            IROH_PUBLIC_RELAYS => Ok(None),
            url => RelayUrl::from_str(url).map(Some).map_err(|_| format!("{url:?} is neither a relay's URL nor {IROH_PUBLIC_RELAYS}")),
        })?;
        let own: Vec<RelayUrl> = listed.iter().flatten().cloned().collect();
        if own.is_empty() {
            return Ok(Relays::IrohPublic);
        }
        if own.len() < listed.len() {
            return Err(ConfigError::new(
                RELAYS,
                format!(
                    "lists {IROH_PUBLIC_RELAYS} beside a relay of the server's own: iroh 1.4.2 never homes the server on its own relay \
                     while iroh's public relays are listed beside it, so the well-known document would never name that relay, and no \
                     station would dial the server through it. List the server's own relays alone, or {IROH_PUBLIC_RELAYS} alone."
                ),
            ));
        }
        Ok(Relays::Own(own))
    }
}

/// A list of comma-separated items, each checked by `parse`. Spaces around an item are not
/// part of it, and an empty item is refused.
fn parse_list<T>(variable: &'static str, text: &str, parse: impl Fn(&str) -> Result<T, String>) -> Result<Vec<T>, ConfigError> {
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    text.split(',')
        .map(str::trim)
        .map(|item| match item {
            "" => Err(ConfigError::new(variable, "has an empty item between commas")),
            item => parse(item).map_err(|problem| ConfigError::new(variable, problem)),
        })
        .collect()
}

/// The secret half of an iroh key, as 64 lower-case hexadecimal digits: the same text the
/// protocol writes a public key in.
fn parse_secret_key(text: &str) -> Result<SecretKey, ConfigError> {
    let text = text.trim();
    let digits: Option<Vec<u8>> = (text.len() == 64)
        .then(|| text.as_bytes().chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()).collect())
        .flatten();
    match digits.and_then(|bytes| <[u8; 32]>::try_from(bytes).ok()) {
        Some(bytes) if text.bytes().all(|digit| !digit.is_ascii_uppercase()) => Ok(SecretKey::from_bytes(&bytes)),
        _ => Err(ConfigError::new(IROH_SECRET_KEY, "is not 64 lower-case hexadecimal digits")),
    }
}

/// An issuer is an HTTPS URL; plain HTTP is taken only on the loopback address, where a
/// provider runs for a test. It is compared with a token's `iss` exactly, so a trailing slash
/// is refused rather than guessed at.
fn parse_issuer(text: &str) -> Result<String, ConfigError> {
    let issuer = text.trim();
    let loopback = issuer == "http://127.0.0.1" || issuer.starts_with("http://127.0.0.1:");
    let secure = issuer.starts_with("https://") || loopback;
    if !secure || issuer.ends_with('/') || issuer.contains(char::is_whitespace) {
        return Err(ConfigError::new(OIDC_ISSUER, format!("{issuer:?} is not an https URL without a trailing slash")));
    }
    Ok(issuer.to_owned())
}

/// An origin as a browser sends it: a scheme, a host and an optional port, with no path.
fn parse_origin(origin: &str) -> Result<HeaderValue, String> {
    let host = origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://"));
    let refused = || format!("{origin:?} is not an origin: a scheme of http or https and a host, with no path");
    match host {
        Some(host) if !host.is_empty() && !host.contains(['/', '?', '#', ' ']) => HeaderValue::from_str(origin).map_err(|_| refused()),
        _ => Err(refused()),
    }
}

fn parse_port(variable: &'static str, value: Option<String>, default: u16) -> Result<u16, ConfigError> {
    match value {
        None => Ok(default),
        Some(text) => text.trim().parse().map_err(|_| ConfigError::new(variable, format!("{text:?} is not a port number"))),
    }
}
