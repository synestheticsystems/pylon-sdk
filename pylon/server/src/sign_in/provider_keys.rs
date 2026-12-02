//! The identity provider's signing keys, which the server checks ID tokens against: read from
//! the JSON web key set the provider's discovery document names, kept, and read again when a
//! token names a key the server does not hold, as when the provider rotates its keys.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use jsonwebtoken::DecodingKey;
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock};

/// How soon after one reading of the provider's keys another may be made for a key the server
/// does not hold, so that tokens naming made-up keys cannot make the server read them on every
/// request.
const REREAD_INTERVAL: Duration = Duration::from_secs(30);

/// Why the provider's key for a token could not be had.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ProviderKeyError {
    #[error("the identity provider could not be asked for its keys: {0}")]
    Unreachable(#[from] reqwest::Error),
    #[error("the identity provider's discovery document names the issuer {named:?}, not {expected:?}")]
    OtherIssuer { named: String, expected: String },
    #[error("the identity provider publishes no RSA signing key the server can read")]
    NoUsableKey,
    #[error("the identity provider publishes no key {0:?}")]
    UnknownKey(String),
}

/// The keys of the provider whose tokens carry `issuer` as their `iss`.
pub(crate) struct ProviderKeys {
    issuer: String,
    http: reqwest::Client,
    /// Where the provider publishes its keys, once its discovery document has been read.
    jwks_uri: Mutex<Option<String>>,
    /// The keys last read, by their `kid`.
    keys: RwLock<HashMap<String, DecodingKey>>,
    /// When the keys were last read; the lock is held while they are read again, so that
    /// tokens that arrive together cause one reading.
    last_read: Mutex<Option<Instant>>,
}

/// The part of a discovery document the server reads (OpenID Connect Discovery 1.0, section 3).
#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    jwks_uri: String,
}

/// A JSON web key set (RFC 7517, section 5).
#[derive(Deserialize)]
struct KeySet {
    keys: Vec<Key>,
}

/// One key of the set. A key of another type, for another use, or without an id is not one
/// the server checks a token against.
#[derive(Deserialize)]
struct Key {
    kty: String,
    #[serde(default, rename = "use")]
    usage: Option<String>,
    kid: Option<String>,
    n: Option<String>,
    e: Option<String>,
}

impl ProviderKeys {
    pub fn new(issuer: String, http: reqwest::Client) -> Self {
        ProviderKeys { issuer, http, jwks_uri: Mutex::new(None), keys: RwLock::new(HashMap::new()), last_read: Mutex::new(None) }
    }

    /// The key whose id is `kid`, read from the provider when the server does not hold it.
    pub async fn key(&self, kid: &str) -> Result<DecodingKey, ProviderKeyError> {
        if let Some(key) = self.keys.read().await.get(kid) {
            return Ok(key.clone());
        }
        let mut last_read = self.last_read.lock().await;
        // Another request may have read the keys while this one waited for the lock.
        if let Some(key) = self.keys.read().await.get(kid) {
            return Ok(key.clone());
        }
        if last_read.is_none_or(|read| read.elapsed() >= REREAD_INTERVAL) {
            let keys = self.read_keys().await?;
            *last_read = Some(Instant::now());
            *self.keys.write().await = keys;
        }
        self.keys.read().await.get(kid).cloned().ok_or_else(|| ProviderKeyError::UnknownKey(kid.to_owned()))
    }

    /// Reads the provider's key set, from where its discovery document says.
    async fn read_keys(&self) -> Result<HashMap<String, DecodingKey>, ProviderKeyError> {
        let jwks_uri = self.jwks_uri().await?;
        let set: KeySet = self.http.get(&jwks_uri).send().await?.error_for_status()?.json().await?;
        let keys: HashMap<String, DecodingKey> = set
            .keys
            .into_iter()
            .filter(|key| key.kty == "RSA" && key.usage.as_deref().is_none_or(|usage| usage == "sig"))
            .filter_map(|key| {
                let (kid, n, e) = (key.kid?, key.n?, key.e?);
                DecodingKey::from_rsa_components(&n, &e).ok().map(|decoding| (kid, decoding))
            })
            .collect();
        if keys.is_empty() {
            return Err(ProviderKeyError::NoUsableKey);
        }
        Ok(keys)
    }

    /// Where the provider publishes its keys, from its discovery document, which must name the
    /// issuer the server was given (OpenID Connect Discovery 1.0, section 4.3).
    async fn jwks_uri(&self) -> Result<String, ProviderKeyError> {
        let mut known = self.jwks_uri.lock().await;
        if let Some(jwks_uri) = known.as_ref() {
            return Ok(jwks_uri.clone());
        }
        let url = format!("{}/.well-known/openid-configuration", self.issuer);
        let discovery: Discovery = self.http.get(&url).send().await?.error_for_status()?.json().await?;
        if discovery.issuer != self.issuer {
            return Err(ProviderKeyError::OtherIssuer { named: discovery.issuer, expected: self.issuer.clone() });
        }
        *known = Some(discovery.jwks_uri.clone());
        Ok(discovery.jwks_uri)
    }
}
