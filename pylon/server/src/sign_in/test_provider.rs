//! An identity provider for tests, on the loopback address: it publishes a discovery document
//! and one RSA key, and signs the ID tokens a test asks for, as a real provider's token endpoint
//! would give them to the web app or a station.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::{routing::get, Json, Router};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::{json, Value};

use super::id_token::IdTokenChecker;
use crate::test_keys;

/// The id under which the provider publishes its key.
const KEY_ID: &str = "test-key";

pub(crate) struct TestProvider {
    pub issuer: String,
    serving: tokio::task::JoinHandle<()>,
}

impl Drop for TestProvider {
    fn drop(&mut self) {
        self.serving.abort();
    }
}

impl TestProvider {
    /// Starts serving the provider's documents on a port of the loopback address.
    pub async fn start() -> TestProvider {
        super::install_crypto_provider();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let key = test_keys::provider_key();
        let discovery = json!({ "issuer": issuer, "jwks_uri": format!("{issuer}/keys") });
        let keys = json!({ "keys": [
            { "kty": "EC", "kid": "an-ec-key", "crv": "P-256", "x": "x", "y": "y" },
            { "kty": "RSA", "use": "sig", "alg": "RS256", "kid": KEY_ID, "n": key.modulus, "e": key.exponent },
        ] });
        let routes = Router::new()
            .route("/.well-known/openid-configuration", get(move || async move { Json(discovery) }))
            .route("/keys", get(move || async move { Json(keys) }));
        let serving = tokio::spawn(async move {
            axum::serve(listener, routes).await.unwrap();
        });
        TestProvider { issuer, serving }
    }

    /// A checker of this provider's ID tokens, which has accepted none yet.
    pub fn checker(&self) -> IdTokenChecker {
        IdTokenChecker::new(self.issuer.clone(), super::http_client().unwrap())
    }

    /// The claims of a token that passes every check: issued now to `client`, for the sign-in
    /// sent with `nonce`, naming the account `subject`.
    pub fn claims(&self, client: &str, nonce: &str, subject: &str) -> Value {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        json!({
            "iss": self.issuer,
            "aud": client,
            "sub": subject,
            "iat": now,
            "exp": now + 600,
            "nonce": nonce,
            "name": "Ada Lovelace",
            "email": "ada@example.com",
        })
    }

    /// `claims`, signed by the provider's key.
    pub fn id_token(&self, claims: &Value) -> String {
        sign(claims, KEY_ID, &test_keys::provider_key().private_pem)
    }

    /// `claims`, signed by the provider's key but naming the key `kid`.
    pub fn id_token_with_kid(&self, claims: &Value, kid: &str) -> String {
        sign(claims, kid, &test_keys::provider_key().private_pem)
    }

    /// `claims`, signed by another key under the provider's key id.
    pub fn id_token_signed_by(&self, claims: &Value, private_pem: &str) -> String {
        sign(claims, KEY_ID, private_pem)
    }
}

fn sign(claims: &Value, kid: &str, private_pem: &str) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_owned());
    encode(&header, claims, &EncodingKey::from_rsa_pem(private_pem.as_bytes()).unwrap()).unwrap()
}
