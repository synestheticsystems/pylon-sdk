//! Checking an ID token from the identity provider, as OpenID Connect Core 1.0 asks of a client
//! in section 3.1.3.7: its signature by one of the provider's published keys, its issuer, its
//! audience, its expiry and the time it was issued, and the nonce of the sign-in it answers.
//! Each token is accepted once; the server remembers it until it expires.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use jsonwebtoken::{decode, decode_header, Algorithm, Validation};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::provider_keys::{ProviderKeyError, ProviderKeys};

/// How far the provider's clock and the server's may disagree, in seconds, for each check of
/// a time the token carries.
const CLOCK_SKEW_SECONDS: u64 = 60;

/// A person, as an ID token the server accepted names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Verified {
    /// The token's `sub`: the person's account at the provider, which never changes.
    pub subject: String,
    pub name: Option<String>,
    pub email: Option<String>,
}

/// Why the server does not accept an ID token: the person signs in again.
#[derive(Debug, thiserror::Error)]
pub(crate) enum TokenRefused {
    #[error("the ID token does not read as one: {0}")]
    Malformed(#[source] jsonwebtoken::errors::Error),
    #[error("the ID token names no signing key")]
    NoKeyId,
    #[error("the ID token fails a check of its signature, issuer, audience or times: {0}")]
    Invalid(#[source] jsonwebtoken::errors::Error),
    #[error("the ID token was issued to a client the server does not take sign-ins from here")]
    OtherAudience,
    #[error("the ID token was issued later than now")]
    IssuedInTheFuture,
    #[error("the ID token was issued for another sign-in: it does not carry this sign-in's nonce")]
    OtherNonce,
    #[error("the ID token was accepted once already")]
    AcceptedBefore,
}

/// Why an ID token could not be checked.
#[derive(Debug, thiserror::Error)]
pub(crate) enum CheckError {
    #[error(transparent)]
    Refused(#[from] TokenRefused),
    /// The provider's keys could not be had, so the token is neither accepted nor refused.
    #[error(transparent)]
    ProviderKeys(ProviderKeyError),
}

impl From<ProviderKeyError> for CheckError {
    fn from(error: ProviderKeyError) -> Self {
        match error {
            // A key the provider does not publish signed nothing it vouches for.
            ProviderKeyError::UnknownKey(_) => {
                CheckError::Refused(TokenRefused::Invalid(jsonwebtoken::errors::ErrorKind::InvalidSignature.into()))
            }
            other => CheckError::ProviderKeys(other),
        }
    }
}

/// The claims the server reads. The library checks `exp`, `nbf`, `iss` and `aud`; the rest
/// are checked here.
#[derive(Deserialize)]
struct Claims {
    sub: String,
    exp: u64,
    iat: Option<u64>,
    aud: Audience,
    azp: Option<String>,
    nonce: Option<String>,
    name: Option<String>,
    email: Option<String>,
}

/// The `aud` claim, which may be one client or several.
#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Several(Vec<String>),
}

/// Checks the ID tokens of one provider, and remembers those it has accepted.
pub(crate) struct IdTokenChecker {
    issuer: String,
    keys: ProviderKeys,
    accepted: AcceptedTokens,
}

impl IdTokenChecker {
    pub fn new(issuer: String, http: reqwest::Client) -> Self {
        IdTokenChecker { keys: ProviderKeys::new(issuer.clone(), http), issuer, accepted: AcceptedTokens::default() }
    }

    /// Checks `id_token`, issued to one of `clients`, against the `nonce` of the sign-in it
    /// answers, and accepts it, once.
    pub async fn check(&self, id_token: &str, nonce: &str, clients: &[String]) -> Result<Verified, CheckError> {
        let header = decode_header(id_token).map_err(TokenRefused::Malformed)?;
        let kid = header.kid.ok_or(TokenRefused::NoKeyId)?;
        let key = self.keys.key(&kid).await?;

        // The algorithm is fixed, never read from the token, so that no token can choose to
        // be checked as something other than an RSA signature.
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(clients);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.validate_nbf = true;
        validation.leeway = CLOCK_SKEW_SECONDS;
        let claims = decode::<Claims>(id_token, &key, &validation).map_err(TokenRefused::Invalid)?.claims;

        // The library asks only that the audience include one of the clients; a token that also
        // names a client the server does not know of was issued for that client too
        // (section 3.1.3.7, item 3), and an authorized party must be one of the clients (item 5).
        let audience = match claims.aud {
            Audience::One(client) => vec![client],
            Audience::Several(audience) => audience,
        };
        let trusted = |client: &String| clients.contains(client);
        if audience.is_empty() || !audience.iter().all(trusted) || claims.azp.as_ref().is_some_and(|party| !trusted(party)) {
            return Err(TokenRefused::OtherAudience.into());
        }
        let now = unix_seconds();
        if claims.iat.is_some_and(|issued| issued > now.saturating_add(CLOCK_SKEW_SECONDS)) {
            return Err(TokenRefused::IssuedInTheFuture.into());
        }
        if claims.nonce.as_deref() != Some(nonce) {
            return Err(TokenRefused::OtherNonce.into());
        }
        if !self.accepted.accept(id_token, claims.exp.saturating_add(CLOCK_SKEW_SECONDS), now) {
            return Err(TokenRefused::AcceptedBefore.into());
        }
        Ok(Verified { subject: claims.sub, name: claims.name, email: claims.email })
    }
}

/// The ID tokens accepted and not yet expired, each by the SHA-256 of its text, with the time
/// after which the library would refuse it anyway. A token is forgotten once that time has
/// passed, so the set holds only the tokens of the last hour or so.
#[derive(Default)]
struct AcceptedTokens {
    tokens: Mutex<HashMap<[u8; 32], u64>>,
}

impl AcceptedTokens {
    /// Records `token`, refused after `refused_after`, unless it was recorded before.
    fn accept(&self, token: &str, refused_after: u64, now: u64) -> bool {
        // Each change leaves the map whole, so a panic while it was held left nothing to repair.
        let mut tokens = self.tokens.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        tokens.retain(|_, refused_after| *refused_after >= now);
        tokens.insert(Sha256::digest(token).into(), refused_after).is_none()
    }
}

/// This moment, in whole seconds since the Unix epoch, as a token's times are written.
fn unix_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign_in::test_provider::TestProvider;
    use serde_json::{json, Value};

    const CLIENT: &str = "app_web";
    const NONCE: &str = "n-0S6_WzA2Mj";

    async fn checked(provider: &TestProvider, claims: Value) -> Result<Verified, CheckError> {
        provider.checker().check(&provider.id_token(&claims), NONCE, &[CLIENT.to_owned()]).await
    }

    fn refusal(checked: Result<Verified, CheckError>) -> TokenRefused {
        match checked {
            Err(CheckError::Refused(refused)) => refused,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_token_that_passes_every_check_names_the_person() {
        let provider = TestProvider::start().await;
        let verified = checked(&provider, provider.claims(CLIENT, NONCE, "person-1")).await.unwrap();
        assert_eq!(
            verified,
            Verified { subject: "person-1".into(), name: Some("Ada Lovelace".into()), email: Some("ada@example.com".into()) }
        );
    }

    #[tokio::test]
    async fn the_same_token_is_accepted_once() {
        let provider = TestProvider::start().await;
        let checker = provider.checker();
        let token = provider.id_token(&provider.claims(CLIENT, NONCE, "person-1"));
        checker.check(&token, NONCE, &[CLIENT.to_owned()]).await.unwrap();

        let again = checker.check(&token, NONCE, &[CLIENT.to_owned()]).await;

        assert!(matches!(refusal(again), TokenRefused::AcceptedBefore));
    }

    #[tokio::test]
    async fn a_token_that_fails_any_check_is_refused() {
        let provider = TestProvider::start().await;
        let now = unix_seconds();
        let changes: [(&str, Value); 9] = [
            ("iss", json!("https://elsewhere.example")),
            ("aud", json!("app_other")),
            ("aud", json!([CLIENT, "app_other"])),
            ("azp", json!("app_other")),
            ("exp", json!(now - 3600)),
            ("nbf", json!(now + 3600)),
            ("iat", json!(now + 3600)),
            ("nonce", json!("another sign-in")),
            ("sub", Value::Null),
        ];
        for (claim, value) in changes {
            let mut claims = provider.claims(CLIENT, NONCE, "person-1");
            claims[claim] = value.clone();
            if value.is_null() {
                claims.as_object_mut().unwrap().remove(claim);
            }
            assert!(matches!(checked(&provider, claims).await, Err(CheckError::Refused(_))), "{claim} = {value}");
        }
    }

    #[tokio::test]
    async fn a_token_without_a_nonce_or_signed_by_another_key_is_refused() {
        let provider = TestProvider::start().await;
        let mut claims = provider.claims(CLIENT, NONCE, "person-1");
        claims.as_object_mut().unwrap().remove("nonce");
        assert!(matches!(refusal(checked(&provider, claims).await), TokenRefused::OtherNonce));

        let forged = provider
            .id_token_signed_by(&provider.claims(CLIENT, NONCE, "person-1"), &crate::test_keys::session_keys().private_key_pem().unwrap());
        let refused = provider.checker().check(&forged, NONCE, &[CLIENT.to_owned()]).await;
        assert!(matches!(refusal(refused), TokenRefused::Invalid(_)));
    }

    #[tokio::test]
    async fn a_token_naming_a_key_the_provider_does_not_publish_is_refused() {
        let provider = TestProvider::start().await;
        let token = provider.id_token_with_kid(&provider.claims(CLIENT, NONCE, "person-1"), "rotated-away");
        let refused = provider.checker().check(&token, NONCE, &[CLIENT.to_owned()]).await;
        assert!(matches!(refusal(refused), TokenRefused::Invalid(_)));
    }

    #[test]
    fn an_accepted_token_is_forgotten_once_it_has_expired() {
        let accepted = AcceptedTokens::default();
        assert!(accepted.accept("token", 100, 50));
        assert!(!accepted.accept("token", 100, 99));
        assert!(accepted.accept("other", 200, 150));
        assert_eq!(accepted.tokens.lock().unwrap().len(), 1, "the expired token is no longer held");
        assert!(accepted.accept("token", 100, 150), "an expired token would be refused by its expiry instead");
    }
}
