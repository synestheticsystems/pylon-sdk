//! The server's own session tokens: minted for a person whose ID token it accepted, presented by
//! the web app as the bearer of its requests to the API, and by the web app's Ankurah node in
//! each request it sends over the websocket, where the node's policy agent checks it. Minting
//! them with Ankurah's own signing keys is what lets the one token serve both.

use ankurah::EntityId;
use ankurah_jwt_auth::{AuthError, Duration, JwtClaims, SigningKeys};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use koinon_pylon_protocol::rest::{Person, Session};
use serde::Deserialize;

use super::id_token::Verified;

/// The role every person's session holds; the policy grants it what a signed-in person reads.
pub(crate) const PERSON_ROLE: &str = "person";

/// How long a session lasts. There is no renewal: the web app signs the person in again, which
/// the provider usually does without asking them while their sign-in there lasts.
const SESSION_HOURS: u64 = 12;

/// Why a session token is not accepted.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SessionRefused {
    #[error("the session token was not signed by this server, or has expired: {0}")]
    Invalid(#[source] AuthError),
    #[error("the session token names no person")]
    NoPerson,
}

/// Mints a session for the person `principal`, whom `verified` describes.
pub(crate) fn mint(keys: &SigningKeys, principal: EntityId, verified: &Verified) -> Result<Session, AuthError> {
    let claims = JwtClaims {
        sub: principal.to_base64(),
        roles: vec![PERSON_ROLE.to_owned()],
        // The claims have no way to say that the provider gave no email; the policy reads none,
        // so an empty one stands for it.
        email: verified.email.clone().unwrap_or_default(),
        name: verified.name.clone(),
        custom: serde_json::Map::new(),
    };
    let token = keys.sign(&claims, Duration::from_hours(SESSION_HOURS))?;
    let expires_ms = expiry_ms(&token)?;
    Ok(Session { token, expires_ms, person: Person { name: verified.name.clone(), email: verified.email.clone() } })
}

/// The principal a session token names, when this server signed it, it has not expired, and
/// it is a person's.
pub(crate) fn principal_of(keys: &SigningKeys, token: &str) -> Result<EntityId, SessionRefused> {
    let claims = keys.verify(token).map_err(SessionRefused::Invalid)?;
    if !claims.roles.iter().any(|role| role == PERSON_ROLE) {
        return Err(SessionRefused::NoPerson);
    }
    EntityId::from_base64(&claims.sub).map_err(|_| SessionRefused::NoPerson)
}

/// When a token just signed expires, in milliseconds since the Unix epoch: its `exp`, which the
/// signing library sets from its own clock.
fn expiry_ms(token: &str) -> Result<i64, AuthError> {
    #[derive(Deserialize)]
    struct Expiry {
        exp: i64,
    }
    let unreadable = || AuthError::Signing("the token just signed carries no expiry that reads".into());
    let payload = token.split('.').nth(1).ok_or_else(unreadable)?;
    let json = URL_SAFE_NO_PAD.decode(payload).map_err(|_| unreadable())?;
    let Expiry { exp } = serde_json::from_slice(&json).map_err(|_| unreadable())?;
    exp.checked_mul(1000).ok_or_else(unreadable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_keys;

    fn verified() -> Verified {
        Verified { subject: "person-1".into(), name: Some("Ada Lovelace".into()), email: None }
    }

    #[test]
    fn a_minted_session_names_its_person_until_it_expires() {
        let keys = test_keys::session_keys();
        let principal = EntityId::from_bytes([5; 32]);
        let now_ms = i64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()).unwrap();

        let session = mint(&keys, principal, &verified()).unwrap();

        assert_eq!(principal_of(&keys, &session.token).unwrap(), principal);
        assert_eq!(session.person, Person { name: Some("Ada Lovelace".into()), email: None });
        let lifetime_ms = session.expires_ms - now_ms;
        assert!(
            (SESSION_HOURS as i64 * 3_600_000 - 5_000..=SESSION_HOURS as i64 * 3_600_000 + 5_000).contains(&lifetime_ms),
            "{lifetime_ms}"
        );
    }

    #[test]
    fn a_token_another_key_signed_is_refused() {
        let other = SigningKeys::from_pem(&test_keys::provider_key().private_pem).unwrap();
        let session = mint(&other, EntityId::from_bytes([5; 32]), &verified()).unwrap();
        assert!(matches!(principal_of(&test_keys::session_keys(), &session.token), Err(SessionRefused::Invalid(_))));
    }

    #[test]
    fn a_token_this_server_signed_for_no_person_is_refused() {
        let keys = test_keys::session_keys();
        let claims = JwtClaims {
            sub: "guest".into(),
            roles: vec!["guest".into()],
            email: String::new(),
            name: None,
            custom: serde_json::Map::new(),
        };
        let token = keys.sign(&claims, Duration::from_hours(1)).unwrap();
        assert!(matches!(principal_of(&keys, &token), Err(SessionRefused::NoPerson)));
    }
}
