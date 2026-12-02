use serde::{Deserialize, Serialize};

/// A person's sign-in to the web app, handed to the server at [`super::SESSION_PATH`] so that
/// the server issues a session token of its own. The web app gets the ID token itself, from
/// the identity provider, by OpenID Connect's authorization code flow with PKCE in the
/// browser. The server checks the token once: its signature by the keys the provider
/// publishes, its issuer, its audience (the web app's client id), its expiry, and that it
/// carries this nonce. A token that fails a check, or that the server has accepted before, is
/// refused as `credential_refused`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRequest {
    /// The ID token, as the provider's token endpoint gave it.
    pub id_token: String,
    /// The nonce the web app sent in its authorization request, which the token carries.
    pub nonce: String,
}

/// The answer to a [`SessionRequest`]: the server's own token for the person, which the web
/// app presents as the bearer of each request to the API, and in each request its Ankurah
/// node sends over the websocket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub token: String,
    /// When the token expires, in milliseconds since the Unix epoch. The person then signs in
    /// again.
    pub expires_ms: i64,
    pub person: Person,
}

/// The words by which the web app tells that the server refused a person's session, so that it
/// has the person sign in again rather than show a read that failed: how the server's Ankurah
/// node begins its answer to a request that the web app's node sends over the websocket at
/// [`super::WEBSOCKET_PATH`] with a session token the server does not accept, one it did not
/// sign, as after it changes its signing key, or one that has expired. The words are Ankurah's,
/// not this protocol's: Ankurah's check of a request words its refusal so, its JWT agent's check
/// of the token adds the second clause, and the websocket carries the answer as text alone. The
/// server and the web app are built with the one revision of Ankurah that the workspace pins,
/// and the server's tests send its node a token another key signed and expect these words, so
/// that a revision that words the refusal otherwise fails there rather than in the web app.
pub const SESSION_REFUSED_ON_WEBSOCKET: &str = "Validation failed: JWT verification failed";

/// Who signed in, as the identity provider's ID token named them, for the web app or a
/// station to show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Person {
    /// The token's `name`. None when the provider gave none.
    pub name: Option<String>,
    /// The token's `email`. None when the provider gave none.
    pub email: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_session_request_has_this_json_shape_and_takes_no_other_field() {
        let request = SessionRequest { id_token: "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln".into(), nonce: "n-0S6_WzA2Mj".into() };
        let value = json!({ "id_token": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln", "nonce": "n-0S6_WzA2Mj" });
        assert_eq!(serde_json::to_value(&request).unwrap(), value);
        assert_eq!(serde_json::from_value::<SessionRequest>(value).unwrap(), request);

        let refused = json!({ "id_token": "t", "nonce": "n", "client_id": "c" });
        assert!(serde_json::from_value::<SessionRequest>(refused).is_err());
    }

    #[test]
    fn a_session_has_this_json_shape() {
        let session = Session {
            token: "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJwcmluY2lwYWwifQ.c2ln".into(),
            expires_ms: 1_794_643_200_000,
            person: Person { name: Some("Ada Lovelace".into()), email: None },
        };
        let value = json!({
            "token": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJwcmluY2lwYWwifQ.c2ln",
            "expires_ms": 1_794_643_200_000i64,
            "person": { "name": "Ada Lovelace", "email": null },
        });
        assert_eq!(serde_json::to_value(&session).unwrap(), value);
        assert_eq!(serde_json::from_value::<Session>(value).unwrap(), session);
    }
}
