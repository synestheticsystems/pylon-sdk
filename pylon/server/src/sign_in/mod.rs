//! People signing in with the identity provider the server trusts: in the web app, which trades
//! their ID token for a session of the server's own, and on a station, which hands the server
//! their ID token over its connection so that they can register it. The server checks each ID
//! token once, finds or records the person as a principal, and holds no session with the
//! provider: once a person has a session, nothing they do waits on the provider.

mod id_token;
mod people;
mod provider_keys;
mod session;
#[cfg(test)]
pub(crate) mod test_provider;

use std::time::Duration;

use ankurah::{Context, EntityId};
use ankurah_jwt_auth::{AuthError, SigningKeys};
use iroh::PublicKey;
use koinon_pylon_protocol::{
    rest::{Person, Session, StationSignIn},
    station_sign_in_nonce,
};

pub(crate) use id_token::TokenRefused;
pub(crate) use provider_keys::ProviderKeyError;
pub(crate) use session::SessionRefused;

use self::{
    id_token::{CheckError, IdTokenChecker, Verified},
    people::People,
};
use crate::{config::Provider, records::StoreError};

/// The OpenID Connect scopes a station asks the provider for: enough for the ID token to name
/// the person, by name and email, to the station and the server.
const STATION_OIDC_SCOPES: [&str; 3] = ["openid", "profile", "email"];

/// How long the server waits on the provider for its discovery document or its keys.
const PROVIDER_WAIT: Duration = Duration::from_secs(10);

/// A person whose sign-in the server accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignedIn {
    pub principal: EntityId,
    /// The person as the ID token named them, for the station to show.
    pub person: Person,
}

/// Why a sign-in did not succeed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SignInError {
    /// The ID token is not accepted, and the person signs in again.
    #[error(transparent)]
    Refused(#[from] TokenRefused),
    /// The provider's keys could not be had, so the token could not be checked.
    #[error(transparent)]
    ProviderKeys(#[from] ProviderKeyError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("the session token could not be minted: {0}")]
    Minting(#[from] AuthError),
}

impl From<CheckError> for SignInError {
    fn from(error: CheckError) -> Self {
        match error {
            CheckError::Refused(refused) => SignInError::Refused(refused),
            CheckError::ProviderKeys(error) => SignInError::ProviderKeys(error),
        }
    }
}

/// The server's part in signing people in.
pub(crate) struct SignIn {
    issuer: String,
    web_client_ids: Vec<String>,
    /// The stations' one client, as the list of clients a token check takes.
    station_client_ids: [String; 1],
    station_redirect_mode: koinon_pylon_protocol::rest::StationRedirectMode,
    station_public_client_secret: Option<Box<koinon_pylon_protocol::rest::PublicClientSecret>>,
    /// The server's own key, which the nonce of a station's sign-in ties the sign-in to.
    server_key: PublicKey,
    tokens: IdTokenChecker,
    people: People,
    session_keys: SigningKeys,
}

impl SignIn {
    /// Signs in the people the `provider` names to the server whose key is `server_key`,
    /// recording them through `context`, with sessions that `session_keys` signs.
    pub fn new(provider: &Provider, server_key: PublicKey, http: reqwest::Client, context: Context, session_keys: SigningKeys) -> Self {
        SignIn {
            issuer: provider.issuer.clone(),
            web_client_ids: provider.web_client_ids.clone(),
            station_client_ids: [provider.station_client_id.clone()],
            station_redirect_mode: provider.station_redirect_mode,
            station_public_client_secret: provider.station_public_client_secret.clone(),
            server_key,
            tokens: IdTokenChecker::new(provider.issuer.clone(), http),
            people: People::new(context),
            session_keys,
        }
    }

    /// A person's sign-in to the web app, by the ID token the provider issued to one of the
    /// web app's clients: answered with a session of the server's own.
    pub async fn session(&self, id_token: &str, nonce: &str) -> Result<Session, SignInError> {
        let verified = self.tokens.check(id_token, nonce, &self.web_client_ids).await?;
        let principal = self.people.principal(&self.issuer, &verified).await?;
        Ok(session::mint(&self.session_keys, principal, &verified)?)
    }

    /// A person's sign-in on a station, by the ID token the provider issued to the stations'
    /// client for a sign-in to this server: one whose nonce is the one made from this server's
    /// key and `nonce_seed`. Answered with the person, who may then register the station.
    pub async fn station(&self, id_token: &str, nonce_seed: &str) -> Result<SignedIn, SignInError> {
        let nonce = station_sign_in_nonce(&self.server_key, nonce_seed);
        self.station_nonce(id_token, &nonce).await
    }

    pub async fn station_v2(&self, id_token: &str, nonce_seed: &str, station: &PublicKey) -> Result<SignedIn, SignInError> {
        let nonce = koinon_pylon_protocol::registry_sign_in_nonce(&self.server_key, station, nonce_seed);
        self.station_nonce(id_token, &nonce).await
    }

    async fn station_nonce(&self, id_token: &str, nonce: &str) -> Result<SignedIn, SignInError> {
        let verified = self.tokens.check(id_token, nonce, &self.station_client_ids).await?;
        let principal = self.people.principal(&self.issuer, &verified).await?;
        let Verified { name, email, .. } = verified;
        Ok(SignedIn { principal, person: Person { name, email } })
    }

    /// The principal a session token names.
    pub fn session_principal(&self, token: &str) -> Result<EntityId, SessionRefused> {
        session::principal_of(&self.session_keys, token)
    }

    /// How a station signs a person in to this server, as its well-known document says.
    pub fn station_sign_in(&self) -> StationSignIn {
        StationSignIn {
            public_client_secret: self.station_public_client_secret.clone(),
            redirect_mode: self.station_redirect_mode,
            issuer: self.issuer.clone(),
            client_id: self.station_client_ids[0].clone(),
            oidc_scopes: STATION_OIDC_SCOPES.map(str::to_owned).to_vec(),
        }
    }
}

/// The HTTP client the server reads the provider's documents with, which gives up on a provider
/// that does not answer in time. reqwest brings no crypto provider of its own, and panics when
/// it builds a client before one is installed, so this installs ring's first.
pub(crate) fn http_client() -> Result<reqwest::Client, reqwest::Error> {
    install_crypto_provider();
    reqwest::Client::builder().connect_timeout(PROVIDER_WAIT).timeout(PROVIDER_WAIT).build()
}

/// Installs ring's crypto provider as the process's own, the one iroh uses too, so that the
/// server carries one crypto stack.
fn install_crypto_provider() {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        // A provider installed before this is as good: reqwest needs one, not this one.
        if rustls::crypto::ring::default_provider().install_default().is_err() {
            tracing::debug!("a crypto provider was installed already");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;
    use test_provider::TestProvider;

    /// The key of the server the tests sign people in to.
    fn server_key() -> PublicKey {
        SecretKey::from_bytes(&[3; 32]).public()
    }

    fn sign_in(provider: &TestProvider, context: Context) -> SignIn {
        let settings = Provider {
            station_public_client_secret: None,
            station_redirect_mode: Default::default(),
            issuer: provider.issuer.clone(),
            web_client_ids: vec!["app_web".into(), "app_web_development".into()],
            station_client_id: "app_stations".into(),
        };
        SignIn::new(&settings, server_key(), http_client().unwrap(), context, crate::test_keys::session_keys())
    }

    /// An ID token the provider issued to `client` for a station's sign-in, with the seed `seed`,
    /// to the server whose key is `server`.
    fn station_token(provider: &TestProvider, client: &str, server: &PublicKey, seed: &str) -> String {
        provider.id_token(&provider.claims(client, &station_sign_in_nonce(server, seed), "person-1"))
    }

    #[tokio::test]
    async fn a_web_sign_in_makes_a_session_for_the_person_and_a_station_sign_in_names_the_same_person() {
        let provider = TestProvider::start().await;
        let (_node, context) = crate::node::tests::opened().await;
        let sign_in = sign_in(&provider, context);

        let session = sign_in.session(&provider.id_token(&provider.claims("app_web_development", "web", "person-1")), "web").await.unwrap();
        let signed_in = sign_in.station(&station_token(&provider, "app_stations", &server_key(), "seed"), "seed").await.unwrap();

        assert_eq!(sign_in.session_principal(&session.token).unwrap(), signed_in.principal);
        assert_eq!(signed_in.person, Person { name: Some("Ada Lovelace".into()), email: Some("ada@example.com".into()) });
    }

    // A token for one client is no sign-in to the other, so a station's sign-in makes no session.
    #[tokio::test]
    async fn the_web_app_and_the_stations_each_take_only_their_own_clients_tokens() {
        let provider = TestProvider::start().await;
        let (_node, context) = crate::node::tests::opened().await;
        let sign_in = sign_in(&provider, context);

        let for_a_station = provider.id_token(&provider.claims("app_stations", "n", "person-1"));
        assert!(matches!(sign_in.session(&for_a_station, "n").await, Err(SignInError::Refused(TokenRefused::Invalid(_)))));
        let for_the_web_app = station_token(&provider, "app_web", &server_key(), "seed");
        assert!(matches!(sign_in.station(&for_the_web_app, "seed").await, Err(SignInError::Refused(TokenRefused::Invalid(_)))));
    }

    // Were it taken, a server a person signed in to from a station could present their token to
    // this server, which trusts the same provider and the same stations' client, and act as them.
    #[tokio::test]
    async fn a_stations_token_for_a_sign_in_to_another_server_is_refused() {
        let provider = TestProvider::start().await;
        let (_node, context) = crate::node::tests::opened().await;
        let sign_in = sign_in(&provider, context);
        let another_server = SecretKey::from_bytes(&[4; 32]).public();
        let for_another_server = station_token(&provider, "app_stations", &another_server, "seed");

        // Handed over with the seed it was made from, or with its own nonce in the seed's place.
        for handed_over in ["seed".to_owned(), station_sign_in_nonce(&another_server, "seed")] {
            let refused = sign_in.station(&for_another_server, &handed_over).await;
            assert!(matches!(refused, Err(SignInError::Refused(TokenRefused::OtherNonce))), "{handed_over}: {refused:?}");
        }
    }

    #[tokio::test]
    async fn a_provider_that_cannot_be_reached_leaves_the_token_unchecked_rather_than_refused() {
        let provider = TestProvider::start().await;
        let (_node, context) = crate::node::tests::opened().await;
        let token = provider.id_token(&provider.claims("app_web", "n", "person-1"));
        let mut unreachable = sign_in(&provider, context);
        unreachable.tokens = IdTokenChecker::new("http://127.0.0.1:9".into(), http_client().unwrap());

        assert!(matches!(unreachable.session(&token, "n").await, Err(SignInError::ProviderKeys(ProviderKeyError::Unreachable(_)))));
    }

    #[tokio::test]
    async fn a_station_is_told_to_sign_in_as_the_stations_client_for_the_persons_name_and_email() {
        let provider = TestProvider::start().await;
        let (_node, context) = crate::node::tests::opened().await;

        let station_sign_in = sign_in(&provider, context).station_sign_in();

        assert_eq!(
            station_sign_in,
            StationSignIn {
                public_client_secret: None,
                redirect_mode: Default::default(),
                issuer: provider.issuer.clone(),
                client_id: "app_stations".into(),
                oidc_scopes: vec!["openid".into(), "profile".into(), "email".into()],
            }
        );
    }
    #[tokio::test]
    async fn a_v2_token_is_bound_to_both_registry_and_station_keys() {
        let provider = TestProvider::start().await;
        let (_node, context) = crate::node::tests::opened().await;
        let sign_in = sign_in(&provider, context);
        let station = SecretKey::from_bytes(&[5; 32]).public();
        let other = SecretKey::from_bytes(&[6; 32]).public();
        let nonce = koinon_pylon_protocol::registry_sign_in_nonce(&server_key(), &station, "seed");
        let token = provider.id_token(&provider.claims("app_stations", &nonce, "person-1"));
        assert!(matches!(sign_in.station_v2(&token, "seed", &other).await, Err(SignInError::Refused(TokenRefused::OtherNonce))));
        assert!(sign_in.station_v2(&token, "seed", &station).await.is_ok());
    }
}
