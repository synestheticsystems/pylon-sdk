use serde::{Deserialize, Serialize};

use super::SignedStatement;

/// Where the identity provider sends the browser back to a station after a person signs in:
/// the app's own address, under the URL scheme the app claims, `group.koinon.pylon`, so that
/// the browser hands the authorization code to the app and no page takes part. A server's
/// provider allows it as the redirect of the stations' client.
pub const STATION_REDIRECT_URI: &str = "group.koinon.pylon:/auth/callback";

/// The longest document a station reads at [`super::WELL_KNOWN_PATH`], in bytes: 64 KiB, for a
/// registry's own document and for what an application's address serves alike. An application's
/// address may be any web server, so the station reads no more of an answer than this, and no
/// host can make it hold more.
pub const MAX_WELL_KNOWN_LEN: usize = 64 * 1024;

/// What a registry says of itself at [`super::WELL_KNOWN_PATH`], so that a station that knows a
/// registry only by an address, the address its `NodeLink` for the registry keeps, can find the
/// registry's iroh endpoint, dial it, and sign a person in to it. The key is the registry's
/// identity: a station that holds the registry's key already, from an earlier sign-in, refuses a
/// registry that answers at the address under another.
///
/// The document is also where a registry vouches, over HTTPS, for what a person is asked to trust
/// when they share a station's devices with one of its applications: the application's name, key
/// and address, which the application's key signed, in `applications`, and the login it signs in
/// with, in `station_sign_in`. A station of Pylon 0.1.0 reads the same document and passes over
/// `applications`, which it does not know. No member of the document is named `registry`, now or
/// in a later version: the name is reserved for the pointer an application's address may serve
/// instead ([`crate::discovery::AddressDocument::POINTER_MEMBER`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WellKnown {
    /// Highest station event-history revision this registry can import. Absence means
    /// released revision 1; revision 2 includes shared identity and metre-based media.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub station_event_version: Option<u32>,
    /// The registry's application principal. Absent in released version 1 documents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<ankurah::EntityId>,

    /// What the registry calls itself, as its [`crate::HelloReply`] gives it.
    pub name: String,
    /// The registry's key, in the text [`crate::public_key_text`] writes: the key a station dials
    /// the endpoint under, and makes the nonce of a sign-in to the registry from
    /// ([`crate::station_sign_in_nonce`] under version 1, [`crate::registry_sign_in_nonce`] under
    /// version 2).
    pub endpoint_id: String,
    /// Where the registry's endpoint takes connections directly: each an IP address and a UDP
    /// port, such as `203.0.113.5:4433` or `[2001:db8::5]:4433`.
    pub addresses: Vec<String>,
    /// The URL of the relay server through which the endpoint can be reached when none of its
    /// addresses can. None when the endpoint uses no relay.
    pub relay_url: Option<String>,
    /// How a person signs in to the registry, for whichever of its applications they share a
    /// station's devices with: every application of a registry shares its login.
    pub station_sign_in: StationSignIn,
    /// The applications the registry hosts, which a station may share its devices with, each by
    /// its endorsement of this registry's listing of it, as the application's key signed it: a
    /// station takes an application's name, key and address from its endorsement alone
    /// ([`super::HostedApplication::check`]). An application's address that names this registry
    /// names one of them by its key, the endorsement's signer, and a registry that serves at an
    /// application's address lists that application at that address. Absent from the document of
    /// a registry that hosts none, as Pylon 0.1.0's server's is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applications: Vec<SignedStatement>,
}

/// How the native client receives the browser's authorization response. A missing mode
/// preserves the callback used by released stations. Loopback requires a provider client
/// registered for desktop loopback redirects, and a station that supports this mode.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StationRedirectMode {
    #[default]
    CustomScheme,
    Loopback,
}

impl StationRedirectMode {
    pub fn is_custom_scheme(&self) -> bool {
        *self == Self::CustomScheme
    }
}

/// A provider-issued parameter for a public installed client. Google desktop clients
/// require this token parameter even though it cannot be kept confidential in installed
/// software. This value is deliberately distributed in discovery: NEVER put a confidential
/// web-client secret or a service-account credential here. PKCE remains required.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PublicClientSecret(String);

impl PublicClientSecret {
    pub fn new(value: String) -> Self {
        Self(value)
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for PublicClientSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PublicClientSecret([redacted])")
    }
}

/// How a station signs a person in to this registry, as a native app does (RFC 8252): with the
/// identity provider the registry trusts, as the public client the provider registered for
/// stations, with the callback selected by `redirect_mode`. The station then hands the ID
/// token to the registry in a [`crate::RequestToServer::SignIn`] or a
/// [`crate::RequestToRegistry::SignIn`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StationSignIn {
    /// Optional publicly distributed desktop-client token parameter. Sent only in the token
    /// POST, never in the browser URL. Supported with explicit loopback mode only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_client_secret: Option<Box<PublicClientSecret>>,
    /// Custom scheme by default; loopback uses a temporary 127.0.0.1 port and /auth/callback.
    #[serde(default, skip_serializing_if = "StationRedirectMode::is_custom_scheme")]
    pub redirect_mode: StationRedirectMode,
    /// The provider's issuer, such as `https://id.idp.to`. The station reads the provider's
    /// endpoints from its discovery document, at the issuer followed by
    /// `/.well-known/openid-configuration`, and the registry accepts only ID tokens this issuer
    /// signed.
    pub issuer: String,
    /// The client id the provider gave stations, which the station signs in as, with PKCE and
    /// no confidential secret. The registry accepts only ID tokens issued to it.
    pub client_id: String,
    /// The OpenID Connect scopes the station asks the provider for, such as `openid`,
    /// `profile` and `email`, which say what the ID token tells of the person.
    pub oidc_scopes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{authority::examples, public_key_text};
    use iroh_base::SecretKey;
    use serde_json::{json, Value};

    fn document_json(endpoint_id: &str) -> Value {
        json!({
            "name": "Acme registry",
            "endpoint_id": endpoint_id,
            "addresses": ["203.0.113.5:4433", "[2001:db8::5]:4433"],
            "relay_url": "https://relay.example.com/",
            "station_sign_in": {
                "issuer": "https://id.example.com",
                "client_id": "app_stations",
                "oidc_scopes": ["openid", "profile", "email"],
            },
        })
    }

    #[test]
    fn callback_mode_defaults_to_the_released_behavior_and_rejects_unknown_modes() {
        let old = document_json("e");
        let document: WellKnown = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(document.station_sign_in.redirect_mode, StationRedirectMode::CustomScheme);
        let mut current = old;
        current["station_sign_in"]["redirect_mode"] = json!("loopback");
        let document: WellKnown = serde_json::from_value(current.clone()).unwrap();
        assert_eq!(document.station_sign_in.redirect_mode, StationRedirectMode::Loopback);
        assert_eq!(serde_json::to_value(document).unwrap(), current);
        current["station_sign_in"]["redirect_mode"] = json!("unknown");
        assert!(serde_json::from_value::<WellKnown>(current).is_err());
    }

    #[test]
    fn a_public_desktop_value_is_serialized_explicitly_but_redacted_in_debug() {
        let mut json = document_json("e");
        json["station_sign_in"]["redirect_mode"] = serde_json::json!("loopback");
        json["station_sign_in"]["public_client_secret"] = serde_json::json!("test-installed-value");
        let read: WellKnown = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(read.station_sign_in.public_client_secret.as_ref().unwrap().as_str(), "test-installed-value");
        assert_eq!(serde_json::to_value(&read).unwrap(), json);
        assert!(!format!("{read:?}").contains("test-installed-value"));
    }

    /// An endorsement, as the application's key signed it.
    fn hosted() -> SignedStatement {
        examples::statement(b"a hosting's envelope".to_vec())
    }

    #[test]
    fn a_well_known_document_has_this_json_shape() {
        let key = public_key_text(&SecretKey::from_bytes(&[7; 32]).public());
        let document = WellKnown {
            station_event_version: None,
            principal: None,
            name: "Acme registry".into(),
            endpoint_id: key.clone(),
            addresses: vec!["203.0.113.5:4433".into(), "[2001:db8::5]:4433".into()],
            relay_url: Some("https://relay.example.com/".into()),
            station_sign_in: StationSignIn {
                public_client_secret: None,
                redirect_mode: Default::default(),
                issuer: "https://id.example.com".into(),
                client_id: "app_stations".into(),
                oidc_scopes: vec!["openid".into(), "profile".into(), "email".into()],
            },
            applications: Vec::new(),
        };
        assert_eq!(serde_json::to_value(&document).unwrap(), document_json(&key));
        assert_eq!(serde_json::from_value::<WellKnown>(document_json(&key)).unwrap(), document);

        let mut hosting = document_json(&key);
        hosting["applications"] = json!([serde_json::to_value(hosted()).unwrap()]);
        let document = WellKnown { applications: vec![hosted()], ..document };
        assert_eq!(serde_json::to_value(&document).unwrap(), hosting);
        assert_eq!(serde_json::from_value::<WellKnown>(hosting).unwrap(), document);
    }

    #[test]
    fn a_server_without_a_relay_says_so_with_null() {
        let mut document = document_json("e");
        document["relay_url"] = Value::Null;
        assert_eq!(serde_json::from_value::<WellKnown>(document).unwrap().relay_url, None);
    }

    /// The document as Pylon 0.1.0 declared it (tag `pylon-v0.1.0`), which released stations read.
    #[derive(Debug, Deserialize)]
    #[expect(dead_code, reason = "read for whether it reads, as a released station reads it")]
    struct ReleasedWellKnown {
        name: String,
        endpoint_id: String,
        addresses: Vec<String>,
        relay_url: Option<String>,
        station_sign_in: ReleasedStationSignIn,
    }

    #[derive(Debug, Deserialize)]
    #[expect(dead_code, reason = "read for whether it reads, as a released station reads it")]
    struct ReleasedStationSignIn {
        issuer: String,
        client_id: String,
        oidc_scopes: Vec<String>,
    }

    // A registry that lists applications must still be one a Pylon 0.1.0 station can sign in to.
    #[test]
    fn a_station_of_pylon_0_1_0_reads_a_document_that_lists_applications() {
        let mut hosting = document_json("e");
        hosting["applications"] = json!([serde_json::to_value(hosted()).unwrap()]);
        let read: ReleasedWellKnown = serde_json::from_value(hosting).unwrap();
        assert_eq!(read.station_sign_in.client_id, "app_stations");
    }
}
