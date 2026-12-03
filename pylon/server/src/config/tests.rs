use std::collections::HashMap;

use super::*;
use crate::test_keys;

/// An environment that sets every variable for production, to change one at a time.
fn production() -> HashMap<&'static str, String> {
    HashMap::from([
        (MODE, "production".to_owned()),
        (SERVER_NAME, "Koinon".to_owned()),
        (DATABASE_URL, "postgres://pylon@localhost/pylon".to_owned()),
        (IROH_SECRET_KEY, "07".repeat(32)),
        (SESSION_SIGNING_KEY, test_keys::session_keys().private_key_pem().unwrap()),
        (OIDC_ISSUER, "https://id.idp.to".to_owned()),
        (WEB_CLIENT_IDS, "app_web, app_web_development".to_owned()),
        (STATION_CLIENT_ID, "app_stations".to_owned()),
        (WEB_ORIGINS, "https://koinon.cloud".to_owned()),
        (ADVERTISED_ADDRESSES, "136.66.174.247:443".to_owned()),
        (RELAYS, "https://relay.koinon.cloud".to_owned()),
        (HTTP_PORT, "8080".to_owned()),
        (IROH_PORT, "4433".to_owned()),
    ])
}

fn read(environment: &HashMap<&'static str, String>) -> Result<Config, ConfigError> {
    Config::read(|variable| Ok(environment.get(variable).cloned()))
}

/// The variable a refused environment names.
fn refused(environment: &HashMap<&'static str, String>) -> &'static str {
    match read(environment) {
        Ok(_) => panic!("the environment was taken"),
        Err(error) => error.variable,
    }
}

#[test]
fn a_production_environment_reads_as_these_settings() {
    let config = read(&production()).unwrap();

    assert_eq!(config.mode, Mode::Production);
    assert_eq!(config.name, "Koinon");
    assert_eq!(config.database, Database::Postgres("postgres://pylon@localhost/pylon".to_owned()));
    assert_eq!(config.iroh_secret_key.to_bytes(), [7; 32]);
    assert_eq!(config.session_keys.public_key_pem().unwrap(), test_keys::session_keys().public_key_pem().unwrap());
    assert_eq!(
        config.provider,
        Provider {
            station_public_client_secret: None,
            station_redirect_mode: Default::default(),
            issuer: "https://id.idp.to".to_owned(),
            web_client_ids: vec!["app_web".to_owned(), "app_web_development".to_owned()],
            station_client_id: "app_stations".to_owned(),
        }
    );
    assert_eq!(config.web_origins, [HeaderValue::from_static("https://koinon.cloud")]);
    assert_eq!(config.advertised_addresses, ["136.66.174.247:443".parse::<SocketAddr>().unwrap()]);
    assert_eq!(config.relays, Relays::Own(vec!["https://relay.koinon.cloud".parse().unwrap()]));
    assert_eq!((config.http_port, config.iroh_port), (8080, 4433));
}

#[test]
fn production_is_the_mode_when_none_is_named() {
    let mut environment = production();
    environment.remove(MODE);
    assert_eq!(read(&environment).unwrap().mode, Mode::Production);
}

// A production server never makes up an identity or a secret of its own.
#[test]
fn production_refuses_to_start_without_each_value_it_needs_and_names_it() {
    for variable in
        [SERVER_NAME, DATABASE_URL, IROH_SECRET_KEY, SESSION_SIGNING_KEY, OIDC_ISSUER, WEB_CLIENT_IDS, STATION_CLIENT_ID, RELAYS]
    {
        let mut environment = production();
        environment.remove(variable);
        assert_eq!(refused(&environment), variable);
        environment.insert(variable, " ".to_owned());
        assert_eq!(refused(&environment), variable, "a blank value is no value");
    }
}

#[test]
fn development_makes_an_iroh_key_and_takes_defaults_for_what_production_must_be_given() {
    let mut environment = production();
    environment.insert(MODE, "development".to_owned());
    for variable in [SERVER_NAME, IROH_SECRET_KEY, RELAYS, WEB_ORIGINS, ADVERTISED_ADDRESSES, HTTP_PORT, IROH_PORT] {
        environment.remove(variable);
    }

    let config = read(&environment).unwrap();

    assert_eq!(config.mode, Mode::Development);
    assert_eq!(config.name, DEVELOPMENT_NAME);
    assert_ne!(config.iroh_secret_key.to_bytes(), read(&environment).unwrap().iroh_secret_key.to_bytes(), "a new key at each start");
    assert_eq!(config.relays, Relays::IrohPublic);
    assert!(config.web_origins.is_empty() && config.advertised_addresses.is_empty());
    assert_eq!((config.http_port, config.iroh_port), (8080, 4433));
}

#[test]
fn development_still_needs_a_store_and_a_provider() {
    for variable in [DATABASE_URL, OIDC_ISSUER, WEB_CLIENT_IDS, STATION_CLIENT_ID] {
        let mut environment = production();
        environment.insert(MODE, "development".to_owned());
        environment.remove(variable);
        assert_eq!(refused(&environment), variable);
    }
}

#[test]
fn each_value_that_does_not_read_is_refused_under_its_own_name() {
    let bad: [(&str, &str); 21] = [
        (MODE, "staging"),
        (DATABASE_URL, "mysql://localhost/pylon"),
        (DATABASE_URL, "sqlite:"),
        (IROH_SECRET_KEY, &"07".repeat(31)),
        (IROH_SECRET_KEY, &"0A".repeat(32)),
        (IROH_SECRET_KEY, &"zz".repeat(32)),
        (SESSION_SIGNING_KEY, "-----BEGIN PRIVATE KEY-----\nnot a key\n-----END PRIVATE KEY-----"),
        (OIDC_ISSUER, "http://id.idp.to"),
        (OIDC_ISSUER, "https://id.idp.to/"),
        (OIDC_ISSUER, "http://127.0.0.1.example.com"),
        (WEB_CLIENT_IDS, "app_web,,app_other"),
        (WEB_ORIGINS, "https://koinon.cloud/app"),
        (WEB_ORIGINS, "koinon.cloud"),
        (WEB_ORIGINS, "https://koinon cloud"),
        (ADVERTISED_ADDRESSES, "136.66.174.247"),
        (ADVERTISED_ADDRESSES, "svc.koinon.cloud:443"),
        (RELAYS, "relay.koinon.cloud"),
        (RELAYS, "https://relay.koinon.cloud,disabled"),
        (HTTP_PORT, "80800"),
        (IROH_PORT, "four"),
        (HTTP_PORT, "-1"),
    ];
    for (variable, value) in bad {
        let mut environment = production();
        environment.insert(variable, value.to_owned());
        assert_eq!(refused(&environment), variable, "{variable}={value:?}");
    }
}

#[test]
fn what_to_log_is_info_unless_rust_log_says_otherwise() {
    assert_eq!(log_filter(None).unwrap().to_string(), "info");
    assert_eq!(log_filter(Some("warn,koinon_pylon_server=debug")).unwrap().to_string(), "koinon_pylon_server=debug,warn");
}

// A server that cannot log as it was asked to would leave out what its operator set out to see.
#[test]
fn a_log_setting_that_does_not_read_is_refused_under_rust_log() {
    for bad in ["koinon_pylon_server=loud", "info,[{"] {
        assert_eq!(log_filter(Some(bad)).map(|_| ()).unwrap_err().variable, LOG_FILTER, "{bad}");
    }
}

#[test]
fn every_store_url_reads_as_its_kind_of_store() {
    let cases = [
        ("postgresql://pylon@localhost/pylon", Database::Postgres("postgresql://pylon@localhost/pylon".to_owned())),
        ("sqlite:/var/lib/pylon/server.sqlite", Database::SqliteFile("/var/lib/pylon/server.sqlite".to_owned())),
        ("sqlite::memory:", Database::SqliteMemory),
    ];
    for (url, database) in cases {
        let mut environment = production();
        environment.insert(DATABASE_URL, url.to_owned());
        assert_eq!(read(&environment).unwrap().database, database, "{url}");
    }
}

#[test]
fn a_server_may_use_no_relay_or_advertise_no_address() {
    let mut environment = production();
    environment.insert(RELAYS, "disabled".to_owned());
    environment.insert(ADVERTISED_ADDRESSES, String::new());

    let config = read(&environment).unwrap();

    assert_eq!(config.relays, Relays::Disabled);
    assert!(matches!(config.relays.mode(), RelayMode::Disabled));
    assert!(config.advertised_addresses.is_empty());
}

// Koinon's relay sits behind a load balancer that carries HTTPS and no QUIC: asked for QUIC
// address discovery, it would leave the endpoint waiting on a UDP port nothing answers.
#[test]
fn the_servers_own_relays_are_not_asked_for_quic_address_discovery() {
    let urls: Vec<RelayUrl> = ["https://relay.koinon.cloud", "https://relay-2.koinon.cloud"].map(|url| url.parse().unwrap()).into();
    let RelayMode::Custom(map) = Relays::Own(urls.clone()).mode() else { panic!("the server's own relays make a map of their own") };

    assert_eq!(map.len(), urls.len());
    for url in &urls {
        assert_eq!(map.get(url).expect("each relay is in the map").quic, None, "{url}");
    }
}

#[test]
fn iroh_public_relays_keep_the_settings_iroh_gives_them() {
    let mut environment = production();
    environment.insert(RELAYS, "iroh-public".to_owned());

    let relays = read(&environment).unwrap().relays;

    assert_eq!(relays, Relays::IrohPublic);
    assert!(matches!(relays.mode(), RelayMode::Default));
}

// Given both, iroh would home on one of its public relays, which answer its QUIC address
// discovery, and the well-known document would never send a station to the server's own relay:
// a server that took the setting would not do what it says.
#[test]
fn iroh_public_listed_beside_a_relay_of_the_servers_own_is_refused() {
    for listed in ["https://relay.koinon.cloud, iroh-public", "iroh-public, https://relay.koinon.cloud"] {
        let mut environment = production();
        environment.insert(RELAYS, listed.to_owned());

        let Err(refused) = read(&environment) else { panic!("{listed} was taken") };

        assert_eq!(refused.variable, RELAYS, "{listed}");
        assert!(refused.problem.contains("never homes the server on its own relay"), "{listed}: {refused}");
    }
}

// Koinon's deployment lists its own relay alone (infra/gke/deployment.yaml), so its document names
// the relay from the start, written as the document names it once the endpoint has reached it.
#[test]
fn a_relay_of_the_servers_own_listed_alone_is_its_home_from_the_start() {
    for listed in ["https://relay.koinon.cloud", "https://relay.koinon.cloud/"] {
        let mut environment = production();
        environment.insert(RELAYS, listed.to_owned());

        let relays = read(&environment).unwrap().relays;

        assert_eq!(relays.home_from_the_start().map(ToString::to_string).as_deref(), Some("https://relay.koinon.cloud/"), "{listed}");
    }
}

#[test]
fn among_several_relays_or_iroh_public_ones_or_none_the_home_is_not_known_from_the_start() {
    let several = Relays::Own(["https://relay.koinon.cloud", "https://relay-2.koinon.cloud"].map(|url| url.parse().unwrap()).into());
    for relays in [several, Relays::IrohPublic, Relays::Disabled] {
        assert_eq!(relays.home_from_the_start(), None, "{relays:?}");
    }
}

#[test]
fn the_servers_own_relays_listed_alone_are_its_relays() {
    let mut environment = production();
    environment.insert(RELAYS, "https://relay.koinon.cloud, https://relay-2.koinon.cloud".to_owned());

    let relays = read(&environment).unwrap().relays;

    assert_eq!(relays, Relays::Own(["https://relay.koinon.cloud", "https://relay-2.koinon.cloud"].map(|url| url.parse().unwrap()).into()));
}

#[test]
fn loopback_is_an_explicit_station_client_setting() {
    let mut environment = production();
    environment.insert("PYLON_STATION_REDIRECT_MODE", "loopback".into());
    assert_eq!(read(&environment).unwrap().provider.station_redirect_mode, koinon_pylon_protocol::rest::StationRedirectMode::Loopback);
    environment.insert("PYLON_STATION_REDIRECT_MODE", "custom_scheme".into());
    assert_eq!(read(&environment).unwrap().provider.station_redirect_mode, koinon_pylon_protocol::rest::StationRedirectMode::CustomScheme);
    environment.insert("PYLON_STATION_REDIRECT_MODE", "typo".into());
    assert_eq!(refused(&environment), "PYLON_STATION_REDIRECT_MODE");
}

#[test]
fn public_desktop_token_parameter_requires_explicit_loopback_and_never_prints_its_value() {
    let mut environment = production();
    environment.insert(STATION_PUBLIC_CLIENT_SECRET, "test-installed-value".into());
    assert_eq!(refused(&environment), STATION_PUBLIC_CLIENT_SECRET);
    environment.insert(STATION_REDIRECT_MODE, "loopback".into());
    let config = read(&environment).unwrap();
    assert_eq!(config.provider.station_public_client_secret.as_ref().unwrap().as_str(), "test-installed-value");
    assert!(!format!("{:?}", config.provider).contains("test-installed-value"));
    environment.insert(STATION_PUBLIC_CLIENT_SECRET, " ".into());
    assert_eq!(refused(&environment), STATION_PUBLIC_CLIENT_SECRET);
}
