//! What any client meets first: the well-known document, the health check, the sign-in, the
//! credentials, the browser's cross-origin checks, and a route that does not exist.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use iroh::RelayUrl;
use koinon_pylon_protocol::public_key_text;
use serde_json::{json, Value};

use crate::{
    config::Relays,
    test_server::{TestServer, SERVER_NAME, STATION_CLIENT, WEB_CLIENT, WEB_ORIGIN},
};

#[tokio::test]
async fn the_well_known_document_names_the_server_its_key_its_addresses_and_how_a_station_signs_in() {
    let server = TestServer::start().await;

    let (status, mut document) = server.request(Method::GET, "/.well-known/koinon-pylon", None, None).await;
    let principal = ankurah::EntityId::from_base64(document["principal"].as_str().unwrap()).unwrap();
    let statement = serde_json::from_value(document["applications"][0].clone()).unwrap();
    let application = koinon_pylon_protocol::rest::HostedApplication::check(&statement, principal).unwrap();
    assert_eq!(application.application, principal);
    assert_eq!(*application.key.public_key(), server.endpoint.id());
    assert_eq!(application.address, "koinon.cloud");
    document.as_object_mut().unwrap().remove("principal");
    document.as_object_mut().unwrap().remove("applications");

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        document,
        json!({
            "name": SERVER_NAME,
            "station_event_version":2,
            "endpoint_id": public_key_text(&server.endpoint.id()),
            "addresses": ["203.0.113.5:443"],
            "relay_url": null,
            "station_sign_in": { "issuer": server.provider.issuer, "client_id": STATION_CLIENT, "oidc_scopes": ["openid", "profile", "email"] },
        })
    );
}

// A station reads a document that names no relay as a server that uses none. One taken before the
// endpoint first reaches its relay, as koinon.cloud keeps a copy, would send no station through it.
#[tokio::test]
async fn a_server_with_one_relay_of_its_own_names_it_before_its_endpoint_has_reached_it() {
    let relay: RelayUrl = "https://relay.koinon.cloud".parse().unwrap();
    let server = TestServer::start_with_relays(Relays::Own(vec![relay])).await;

    let (status, document) = server.request(Method::GET, "/.well-known/koinon-pylon", None, None).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(document["relay_url"], json!("https://relay.koinon.cloud/"), "{document}");
}

// Which of several relays, or of iroh's public ones, the endpoint homes on is iroh's choice, made
// once it has reached them; naming one before then could send stations through a relay the server
// never takes their packets from.
#[tokio::test]
async fn a_server_with_several_relays_names_none_until_iroh_has_chosen_its_home() {
    let several = Relays::Own(["https://relay.koinon.cloud", "https://relay-2.koinon.cloud"].map(|url| url.parse().unwrap()).into());
    for relays in [several, Relays::IrohPublic] {
        let server = TestServer::start_with_relays(relays.clone()).await;

        let (_, document) = server.request(Method::GET, "/.well-known/koinon-pylon", None, None).await;

        assert_eq!(document["relay_url"], Value::Null, "{relays:?}");
    }
}

#[tokio::test]
async fn the_health_check_answers_200_with_no_body() {
    let server = TestServer::start().await;
    assert_eq!(server.request(Method::GET, "/health", None, None).await, (StatusCode::OK, Value::Null));
}

#[tokio::test]
async fn a_web_sign_in_answers_with_a_session_for_the_person() {
    let server = TestServer::start().await;
    let id_token = server.provider.id_token(&server.provider.claims(WEB_CLIENT, "n", "person-1"));

    let (status, session) = server.request(Method::POST, "/api/session", None, Some(json!({ "id_token": id_token, "nonce": "n" }))).await;

    assert_eq!(status, StatusCode::OK, "{session}");
    assert_eq!(session["person"], json!({ "name": "Ada Lovelace", "email": "ada@example.com" }));
    let token = session["token"].as_str().unwrap();
    let (status, listing) = server.request(Method::GET, "/api/scopes", Some(token), None).await;
    assert_eq!((status, listing), (StatusCode::OK, json!({ "scopes": [] })), "the session is accepted as the person's credential");
}

#[tokio::test]
async fn a_sign_in_that_fails_its_checks_or_is_repeated_is_refused_with_401() {
    let server = TestServer::start().await;
    let id_token = server.provider.id_token(&server.provider.claims(WEB_CLIENT, "n", "person-1"));
    let (status, _) = server.request(Method::POST, "/api/session", None, Some(json!({ "id_token": id_token, "nonce": "n" }))).await;
    assert_eq!(status, StatusCode::OK);

    let (status, error) = server.request(Method::POST, "/api/session", None, Some(json!({ "id_token": id_token, "nonce": "n" }))).await;
    assert_eq!((status, &error["code"]), (StatusCode::UNAUTHORIZED, &json!("credential_refused")), "{error}");

    let for_a_station = server.provider.id_token(&server.provider.claims(STATION_CLIENT, "n", "person-1"));
    let (status, error) =
        server.request(Method::POST, "/api/session", None, Some(json!({ "id_token": for_a_station, "nonce": "n" }))).await;
    assert_eq!((status, &error["code"]), (StatusCode::UNAUTHORIZED, &json!("credential_refused")), "{error}");
}

#[tokio::test]
async fn a_body_that_does_not_read_is_a_bad_request_in_the_apis_own_shape() {
    let server = TestServer::start().await;

    let (status, error) =
        server.request(Method::POST, "/api/session", None, Some(json!({ "id_token": "t", "nonce": "n", "extra": 1 }))).await;

    assert_eq!((status, &error["code"]), (StatusCode::BAD_REQUEST, &json!("bad_request")), "{error}");
    assert!(error["message"].as_str().is_some_and(|message| !message.is_empty()));
}

#[tokio::test]
async fn a_route_that_takes_a_credential_refuses_none_a_made_up_one_and_one_it_did_not_mint() {
    let server = TestServer::start().await;
    let other_server = session_of_another_server();

    let (status, error) = server.request(Method::GET, "/api/scopes", None, None).await;
    assert_eq!((status, &error["code"]), (StatusCode::UNAUTHORIZED, &json!("no_credential")));
    for refused in ["made-up", "pylon_key_made-up", other_server.as_str()] {
        let (status, error) = server.request(Method::GET, "/api/scopes", Some(refused), None).await;
        assert_eq!((status, &error["code"]), (StatusCode::UNAUTHORIZED, &json!("credential_refused")), "{refused}");
    }
    let basic = Request::get("/api/scopes").header(header::AUTHORIZATION, "Basic dXNlcjpwYXNz").body(Body::empty()).unwrap();
    let (status, error) = server.send(basic).await;
    assert_eq!((status, &error["code"]), (StatusCode::UNAUTHORIZED, &json!("credential_refused")));
}

#[tokio::test]
async fn a_refusal_of_a_credential_asks_for_a_bearer_one() {
    let server = TestServer::start().await;
    let response = tower::ServiceExt::oneshot(server.app(), Request::get("/api/scopes").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(response.headers().get(header::WWW_AUTHENTICATE).unwrap(), "Bearer");
}

#[tokio::test]
async fn the_web_apps_origin_may_call_the_api_from_the_browser_and_another_may_not() {
    let server = TestServer::start().await;
    let preflight = |origin: &str| {
        Request::builder()
            .method(Method::OPTIONS)
            .uri("/api/scopes")
            .header(header::ORIGIN, origin)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "authorization,content-type")
            .body(Body::empty())
            .unwrap()
    };

    let allowed = tower::ServiceExt::oneshot(server.app(), preflight(WEB_ORIGIN)).await.unwrap();
    let refused = tower::ServiceExt::oneshot(server.app(), preflight("https://elsewhere.example")).await.unwrap();

    assert_eq!(allowed.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(), WEB_ORIGIN);
    assert!(refused.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
}

#[tokio::test]
async fn a_route_the_api_does_not_have_is_not_found_in_the_apis_own_shape() {
    let server = TestServer::start().await;
    let (status, error) = server.request(Method::GET, "/api/nothing", None, None).await;
    assert_eq!((status, &error["code"]), (StatusCode::NOT_FOUND, &json!("not_found")));
}

/// A person's session token, as a server with another session key would mint it.
fn session_of_another_server() -> String {
    let keys = ankurah_jwt_auth::SigningKeys::from_pem(&crate::test_keys::provider_key().private_pem).unwrap();
    let claims = ankurah_jwt_auth::JwtClaims {
        sub: ankurah::EntityId::from_bytes([5; 32]).to_base64(),
        roles: vec!["person".into()],
        email: String::new(),
        name: None,
        custom: serde_json::Map::new(),
    };
    keys.sign(&claims, ankurah_jwt_auth::Duration::from_hours(1)).unwrap()
}
