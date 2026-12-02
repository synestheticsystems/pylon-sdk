//! Issuing, listing and revoking API keys, each only where the person is a member.

use ankurah::{property::Ref, EntityId};
use axum::http::{Method, StatusCode};
use koinon_pylon_model::{access::ApiKey, registry::ScopeMember};
use serde_json::{json, Value};

use crate::{
    registry::scopes::tests::admit,
    test_server::{principal, TestServer},
};

/// A scope with a sub-scope East, made by `owner`: the scope's id and East's.
async fn scope_with_east(server: &TestServer, owner: &str) -> (String, String) {
    let scope = server.scope(owner, "Acme").await;
    let (_, east) =
        server.request(Method::POST, &format!("/api/scopes/{scope}/sub-scopes"), Some(owner), Some(json!({ "name": "East" }))).await;
    (scope, east["id"].as_str().unwrap().to_owned())
}

async fn issue(server: &TestServer, token: &str, scope: &str, body: Value) -> (StatusCode, Value) {
    server.request(Method::POST, &format!("/api/scopes/{scope}/keys"), Some(token), Some(body)).await
}

#[tokio::test]
async fn a_key_is_issued_with_its_secret_once_and_listed_without_it() {
    let server = TestServer::start().await;
    let owner = server.session("owner").await;
    let (scope, east) = scope_with_east(&server, &owner).await;

    let (status, issued) = issue(&server, &owner, &scope, json!({ "name": "Warehouse", "sub_scope": east })).await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    assert!(issued["secret"].as_str().unwrap().starts_with("pylon_key_"));
    assert_eq!(issued["key"]["sub_scope"], json!(east));

    let (status, listing) = server.request(Method::GET, &format!("/api/scopes/{scope}/keys"), Some(&owner), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listing, json!({ "keys": [issued["key"]] }));
}

#[tokio::test]
async fn a_member_of_a_sub_scope_places_keys_there_alone_and_sees_only_those() {
    let server = TestServer::start().await;
    let owner = server.session("owner").await;
    let (scope, east) = scope_with_east(&server, &owner).await;
    let (_, whole_key) = issue(&server, &owner, &scope, json!({ "name": "Warehouse" })).await;
    let east_member = server.session("east-member").await;
    let id = |text: &str| Ref::new(EntityId::from_base64(text).unwrap());
    admit(&server.context, principal(&east_member), ScopeMember { scope: id(&east) }).await;

    let (status, error) = issue(&server, &east_member, &scope, json!({ "name": "Mine", "sub_scope": null })).await;
    assert_eq!((status, &error["code"]), (StatusCode::FORBIDDEN, &json!("not_authorized")));
    let (status, east_key) = issue(&server, &east_member, &scope, json!({ "name": "Mine", "sub_scope": east })).await;
    assert_eq!(status, StatusCode::OK);

    let (_, listing) = server.request(Method::GET, &format!("/api/scopes/{scope}/keys"), Some(&east_member), None).await;
    assert_eq!(listing, json!({ "keys": [east_key["key"]] }));
    let (_, listing) = server.request(Method::GET, &format!("/api/scopes/{scope}/keys"), Some(&owner), None).await;
    assert_eq!(listing["keys"].as_array().unwrap().len(), 2, "the owner sees both: {listing}");
    let path = format!("/api/keys/{}", whole_key["key"]["id"].as_str().unwrap());
    let (status, error) = server.request(Method::DELETE, &path, Some(&east_member), None).await;
    assert_eq!(
        (status, &error["code"]),
        (StatusCode::NOT_FOUND, &json!("not_found")),
        "a key placed where they are no member is none they reach"
    );
}

#[tokio::test]
async fn a_key_placed_in_another_scopes_sub_scope_is_refused() {
    let server = TestServer::start().await;
    let owner = server.session("owner").await;
    let (scope, _) = scope_with_east(&server, &owner).await;
    let (_, other_east) = scope_with_east(&server, &owner).await;

    let (status, error) = issue(&server, &owner, &scope, json!({ "name": "Stray", "sub_scope": other_east })).await;

    assert_eq!((status, &error["code"]), (StatusCode::NOT_FOUND, &json!("not_found")));
}

#[tokio::test]
async fn a_revoked_key_is_refused_and_revoking_it_again_is_answered_the_same() {
    let server = TestServer::start().await;
    let owner = server.session("owner").await;
    let scope = server.scope(&owner, "Acme").await;
    let (_, issued) = issue(&server, &owner, &scope, json!({ "name": "Warehouse" })).await;
    let (secret, path) = (issued["secret"].as_str().unwrap(), format!("/api/keys/{}", issued["key"]["id"].as_str().unwrap()));
    assert_eq!(server.request(Method::GET, "/api/scopes", Some(secret), None).await.0, StatusCode::OK);

    for _ in 0..2 {
        assert_eq!(server.request(Method::DELETE, &path, Some(&owner), None).await, (StatusCode::OK, json!({})));
    }

    let (status, error) = server.request(Method::GET, "/api/scopes", Some(secret), None).await;
    assert_eq!((status, &error["code"]), (StatusCode::UNAUTHORIZED, &json!("credential_refused")));
    let (_, listing) = server.request(Method::GET, &format!("/api/scopes/{scope}/keys"), Some(&owner), None).await;
    assert_eq!(listing, json!({ "keys": [] }));
}

// A digest the server never writes is a fault of its own store: the caller is told so, and
// repeats the request, rather than told that a key it holds is wrong.
#[tokio::test]
async fn a_key_whose_record_keeps_a_digest_that_does_not_read_is_answered_as_the_servers_failure() {
    let server = TestServer::start().await;
    let owner = server.session("owner").await;
    let scope = server.scope(&owner, "Acme").await;
    let (_, issued) = issue(&server, &owner, &scope, json!({ "name": "Warehouse" })).await;
    let id = EntityId::from_base64(issued["key"]["id"].as_str().unwrap()).unwrap();
    let transaction = server.context.begin();
    transaction.get::<ApiKey>(&id).await.unwrap().secret_hash().unwrap().set(&"not a digest".to_owned()).unwrap();
    transaction.commit().await.unwrap();

    let (status, error) = server.request(Method::GET, "/api/scopes", issued["secret"].as_str(), None).await;

    assert_eq!((status, &error["code"]), (StatusCode::INTERNAL_SERVER_ERROR, &json!("internal_failure")), "{error}");
}

#[tokio::test]
async fn a_key_neither_issues_nor_revokes_keys() {
    let server = TestServer::start().await;
    let owner = server.session("owner").await;
    let scope = server.scope(&owner, "Acme").await;
    let (_, issued) = issue(&server, &owner, &scope, json!({ "name": "Warehouse" })).await;
    let secret = issued["secret"].as_str().unwrap();

    let (status, error) = issue(&server, secret, &scope, json!({ "name": "Another" })).await;
    assert_eq!((status, &error["code"]), (StatusCode::FORBIDDEN, &json!("not_authorized")));
    let path = format!("/api/keys/{}", issued["key"]["id"].as_str().unwrap());
    let (status, error) = server.request(Method::DELETE, &path, Some(secret), None).await;
    assert_eq!((status, &error["code"]), (StatusCode::FORBIDDEN, &json!("not_authorized")));
}
