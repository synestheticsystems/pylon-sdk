//! Making scopes and sub-scopes, and listing what a credential reaches.

use ankurah::{property::Ref, EntityId};
use axum::http::{Method, StatusCode};
use koinon_pylon_model::registry::ScopeMember;
use serde_json::json;

use crate::{
    registry::scopes::tests::admit,
    test_server::{principal, TestServer},
};

#[tokio::test]
async fn a_person_makes_a_scope_and_a_sub_scope_and_finds_both_in_their_listing() {
    let server = TestServer::start().await;
    let token = server.session("person-1").await;

    let (status, scope) = server.request(Method::POST, "/api/scopes", Some(&token), Some(json!({ "name": "Acme" }))).await;
    assert_eq!(status, StatusCode::OK);
    let id = scope["id"].as_str().unwrap();
    assert_eq!(scope, json!({ "id": id, "name": "Acme", "whole_scope": true, "sub_scopes": [], "stations": [] }));
    let (status, sub_scope) =
        server.request(Method::POST, &format!("/api/scopes/{id}/sub-scopes"), Some(&token), Some(json!({ "name": "East" }))).await;
    assert_eq!(status, StatusCode::OK, "{sub_scope}");

    let (status, listing) = server.request(Method::GET, "/api/scopes", Some(&token), None).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        listing,
        json!({ "scopes": [{ "id": id, "name": "Acme", "whole_scope": true, "sub_scopes": [sub_scope], "stations": [] }] })
    );
}

#[tokio::test]
async fn a_scope_needs_a_name() {
    let server = TestServer::start().await;
    let token = server.session("person-1").await;
    let (status, error) = server.request(Method::POST, "/api/scopes", Some(&token), Some(json!({ "name": "  " }))).await;
    assert_eq!((status, &error["code"]), (StatusCode::BAD_REQUEST, &json!("bad_request")));
}

#[tokio::test]
async fn only_a_member_of_the_whole_scope_makes_a_sub_scope_and_a_stranger_does_not_learn_it_exists() {
    let server = TestServer::start().await;
    let owner = server.session("owner").await;
    let scope = server.scope(&owner, "Acme").await;
    let (_, east) =
        server.request(Method::POST, &format!("/api/scopes/{scope}/sub-scopes"), Some(&owner), Some(json!({ "name": "East" }))).await;
    let east_member = server.session("east-member").await;
    let stranger = server.session("stranger").await;
    let in_east = ScopeMember { scope: Ref::new(EntityId::from_base64(east["id"].as_str().unwrap()).unwrap()) };
    admit(&server.context, principal(&east_member), in_east).await;
    let path = format!("/api/scopes/{scope}/sub-scopes");

    let (status, error) = server.request(Method::POST, &path, Some(&east_member), Some(json!({ "name": "West" }))).await;
    assert_eq!((status, &error["code"]), (StatusCode::FORBIDDEN, &json!("not_authorized")));
    let (status, error) = server.request(Method::POST, &path, Some(&stranger), Some(json!({ "name": "West" }))).await;
    assert_eq!((status, &error["code"]), (StatusCode::NOT_FOUND, &json!("not_found")));

    let (_, listing) = server.request(Method::GET, "/api/scopes", Some(&east_member), None).await;
    assert_eq!(listing, json!({ "scopes": [{ "id": scope, "name": "Acme", "whole_scope": false, "sub_scopes": [east], "stations": [] }] }));
}

#[tokio::test]
async fn an_api_key_lists_its_own_scope_and_makes_none() {
    let server = TestServer::start().await;
    let owner = server.session("owner").await;
    let scope = server.scope(&owner, "Acme").await;
    server.scope(&owner, "Other").await;
    let (_, issued) =
        server.request(Method::POST, &format!("/api/scopes/{scope}/keys"), Some(&owner), Some(json!({ "name": "Warehouse" }))).await;
    let secret = issued["secret"].as_str().unwrap();

    let (status, listing) = server.request(Method::GET, "/api/scopes", Some(secret), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listing["scopes"].as_array().unwrap().iter().map(|scope| scope["name"].clone()).collect::<Vec<_>>(), [json!("Acme")]);

    let (status, error) = server.request(Method::POST, "/api/scopes", Some(secret), Some(json!({ "name": "Mine" }))).await;
    assert_eq!((status, &error["code"]), (StatusCode::FORBIDDEN, &json!("not_authorized")));
}
