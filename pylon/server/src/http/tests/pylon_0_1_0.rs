//! Today's HTTP surface against what Pylon 0.1.0's server was sent, and on the store it kept.
//! Callers and the web app of 0.1.0 go on sending the same methods to the same paths, so each
//! still reaches its route. And on the store, as the release left it, the key 0.1.0 issued still
//! reaches the station registered under it, with its devices, and a repeat of a job it recorded is
//! that same job, answered from its record when the station reported it sent, and sent to the
//! station again under its record when it failed, once. Callers and stations of 0.1.0 hold those
//! keys, grants and job ids, and Koinon Cloud's store holds those records.
//!
//! The methods and paths are those of the protocol's record of 0.1.0's HTTP exchanges, whose test
//! of the bodies says how it was made (`pylon/protocol/src/rest/pylon_0_1_0.rs`). The store is the
//! one the run of 0.1.0 left, which `crate::pylon_0_1_0_run` describes.

use axum::http::{Method, StatusCode};
use base64::{engine::general_purpose::STANDARD, Engine};
use iroh::SecretKey;
use koinon_pylon_protocol::{
    rest::{HEALTH_PATH, SESSION_PATH, WELL_KNOWN_PATH},
    HelloReply, Reply, RequestToServer, RequestToStation,
};
use serde_json::{json, Value};

use crate::{
    pylon_0_1_0_run::{on_the_store, PACK_BENCH_3, PACK_BENCH_3_SECRET, PRINTER, SCALE},
    stations::test_station::{Answers, FakeStation},
    test_server::{TestServer, SERVER_NAME},
};

/// What 0.1.0's server was sent and answered over HTTP, one exchange a line: the protocol's
/// record, read from that crate's sources, since the routes that answered it are this server's.
const EXCHANGES: &str = include_str!("../../../../protocol/src/rest/pylon-0.1.0/exchanges.jsonl");

/// The secret of the key Warehouse system, as 0.1.0's server issued it.
const WAREHOUSE_SYSTEM_SECRET: &str = "pylon_key_P-ZlPeb2A3kwkkMDx1FrO7HQYXwO_oGJqXfsBloJFjY.2zF3YPC45jc-cx1BYgcFaMEWZfdYgiCn4LyFEc0T8mM";
/// The secret of the key East packing, as 0.1.0's server issued it before Ada revoked the key.
const EAST_PACKING_SECRET: &str = "pylon_key_ELy8rRc2JDYl5QB5-0mQAPhNfCQrHSlPormCL7D3UN8.q5QCJJb3KBuR3i57umDrTx-6wKrKca4xwdNtfMNsK7Q";
/// The labels of order-1001-label and order-1002-label, as the caller sent them.
const LABEL_1001: &[u8] = b"^XA^FO50,50^ADN,36,20^FDOrder 1001^FS^XZ";
const LABEL_1002: &[u8] = b"^XA^FO50,50^ADN,36,20^FDOrder 1002^FS^XZ";
/// The record 0.1.0's server made of order-1002-label, under whose id it sent the job to Pack
/// bench 3.
const FAILED_JOB: &str = "RBEka6HtX3HuuyFyk4bnCzXrA8LbgnjVQdS7b89qRuw";

/// A print on Pack bench 3's printer, as the caller sent its jobs to 0.1.0.
fn print(job_id: &str, name: &str, label: &[u8]) -> Value {
    json!({
        "device": PRINTER,
        "job_id": job_id,
        "name": name,
        "asked_by": "packer 7",
        "document_format": "application/x-zpl2",
        "copies": 1,
        "document": STANDARD.encode(label),
    })
}

/// How the route that 0.1.0 was sent at `path` answers a request with neither a credential nor a
/// body, by its status and error code: the well-known document and the health check succeed, the
/// web app's sign-in, which takes no credential, is refused for the body it lacks, and every other
/// route is refused for the credential it lacks. So a path with no route, answered 404, a route
/// that no longer takes the method, answered 405, and a route that fails, answered 500, each
/// differs from the answer here.
fn answer_without_credential_or_body(path: &str) -> (StatusCode, Option<&'static str>) {
    match path {
        WELL_KNOWN_PATH | HEALTH_PATH => (StatusCode::OK, None),
        SESSION_PATH => (StatusCode::BAD_REQUEST, Some("bad_request")),
        _ => (StatusCode::UNAUTHORIZED, Some("no_credential")),
    }
}

/// `listing` cut down to the fields of `released`, so that a registry may tell its newer callers
/// more than 0.1.0 did, such as a station's key, without failing the freeze: 0.1.0's listing types
/// read only the fields they declare. Of each object it keeps the fields that the object in the
/// same place of `released` has, and of each array every element, so a scope, station or device
/// more or fewer, or a released field gone or changed, still differs from `released`.
fn released_fields(listing: &Value, released: &Value) -> Value {
    match (listing, released) {
        (Value::Object(listing), Value::Object(released)) => Value::Object(
            listing.iter().filter_map(|(field, value)| Some((field.clone(), released_fields(value, released.get(field)?)))).collect(),
        ),
        (Value::Array(listing), Value::Array(released)) => Value::Array(
            listing
                .iter()
                .enumerate()
                .map(|(at, element)| released.get(at).map_or_else(|| element.clone(), |released| released_fields(element, released)))
                .collect(),
        ),
        _ => listing.clone(),
    }
}

#[tokio::test]
async fn every_method_and_path_0_1_0_was_sent_is_answered_by_its_route_today_as_a_request_without_credential_or_body_is() {
    let server = TestServer::start().await;
    for line in EXCHANGES.lines() {
        let exchange: Value = serde_json::from_str(line).unwrap();
        let (method, path) = (exchange["method"].as_str().unwrap(), exchange["path"].as_str().unwrap());

        let (status, answer) = server.request(method.parse().unwrap(), path, None, None).await;

        assert_eq!((status, answer["code"].as_str()), answer_without_credential_or_body(path), "{method} {path}: {answer}");
    }
}

#[tokio::test]
async fn the_key_0_1_0_issued_lists_the_station_registered_under_0_1_0_with_its_devices_and_the_key_revoked_is_refused() {
    let (server, _store) = on_the_store().await;

    let (status, mut listing) = server.request(Method::GET, "/api/scopes", Some(WAREHOUSE_SYSTEM_SECRET), None).await;

    assert_eq!(status, StatusCode::OK, "{listing}");
    if let Some(devices) = listing.pointer_mut("/scopes/0/stations/0/devices").and_then(Value::as_array_mut) {
        devices.sort_by_key(|device| device["id"].to_string());
    }
    let released = json!({ "scopes": [{
        "id": "h3N_j0pYcpyzDFSD8PUjoRXFL5JO68dhNWw4a4znRn0",
        "name": "Acme",
        "whole_scope": true,
        "sub_scopes": [{ "id": "JFAz59srTQR1NEM1bBO4jCW7U0OmDgmyu9YL0AEt1gI", "name": "East" }],
        "stations": [{
            "id": PACK_BENCH_3,
            "name": "Pack bench 3",
            "connected": false,
            "devices": [
                {
                    "id": SCALE,
                    "name": "M10 10 lb Digital Postal Scale",
                    "kind": "scale",
                    "driver": null,
                    "document_formats": null,
                    "media": null,
                },
                {
                    "id": PRINTER,
                    "name": "Pack bench labels",
                    "kind": "printer",
                    "driver": "Zebra ZPL Label Printer",
                    "document_formats": ["application/vnd.cups-raw", "application/pdf", "application/x-zpl2"],
                    "media": { "name": "4x6", "width_mm": 101.6, "height_mm": 152.4 },
                },
            ],
        }],
    }] });
    assert_eq!(released_fields(&listing, &released), released, "{listing}");
    let (status, refused) = server.request(Method::GET, "/api/scopes", Some(EAST_PACKING_SECRET), None).await;
    assert_eq!((status, refused["code"].as_str()), (StatusCode::UNAUTHORIZED, Some("credential_refused")), "{refused}");
}

#[tokio::test]
async fn a_repeat_of_a_job_0_1_0_reported_sent_is_answered_from_its_record_and_another_document_under_its_id_is_refused() {
    let (server, _store) = on_the_store().await;

    let (status, report) = server
        .request(Method::POST, "/api/print", Some(WAREHOUSE_SYSTEM_SECRET), Some(print("order-1001-label", "Order 1001", LABEL_1001)))
        .await;

    // No station is connected, so the report can only be the one 0.1.0 recorded.
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        report,
        json!({ "state": "sent", "failure": null, "accepted_ms": 1_795_219_543_649i64, "finished_ms": 1_795_219_543_801i64 })
    );
    let other = print("order-1001-label", "Order 1001", b"^XA^XZ");
    let (status, refused) = server.request(Method::POST, "/api/print", Some(WAREHOUSE_SYSTEM_SECRET), Some(other)).await;
    assert_eq!((status, refused["code"].as_str()), (StatusCode::BAD_REQUEST, Some("bad_request")), "{refused}");
}

// The station reports the job sent when it is sent again, and the server records that on the
// record 0.1.0 made, so a caller that repeats it once more is answered from the record and prints
// nothing a second time.
#[tokio::test]
async fn a_repeat_of_a_job_that_failed_under_0_1_0_goes_to_its_station_again_once_under_the_record_0_1_0_made() {
    let (server, _store) = on_the_store().await;
    let station = FakeStation::connect_as(&server, SecretKey::from_bytes(&PACK_BENCH_3_SECRET), Answers::default()).await;
    let hello: Reply<HelloReply> = station.ask(&RequestToServer::Hello {}).await;
    let signed_in = Reply::Answer(HelloReply { signed_in: true, server_name: SERVER_NAME.into() });
    assert_eq!(hello, signed_in, "Pack bench 3 holds the grant 0.1.0 wrote for it");
    let repeat = || {
        server.request(Method::POST, "/api/print", Some(WAREHOUSE_SYSTEM_SECRET), Some(print("order-1002-label", "Order 1002", LABEL_1002)))
    };

    let (status, report) = repeat().await;
    let again = repeat().await;

    assert_eq!((status, report["state"].as_str()), (StatusCode::OK, Some("sent")), "{report}");
    assert_eq!(again, (StatusCode::OK, report), "the repeat once the job was sent is answered with the same report");
    let received = station.received.lock().unwrap();
    let [RequestToStation::Print { job, device, document, .. }] = received.as_slice() else {
        panic!("the station was sent {received:?}");
    };
    assert_eq!((job.as_str(), device.as_str(), document.as_slice()), (FAILED_JOB, PRINTER, LABEL_1002));
}
