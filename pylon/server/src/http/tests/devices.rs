//! Printing and weighing through the API on a station dialled in over iroh: each request passes
//! down the station's connection and is answered with what the station answered.

use std::time::Duration;

use ankurah::EntityId;
use ankurah_commons::records::Closed;
use axum::http::{Method, StatusCode};
use base64::{engine::general_purpose::STANDARD, Engine};
use koinon_commons::devices::Station;
use koinon_pylon_protocol::{Pushed, Refusal, RefusalCode, RegistrationScope, Reply, RequestToStation};
use serde_json::{json, Value};

use crate::{
    records::{close, now},
    stations::test_station::{Answers, FakeStation},
    test_server::TestServer,
};

/// A server with a station that its owner registered in the scope Acme, which pushed its record,
/// a printer of ZPL labels and a scale, and an API key of the scope.
struct Bench {
    server: TestServer,
    owner: String,
    station: FakeStation,
    /// The station's own record.
    record: EntityId,
    printer: EntityId,
    scale: EntityId,
    key: String,
}

async fn bench(answers: Answers) -> Bench {
    bench_as(answers, iroh::SecretKey::generate()).await
}

async fn bench_as(answers: Answers, secret: iroh::SecretKey) -> Bench {
    let server = TestServer::start().await;
    let owner = server.session("owner").await;
    let scope = server.scope(&owner, "Acme").await;
    let station = FakeStation::connect_as(&server, secret, answers).await;
    let record = station.register(&server, "owner", RegistrationScope::Listed { id: scope.clone(), sub_scope: None }).await;
    let printer = station.records.printer(record, "Labels", &["application/vnd.cups-raw", "application/x-zpl2"]).await;
    let scale = station.records.scale(record, "Scale").await;
    assert_eq!(station.push(&[record, printer, scale]).await, Reply::Answer(Pushed { count: 3 }));
    let (_, issued) =
        server.request(Method::POST, &format!("/api/scopes/{scope}/keys"), Some(&owner), Some(json!({ "name": "Warehouse" }))).await;
    let key = issued["secret"].as_str().unwrap().to_owned();
    Bench { server, owner, station, record, printer, scale, key }
}

fn print(device: EntityId, job_id: &str, document: &[u8], format: &str) -> Value {
    json!({
        "device": device.to_base64(),
        "job_id": job_id,
        "name": "Order 1001",
        "asked_by": "packer-7",
        "document_format": format,
        "copies": 1,
        "document": STANDARD.encode(document),
    })
}

/// The prints the station was sent.
fn prints(station: &FakeStation) -> Vec<RequestToStation> {
    station.received.lock().unwrap().iter().filter(|request| matches!(request, RequestToStation::Print { .. })).cloned().collect()
}

// A restored v1 connection may share the station key with a newer approval, but cannot
// exercise that approval through unsigned legacy requests.
#[tokio::test]
async fn a_v2_registration_never_sends_jobs_on_a_v1_connection() {
    use crate::{records::stage, registry::registrations};
    use ankurah::model::Mutable;
    use ankurah_commons::{
        authority::Grant,
        envelope::EnvelopeComponent,
        identity::{KeyOwnership, Principal, PrincipalKind},
        property::{Identity, RefList},
    };
    use koinon_commons::jobs::operations::{DoPrint, DoWeigh};
    use koinon_pylon_model::jobs::DeviceTaskView;

    let bench = bench(Answers::default()).await;
    let context = &bench.server.context;
    let legacy = registrations::open_for_key(context, &bench.station.key).await.unwrap().unwrap();
    let (_, discovery) = bench.server.request(Method::GET, "/.well-known/koinon-pylon", None, None).await;
    let application = EntityId::from_base64(discovery["principal"].as_str().unwrap()).unwrap();
    let owner =
        KeyOwnership { key: Identity::Ed25519(*koinon_pylon_protocol::public_key_from_text(&bench.station.key).unwrap().as_bytes()) };
    let transaction = context.begin();
    let station = transaction.get::<Station>(&bench.record).await.unwrap();
    stage(
        context,
        station.entity(),
        &Principal { kind: PrincipalKind::Application, handle: "station".into(), display_name: "Station".into() },
    )
    .await
    .unwrap();
    stage(context, station.entity(), &owner).await.unwrap();
    let grant = transaction
        .create(&Grant {
            grantor: bench.record.into(),
            grantee: application.into(),
            parent: None,
            may_delegate: true,
            permissions: RefList(vec![DoPrint::id(), DoWeigh::id()]),
            targets: RefList(vec![bench.record]),
        })
        .await
        .unwrap();
    stage(context, grant.entity(), &owner).await.unwrap();
    transaction.commit().await.unwrap();
    registrations::register_for(context, &bench.station.key, bench.record, application, legacy.placement, legacy.registered_by)
        .await
        .unwrap();
    assert!(registrations::open_for(context, &bench.station.key, application).await.unwrap().unwrap().grant.is_some());

    for (path, request) in [
        ("/api/print", print(bench.printer, "no-downgrade", b"^XA^XZ", "application/x-zpl2")),
        ("/api/weigh", json!({ "device": bench.scale.to_base64() })),
    ] {
        let (status, error) = bench.server.request(Method::POST, path, Some(&bench.key), Some(request)).await;
        assert_eq!((status, &error["code"]), (StatusCode::FORBIDDEN, &json!("not_authorized")), "{path}: {error}");
    }
    assert!(bench.station.received.lock().unwrap().is_empty());
    assert!(context.fetch::<DeviceTaskView>("true").await.unwrap().is_empty());
}

#[tokio::test]
async fn a_v1_approval_never_sends_jobs_on_a_v2_connection() {
    use koinon_pylon_protocol::{
        read_frame_bytes, write_frame_bytes, InEnvelope, RegistryHello, RequestToRegistry, ALPN_2, MAX_REPLY_LEN,
        MAX_REQUEST_TO_REGISTRY_LEN,
    };

    let secret = iroh::SecretKey::generate();
    let bench = bench_as(Answers::default(), secret.clone()).await;
    let (_endpoint, connection) = bench.server.dial_under(secret, ALPN_2).await;
    // A Hello response proves the server has selected this replacement connection.
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    write_frame_bytes(&mut send, &RequestToRegistry::Hello.envelope().unwrap(), MAX_REQUEST_TO_REGISTRY_LEN).await.unwrap();
    send.finish().unwrap();
    let reply = Reply::<RegistryHello>::read(&read_frame_bytes(&mut recv, MAX_REPLY_LEN).await.unwrap()).unwrap();
    assert!(matches!(reply, Reply::Answer(RegistryHello { registered, .. }) if registered.is_empty()));

    for (path, request) in [
        ("/api/print", print(bench.printer, "no-upgrade", b"^XA^XZ", "application/x-zpl2")),
        ("/api/weigh", json!({ "device": bench.scale.to_base64() })),
    ] {
        let (status, error) = bench.server.request(Method::POST, path, Some(&bench.key), Some(request)).await;
        assert_eq!((status, &error["code"]), (StatusCode::NOT_FOUND, &json!("not_found")), "{path}: {error}");
    }
    assert!(tokio::time::timeout(Duration::from_millis(50), connection.accept_bi()).await.is_err());
}

#[tokio::test]
async fn a_print_goes_to_the_station_untouched_and_is_answered_with_the_stations_report() {
    let bench = bench(Answers::default()).await;

    let (status, report) = bench
        .server
        .request(Method::POST, "/api/print", Some(&bench.key), Some(print(bench.printer, "1001", b"^XA^XZ", "application/x-zpl2")))
        .await;

    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        report,
        json!({ "state": "sent", "failure": null, "accepted_ms": 1_795_000_000_000i64, "finished_ms": 1_795_000_000_250i64 })
    );
    let sent = prints(&bench.station);
    let [RequestToStation::Print { device, document, document_format, asked_by, .. }] = sent.as_slice() else {
        panic!("one print: {sent:?}")
    };
    assert_eq!(
        (device.as_str(), document.as_slice(), document_format.as_str()),
        (bench.printer.to_base64().as_str(), &b"^XA^XZ"[..], "application/x-zpl2")
    );
    assert_eq!(asked_by.as_deref(), Some("packer-7"));
}

#[tokio::test]
async fn a_repeat_of_a_job_id_is_answered_with_the_earlier_report_and_prints_nothing_again() {
    let bench = bench(Answers::default()).await;
    let request = print(bench.printer, "1001", b"^XA^XZ", "application/x-zpl2");

    let first = bench.server.request(Method::POST, "/api/print", Some(&bench.key), Some(request.clone())).await;
    let again = bench.server.request(Method::POST, "/api/print", Some(&bench.key), Some(request)).await;

    assert_eq!(first, again);
    assert_eq!(prints(&bench.station).len(), 1);
}

// A key placed in a sub-scope finds its jobs by that sub-scope as well as by the scope.
#[tokio::test]
async fn a_repeat_from_a_key_placed_in_a_sub_scope_prints_nothing_again() {
    let server = TestServer::start().await;
    let owner = server.session("owner").await;
    let scope = server.scope(&owner, "Acme").await;
    let (_, east) =
        server.request(Method::POST, &format!("/api/scopes/{scope}/sub-scopes"), Some(&owner), Some(json!({ "name": "East" }))).await;
    let east = east["id"].as_str().unwrap().to_owned();
    let station = FakeStation::connect(&server, Answers::default()).await;
    let in_east = RegistrationScope::Listed { id: scope.clone(), sub_scope: Some(east.clone()) };
    let record = station.register(&server, "owner", in_east).await;
    let printer = station.records.printer(record, "Labels", &["application/x-zpl2"]).await;
    assert_eq!(station.push(&[record, printer]).await, Reply::Answer(Pushed { count: 2 }));
    let (_, issued) = server
        .request(Method::POST, &format!("/api/scopes/{scope}/keys"), Some(&owner), Some(json!({ "name": "East", "sub_scope": east })))
        .await;
    let key = issued["secret"].as_str().unwrap();
    let request = print(printer, "1001", b"^XA^XZ", "application/x-zpl2");

    let first = server.request(Method::POST, "/api/print", Some(key), Some(request.clone())).await;
    let again = server.request(Method::POST, "/api/print", Some(key), Some(request)).await;

    assert_eq!(first.0, StatusCode::OK, "{}", first.1);
    assert_eq!(first, again);
    assert_eq!(prints(&station).len(), 1);
}

// The model's `ScopeMember` states that a station placed in a scope as a whole serves each of its
// sub-scopes.
#[tokio::test]
async fn a_key_placed_in_a_sub_scope_lists_and_prints_on_a_station_of_the_whole_scope() {
    let bench = bench(Answers::default()).await;
    let (_, listing) = bench.server.request(Method::GET, "/api/scopes", Some(&bench.owner), None).await;
    let scope = listing["scopes"][0]["id"].as_str().unwrap().to_owned();
    let (_, east) = bench
        .server
        .request(Method::POST, &format!("/api/scopes/{scope}/sub-scopes"), Some(&bench.owner), Some(json!({ "name": "East" })))
        .await;
    let new_key = json!({ "name": "East", "sub_scope": east["id"] });
    let (_, issued) = bench.server.request(Method::POST, &format!("/api/scopes/{scope}/keys"), Some(&bench.owner), Some(new_key)).await;
    let key = issued["secret"].as_str().unwrap();

    let (status, listing) = bench.server.request(Method::GET, "/api/scopes", Some(key), None).await;
    assert_eq!(status, StatusCode::OK, "{listing}");
    assert_eq!(listing["scopes"][0]["whole_scope"], json!(false));
    let devices = &listing["scopes"][0]["stations"][0]["devices"];
    assert_eq!(devices.as_array().map(Vec::len), Some(2), "{listing}");
    let (status, report) = bench
        .server
        .request(Method::POST, "/api/print", Some(key), Some(print(bench.printer, "1001", b"^XA^XZ", "application/x-zpl2")))
        .await;
    assert_eq!((status, &report["state"]), (StatusCode::OK, &json!("sent")), "{report}");
    assert_eq!(prints(&bench.station).len(), 1);
}

#[tokio::test]
async fn a_job_id_that_asks_for_something_else_is_a_bad_request() {
    let bench = bench(Answers::default()).await;
    bench
        .server
        .request(Method::POST, "/api/print", Some(&bench.key), Some(print(bench.printer, "1001", b"^XA^XZ", "application/x-zpl2")))
        .await;

    let (status, error) = bench
        .server
        .request(Method::POST, "/api/print", Some(&bench.key), Some(print(bench.printer, "1001", b"^XA^FDother^XZ", "application/x-zpl2")))
        .await;

    assert_eq!((status, &error["code"]), (StatusCode::BAD_REQUEST, &json!("bad_request")));
    assert_eq!(prints(&bench.station).len(), 1);
}

#[tokio::test]
async fn a_format_the_printer_does_not_take_and_a_print_on_a_scale_are_unsupported_and_never_sent() {
    let bench = bench(Answers::default()).await;

    let (status, error) = bench
        .server
        .request(Method::POST, "/api/print", Some(&bench.key), Some(print(bench.printer, "1", b"%PDF", "application/pdf")))
        .await;
    assert_eq!((status, &error["code"]), (StatusCode::UNPROCESSABLE_ENTITY, &json!("unsupported")), "{error}");
    let (status, error) = bench
        .server
        .request(Method::POST, "/api/print", Some(&bench.key), Some(print(bench.scale, "2", b"^XA^XZ", "application/x-zpl2")))
        .await;
    assert_eq!((status, &error["code"]), (StatusCode::UNPROCESSABLE_ENTITY, &json!("unsupported")));
    let (status, error) =
        bench.server.request(Method::POST, "/api/weigh", Some(&bench.key), Some(json!({ "device": bench.printer.to_base64() }))).await;
    assert_eq!((status, &error["code"]), (StatusCode::UNPROCESSABLE_ENTITY, &json!("unsupported")));

    assert!(bench.station.received.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_weigh_is_answered_with_the_scales_reading() {
    let bench = bench(Answers::default()).await;

    let (status, weight) =
        bench.server.request(Method::POST, "/api/weigh", Some(&bench.key), Some(json!({ "device": bench.scale.to_base64() }))).await;

    assert_eq!((status, weight), (StatusCode::OK, json!({ "status": "stable", "value": 1.25, "unit": "kilograms" })));
}

#[tokio::test]
async fn a_person_prints_a_test_page_with_their_session() {
    let bench = bench(Answers::default()).await;

    let (status, report) = bench
        .server
        .request(Method::POST, "/api/print", Some(&bench.owner), Some(print(bench.printer, "test-1", b"^XA^XZ", "application/x-zpl2")))
        .await;

    assert_eq!((status, &report["state"]), (StatusCode::OK, &json!("sent")));
}

#[tokio::test]
async fn the_stations_refusal_is_passed_on_and_a_repeat_of_the_refused_job_is_tried_again() {
    let refused = Refusal { code: RefusalCode::DeviceUnavailable, message: "the print system refuses work".into() };
    let bench = bench(Answers { print: Reply::Refusal(refused), ..Answers::default() }).await;
    let request = print(bench.printer, "1001", b"^XA^XZ", "application/x-zpl2");

    for _ in 0..2 {
        let (status, error) = bench.server.request(Method::POST, "/api/print", Some(&bench.key), Some(request.clone())).await;
        assert_eq!(error, json!({ "code": "device_unavailable", "message": "the print system refuses work" }));
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }
    let sent = prints(&bench.station);
    let jobs: Vec<&String> = sent
        .iter()
        .map(|print| match print {
            RequestToStation::Print { job, .. } => job,
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[0], jobs[1], "the repeat goes under the id of the server's record of the job");
}

/// Closes the bench's station's connection, and waits until the server's listing says so.
async fn disconnect(bench: &Bench) {
    bench.station.connection.close(0u32.into(), b"gone");
    let mut connected = json!(true);
    for _ in 0..50 {
        let (_, listing) = bench.server.request(Method::GET, "/api/scopes", Some(&bench.owner), None).await;
        connected = listing["scopes"][0]["stations"][0]["connected"].clone();
        if connected == json!(false) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(connected, json!(false));
}

#[tokio::test]
async fn a_station_that_is_not_connected_is_refused_the_job_and_the_listing_says_so() {
    let bench = bench(Answers::default()).await;
    let (_, listing) = bench.server.request(Method::GET, "/api/scopes", Some(&bench.owner), None).await;
    assert_eq!(listing["scopes"][0]["stations"][0]["connected"], json!(true));
    assert_eq!(listing["scopes"][0]["stations"][0]["devices"].as_array().unwrap().len(), 2, "{listing}");

    disconnect(&bench).await;

    let (status, error) = bench
        .server
        .request(Method::POST, "/api/print", Some(&bench.key), Some(print(bench.printer, "1001", b"^XA^XZ", "application/x-zpl2")))
        .await;
    assert_eq!((status, &error["code"]), (StatusCode::SERVICE_UNAVAILABLE, &json!("station_not_connected")));
}

// A caller that lost the answer to a job that printed learns so from a repeat, and one that
// reuses the job's id for another document hears that it must change its request, whether or
// not the station is connected.
#[tokio::test]
async fn while_the_station_is_away_a_sent_job_is_answered_from_the_record_and_a_conflicting_one_refused() {
    let bench = bench(Answers::default()).await;
    let request = print(bench.printer, "1001", b"^XA^XZ", "application/x-zpl2");
    let (_, sent) = bench.server.request(Method::POST, "/api/print", Some(&bench.key), Some(request.clone())).await;
    disconnect(&bench).await;

    let again = bench.server.request(Method::POST, "/api/print", Some(&bench.key), Some(request)).await;
    let (status, error) = bench
        .server
        .request(Method::POST, "/api/print", Some(&bench.key), Some(print(bench.printer, "1001", b"^XA^FDother^XZ", "application/x-zpl2")))
        .await;

    assert_eq!(again, (StatusCode::OK, sent));
    assert_eq!((status, &error["code"]), (StatusCode::BAD_REQUEST, &json!("bad_request")));
}

// The listing leaves out a station that retired its own record, so its devices are none that a
// caller reaches, and a job for one would go to a station that has said it no longer serves.
#[tokio::test]
async fn a_station_that_retired_its_record_is_not_listed_and_its_devices_are_not_found() {
    let bench = bench(Answers::default()).await;
    let transaction = bench.station.records.context.begin();
    let retired = Closed { closed: Some(now()), by: None, outcome: Some("retired".into()), reason: None };
    close::<Station>(&bench.station.records.context, &transaction, bench.record, &retired).await.unwrap();
    transaction.commit().await.unwrap();
    assert_eq!(bench.station.push(&[bench.record]).await, Reply::Answer(Pushed { count: 2 }));

    let (_, listing) = bench.server.request(Method::GET, "/api/scopes", Some(&bench.owner), None).await;
    let (printed, print_error) = bench
        .server
        .request(Method::POST, "/api/print", Some(&bench.key), Some(print(bench.printer, "1001", b"^XA^XZ", "application/x-zpl2")))
        .await;
    let (weighed, weigh_error) =
        bench.server.request(Method::POST, "/api/weigh", Some(&bench.key), Some(json!({ "device": bench.scale.to_base64() }))).await;

    assert_eq!(listing["scopes"][0]["stations"], json!([]), "{listing}");
    assert_eq!((printed, &print_error["code"]), (StatusCode::NOT_FOUND, &json!("not_found")), "{print_error}");
    assert_eq!((weighed, &weigh_error["code"]), (StatusCode::NOT_FOUND, &json!("not_found")), "{weigh_error}");
    assert!(bench.station.received.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_device_outside_what_a_key_reaches_is_not_found() {
    let bench = bench(Answers::default()).await;
    let other = bench.server.scope(&bench.owner, "Other").await;
    let (_, issued) = bench
        .server
        .request(Method::POST, &format!("/api/scopes/{other}/keys"), Some(&bench.owner), Some(json!({ "name": "Elsewhere" })))
        .await;
    let elsewhere = issued["secret"].as_str().unwrap();

    let (status, error) = bench
        .server
        .request(Method::POST, "/api/print", Some(elsewhere), Some(print(bench.printer, "1", b"^XA^XZ", "application/x-zpl2")))
        .await;

    assert_eq!((status, &error["code"]), (StatusCode::NOT_FOUND, &json!("not_found")));
    assert!(bench.station.received.lock().unwrap().is_empty());
}
