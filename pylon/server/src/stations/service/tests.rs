//! What a connection can make the server hold: a few requests open at once, each given a while
//! to arrive, on a connection given a while to sign a person in or to show that its key holds a
//! grant. Each test dials a server whose waits are short enough to see one end.

use koinon_pylon_model::migration::LegacyNodeGrant;
use std::time::Duration;

use ankurah::{model::Mutable, property::Ref, EntityId};
use iroh::{endpoint::ConnectionError, SecretKey};
use koinon_pylon_model::registry::{ScopeMember, StationAssignment};
use koinon_pylon_protocol::{public_key_text, read_frame, write_frame, HelloReply, Reply, RequestToServer, MAX_REPLY_LEN};

use super::*;
use crate::{
    records::stage,
    registry::scopes::{
        make_scope,
        tests::{name, person},
    },
    stations::test_station::{Answers, FakeStation},
    test_server::TestServer,
};

/// A wait no test reaches.
const LONG: Duration = Duration::from_secs(600);

/// How long a test gives the server to do what it should have done by then.
const IN_TIME: Duration = Duration::from_secs(10);

/// Whether the server closed a connection with the close `code`, which `closed` reports.
fn closed_with(closed: &ConnectionError, code: CloseCode) -> bool {
    matches!(closed, ConnectionError::ApplicationClosed(close) if close.error_code == VarInt::from_u32(code.code()))
}

#[tokio::test]
async fn a_connection_on_which_no_one_signs_in_is_closed_once_its_wait_ends() {
    let server = TestServer::start_waiting(Waits { request: LONG, sign_in: Duration::from_millis(500) }).await;
    let (_endpoint, connection) = server.dial(SecretKey::generate()).await;

    let closed = tokio::time::timeout(IN_TIME, connection.closed()).await.expect("the server closes the connection");

    assert!(closed_with(&closed, CloseCode::NotSignedInInTime), "{closed:?}");
}

// The store holds a grant for the station's key that does not read as a registration, so the
// server cannot say whether the key holds one. The fault is the server's, and the close says so
// rather than telling the station that no one signed in.
#[tokio::test]
async fn a_connection_whose_grant_the_store_cannot_read_is_closed_as_the_servers_failure() {
    let server = TestServer::start_waiting(Waits { request: LONG, sign_in: Duration::from_millis(500) }).await;
    let secret_key = SecretKey::generate();
    let acme = make_scope(&server.context, &name("Acme"), person(1)).await.unwrap();
    // A grant as the server writes one, but without the `Created` that names who registered it.
    let transaction = server.context.begin();
    let grant = transaction.create(&LegacyNodeGrant { public_key: public_key_text(&secret_key.public()) }).await.unwrap();
    stage(&server.context, grant.entity(), &StationAssignment { station: Ref::new(EntityId::from_bytes([3; 32])) }).await.unwrap();
    stage(&server.context, grant.entity(), &ScopeMember { scope: Ref::new(acme.id) }).await.unwrap();
    transaction.commit().await.unwrap();
    let (_endpoint, connection) = server.dial(secret_key).await;

    let closed = tokio::time::timeout(IN_TIME, connection.closed()).await.expect("the server closes the connection");

    assert!(closed_with(&closed, CloseCode::InternalFailure), "{closed:?}");
}

#[tokio::test]
async fn a_connection_on_which_a_person_signs_in_in_time_is_kept() {
    let sign_in = Duration::from_secs(1);
    let server = TestServer::start_waiting(Waits { request: LONG, sign_in }).await;
    let station = FakeStation::connect(&server, Answers::default()).await;
    assert!(matches!(station.sign_in(&server, "person-1").await, Reply::Answer(_)));

    tokio::time::sleep(2 * sign_in).await;

    assert!(station.connection.close_reason().is_none(), "{:?}", station.connection.close_reason());
    assert!(matches!(station.ask::<HelloReply>(&RequestToServer::Hello {}).await, Reply::Answer(_)));
}

// A station signed in dials under the grant its sign-in made, and signs no one in.
#[tokio::test]
async fn a_connection_whose_key_holds_a_grant_is_kept_without_a_sign_in() {
    let sign_in = Duration::from_secs(1);
    let server = TestServer::start_waiting(Waits { request: LONG, sign_in }).await;
    let secret_key = SecretKey::generate();
    let acme = make_scope(&server.context, &name("Acme"), person(1)).await.unwrap();
    let placement = ScopeMember { scope: Ref::new(acme.id) };
    let record = EntityId::from_bytes([3; 32]);
    registrations::register(&server.context, &public_key_text(&secret_key.public()), record, placement, person(1)).await.unwrap();
    let (_endpoint, connection) = server.dial(secret_key).await;

    tokio::time::sleep(2 * sign_in).await;

    assert!(connection.close_reason().is_none(), "{:?}", connection.close_reason());
}

// A peer that sends part of a frame, and then nothing, holds the stream's task only so long.
#[tokio::test]
async fn a_request_that_does_not_arrive_in_time_has_its_stream_dropped() {
    let server = TestServer::start_waiting(Waits { request: Duration::from_millis(500), sign_in: LONG }).await;
    let (_endpoint, connection) = server.dial(SecretKey::generate()).await;
    let (mut send, _recv) = connection.open_bi().await.unwrap();
    // A frame's length, and the start of the JSON it says will follow.
    send.write_all(&64u32.to_be_bytes()).await.unwrap();
    send.write_all(b"{\"op\":").await.unwrap();

    let stopped = tokio::time::timeout(IN_TIME, send.stopped()).await.expect("the server stops reading the stream");

    assert!(matches!(stopped, Ok(Some(_))), "{stopped:?}");
}

#[tokio::test]
async fn a_connection_holds_no_more_than_four_requests_open_at_once_and_no_one_way_stream() {
    let server = TestServer::start().await;
    let (_endpoint, connection) = server.dial(SecretKey::generate()).await;
    let mut open = Vec::new();
    for _ in 0..OPEN_REQUESTS {
        open.push(connection.open_bi().await.unwrap());
    }

    let fifth = tokio::time::timeout(Duration::from_millis(500), connection.open_bi()).await;
    let one_way = tokio::time::timeout(Duration::from_millis(500), connection.open_uni()).await;

    assert!(fifth.is_err(), "a fifth request waits for one of the four to end");
    assert!(one_way.is_err(), "no one-way stream is open to a station");
    // Once a request has its answer, another may open.
    let (mut send, mut recv) = open.remove(0);
    write_frame(&mut send, &RequestToServer::Hello {}, MAX_REQUEST_TO_SERVER_LEN).await.unwrap();
    send.finish().unwrap();
    let answered: Reply<HelloReply> = read_frame(&mut recv, MAX_REPLY_LEN).await.unwrap();
    assert!(matches!(answered, Reply::Answer(_)));
    drop((send, recv));
    assert!(tokio::time::timeout(IN_TIME, connection.open_bi()).await.is_ok(), "a request opens once another has ended");
}
