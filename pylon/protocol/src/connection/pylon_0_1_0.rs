//! What a station and a server of Pylon 0.1.0 asked each other over `koinon/pylon/1`, frame by
//! frame as the release wrote them, read by today's protocol. A station keeps the protocol it was
//! released with, and a change that an earlier station or server could not read takes a new
//! protocol (the comment on [`crate::ALPN`]), so today must read the whole of every frame 0.1.0
//! wrote, both ways, and write it back as JSON equal to the frame: the same fields with the same
//! values, and arrays in the same order, though not always in the same bytes, since its fields may
//! come in another order. Reading a frame into today's types and writing it back shows both: a part
//! that today's read dropped, or that today writes otherwise, makes the frame come back changed.
//! So a field added later must be left out of a frame that does not use it.
//!
//! A push is the exception. A server answers it with how many events it took and never writes its
//! events again: what a server owes a released push is to read it, check it and import its events
//! with the ids and parents the station gave them, as the server's tests on 0.1.0's pushes show
//! (`pylon/server/src/stations/pushed/pylon_0_1_0.rs`). So the push is read here without being
//! written back, and writing it back as equal JSON is the check of a station's writer of
//! `koinon/pylon/1`, whose pushes a server of 0.1.0 reads, kept for as long as a station writes
//! `/1`.
//!
//! The files in `pylon-0.1.0/` hold one exchange a line, the JSON of the request's frame and of its
//! reply's, without the four bytes of each frame's length. They were made once, from the tag
//! `pylon-v0.1.0` (commit 6996308), by a test added to a scratch checkout of that commit beside its
//! end-to-end harness (`pylon/server/tests/with_a_station`): the server's own binary ran on an
//! SQLite store with the harness's stand-in identity provider, and the test dialled it as a station,
//! wrote each of its frames with that commit's protocol crate, as the station's library writes
//! them, and kept every frame as it crossed. Files made by later code could not show that later
//! code still speaks to 0.1.0, so these are never made again.
//!
//! - `station-asks.jsonl`: what the station asked and the server answered: a hello, a registration
//!   refused before any sign-in, a sign-in, a registration in the listed scope Acme, a hello, the
//!   catalog, a push of the station's own records, a sign-out, a second sign-in, and a
//!   registration in the first scope Globex. The catalog it was answered holds the stock and the
//!   printers every registration server starts with, the model's `MEDIA_CHOICES` and
//!   `PRINTER_FINGERPRINTS`, which are Koinon's and kept private. So this file stays with Koinon's
//!   private compatibility tests, and when the protocol moves to the public Pylon SDK, the SDK's
//!   tests of the catalog use rows Koinon writes for them instead. The capture is kept as it
//!   crossed.
//! - `server-asks.jsonl`: what the server asked the station as a caller printed and weighed through
//!   it, and what the test answered as the station: a print sent, a print failed, a print refused,
//!   and a weigh.

use std::collections::BTreeSet;

use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;

use crate::{Acknowledged, Catalog, HelloReply, JobReport, Pushed, Reply, RequestToServer, RequestToStation, SignInChecked, Weight};

const STATION_ASKS: &str = include_str!("pylon-0.1.0/station-asks.jsonl");
const SERVER_ASKS: &str = include_str!("pylon-0.1.0/server-asks.jsonl");

/// The exchanges a file holds, each a request's frame and its reply's.
fn exchanges(file: &str) -> Vec<(Value, Value)> {
    file.lines()
        .map(|line| {
            let mut exchange: Value = serde_json::from_str(line).unwrap();
            (exchange["request"].take(), exchange["reply"].take())
        })
        .collect()
}

/// Reads `frame` as a `T`.
fn read<T: DeserializeOwned>(frame: &Value) -> T {
    serde_json::from_value(frame.clone()).unwrap_or_else(|error| panic!("today's protocol does not read {frame}: {error}"))
}

/// Checks that today writes `value`, as it read `frame`, back as JSON equal to the frame.
fn writes_back_as_equal_json<T: Serialize>(value: &T, frame: &Value) {
    assert_eq!(&serde_json::to_value(value).unwrap(), frame, "today drops part of this frame as it reads it, or writes it otherwise");
}

/// Reads `frame` as a `T`, checks that today writes that `T` back as JSON equal to the frame, and
/// answers with it.
fn reads_and_writes_back_as_equal_json<T: DeserializeOwned + Serialize>(frame: &Value) -> T {
    let value = read(frame);
    writes_back_as_equal_json(&value, frame);
    value
}

/// The kinds of request a file holds, by their `op`.
fn ops(exchanges: &[(Value, Value)]) -> BTreeSet<&str> {
    exchanges.iter().map(|(request, _)| request["op"].as_str().unwrap()).collect()
}

#[test]
fn what_a_0_1_0_station_asked_and_was_answered_reads_today_and_all_but_its_push_is_written_back_as_equal_json() {
    let exchanges = exchanges(STATION_ASKS);
    for (request, reply) in &exchanges {
        let asked: RequestToServer = read(request);
        if !matches!(asked, RequestToServer::PushEvents { .. }) {
            writes_back_as_equal_json(&asked, request);
        }
        match asked {
            RequestToServer::Hello {} => {
                reads_and_writes_back_as_equal_json::<Reply<HelloReply>>(reply);
            }
            RequestToServer::SignIn { .. } => {
                reads_and_writes_back_as_equal_json::<Reply<SignInChecked>>(reply);
            }
            RequestToServer::Register { .. } | RequestToServer::SignOut {} => {
                reads_and_writes_back_as_equal_json::<Reply<Acknowledged>>(reply);
            }
            RequestToServer::PushEvents { events } => {
                for event in &events {
                    event.payload.validate_structure().unwrap();
                }
                reads_and_writes_back_as_equal_json::<Reply<Pushed>>(reply);
            }
            RequestToServer::GetCatalog {} => {
                reads_and_writes_back_as_equal_json::<Reply<Catalog>>(reply);
            }
        }
    }
    assert_eq!(ops(&exchanges), BTreeSet::from(["get_catalog", "hello", "push_events", "register", "sign_in", "sign_out"]));
}

/// A station of today that speaks `koinon/pylon/1` may push to a server of 0.1.0, which reads a
/// push as a station of 0.1.0 wrote it, so the station's writer must write the push of 0.1.0's
/// station, events and all, back as equal JSON. This holds for as long as a station writes `/1`,
/// and a server's reading of a released push stands without it.
#[test]
fn a_stations_writer_of_koinon_pylon_1_writes_the_push_of_a_0_1_0_station_back_as_equal_json() {
    let (push, _) = exchanges(STATION_ASKS).into_iter().find(|(request, _)| request["op"] == "push_events").expect("the station pushed");

    reads_and_writes_back_as_equal_json::<RequestToServer>(&push);
}

#[test]
fn what_a_0_1_0_server_asked_and_was_answered_reads_today_and_is_written_back_as_equal_json() {
    let exchanges = exchanges(SERVER_ASKS);
    for (request, reply) in &exchanges {
        match reads_and_writes_back_as_equal_json::<RequestToStation>(request) {
            RequestToStation::Print { .. } => {
                reads_and_writes_back_as_equal_json::<Reply<JobReport>>(reply);
            }
            RequestToStation::Weigh { .. } => {
                reads_and_writes_back_as_equal_json::<Reply<Weight>>(reply);
            }
        }
    }
    assert_eq!(ops(&exchanges), BTreeSet::from(["print", "weigh"]));
}
