//! What Pylon 0.1.0's server was sent and answered over HTTP, as the release wrote it, each body
//! read by today's protocol as a body of the route that the exchange's method and path name. The
//! web app and the callers that spoke to 0.1.0 go on sending the same bodies to the same paths,
//! and a 0.1.0 station reads the well-known document each time it dials, so today's server must
//! still write that document as JSON equal to 0.1.0's: the same fields with the same values,
//! though its fields may come in another order. That each method and path still reaches its route
//! is the server's to show: its tests on 0.1.0 read this file too
//! (`pylon/server/src/http/tests/pylon_0_1_0.rs`).
//!
//! `pylon-0.1.0/exchanges.jsonl` holds one exchange a line: the method, the path, the body sent if
//! there was one, the status, and the answer's body if there was one, each body as it crossed. It
//! was made once, from the tag `pylon-v0.1.0` (commit 6996308), by a test added to a scratch
//! checkout of that commit beside its end-to-end harness (`pylon/server/tests/with_a_station`),
//! which ran the server's own binary on an SQLite store with the harness's stand-in identity
//! provider, print system and scale, and the station's library as a station. The test read the
//! well-known document and the health check, signed a person in to the web app, made the scope
//! Acme and its sub-scope East, issued two keys, listed them and revoked one; and once the station
//! was registered in Acme, it listed the station with the other key, printed a label, was refused
//! another document under the same job id, printed a label the print system refused, weighed, and
//! printed with no credential and with the revoked key. A file made by later code could not show
//! that later code still reads what 0.1.0 was sent, so this one is never made again.

use std::collections::BTreeSet;

use serde::de::DeserializeOwned;
use serde_json::Value;

use super::{
    ApiError, IssuedKey, KeyListing, ListedScope, ListedSubScope, NewKey, NewScope, PrintRequest, ScopeListing, Session, SessionRequest,
    WeighRequest, WellKnown, HEALTH_PATH, KEYS_PATH, KEY_PATH, PRINT_PATH, SCOPES_PATH, SESSION_PATH, SUB_SCOPES_PATH, WEIGH_PATH,
    WELL_KNOWN_PATH,
};
use crate::{Acknowledged, JobReport, Weight};

const EXCHANGES: &str = include_str!("pylon-0.1.0/exchanges.jsonl");

/// One exchange of the file.
struct Exchange {
    method: String,
    path: String,
    line: Value,
}

impl Exchange {
    fn of(line: &str) -> Exchange {
        let line: Value = serde_json::from_str(line).unwrap();
        Exchange { method: line["method"].as_str().unwrap().to_owned(), path: line["path"].as_str().unwrap().to_owned(), line }
    }

    /// Reads the body sent as a `T`.
    fn sent<T: DeserializeOwned>(&self) {
        read::<T>(&self.line["request"]);
    }

    /// Reads the answer as a `T` when it succeeded, and otherwise as an error whose code answers
    /// with the status it was answered with.
    fn answered<T: DeserializeOwned>(&self) {
        let (status, answer) = (self.line["status"].as_u64().unwrap(), &self.line["answer"]);
        if status == 200 {
            read::<T>(answer);
        } else {
            assert_eq!(u64::from(read::<ApiError>(answer).code.http_status()), status, "{}", self.line);
        }
    }
}

fn read<T: DeserializeOwned>(body: &Value) -> T {
    serde_json::from_value(body.clone()).unwrap_or_else(|error| panic!("today's protocol does not read {body}: {error}"))
}

/// A route by one method it takes, and how to read an exchange there.
struct Route {
    method: &'static str,
    path: &'static str,
    read: fn(&Exchange),
}

/// Each route the protocol names but the websocket, whose messages are Ankurah's, by each method
/// that the route's path says it takes, with the bodies it says go there.
const ROUTES: [Route; 11] = [
    Route { method: "GET", path: WELL_KNOWN_PATH, read: |exchange| exchange.answered::<WellKnown>() },
    Route {
        method: "GET",
        path: HEALTH_PATH,
        read: |exchange| assert!(exchange.line.get("answer").is_none(), "the health check answers with no body"),
    },
    Route {
        method: "POST",
        path: SESSION_PATH,
        read: |exchange| {
            exchange.sent::<SessionRequest>();
            exchange.answered::<Session>();
        },
    },
    Route { method: "GET", path: SCOPES_PATH, read: |exchange| exchange.answered::<ScopeListing>() },
    Route {
        method: "POST",
        path: SCOPES_PATH,
        read: |exchange| {
            exchange.sent::<NewScope>();
            exchange.answered::<ListedScope>();
        },
    },
    Route {
        method: "POST",
        path: SUB_SCOPES_PATH,
        read: |exchange| {
            exchange.sent::<NewScope>();
            exchange.answered::<ListedSubScope>();
        },
    },
    Route { method: "GET", path: KEYS_PATH, read: |exchange| exchange.answered::<KeyListing>() },
    Route {
        method: "POST",
        path: KEYS_PATH,
        read: |exchange| {
            exchange.sent::<NewKey>();
            exchange.answered::<IssuedKey>();
        },
    },
    Route { method: "DELETE", path: KEY_PATH, read: |exchange| exchange.answered::<Acknowledged>() },
    Route {
        method: "POST",
        path: PRINT_PATH,
        read: |exchange| {
            exchange.sent::<PrintRequest>();
            exchange.answered::<JobReport>();
        },
    },
    Route {
        method: "POST",
        path: WEIGH_PATH,
        read: |exchange| {
            exchange.sent::<WeighRequest>();
            exchange.answered::<Weight>();
        },
    },
];

/// Whether `path` is `route` with each of its `{name}` segments filled.
fn fills(route: &str, path: &str) -> bool {
    let (route, path): (Vec<&str>, Vec<&str>) = (route.split('/').collect(), path.split('/').collect());
    route.len() == path.len()
        && route
            .iter()
            .zip(&path)
            .all(|(route, path)| route == path || (route.starts_with('{') && route.ends_with('}') && !path.is_empty()))
}

#[test]
fn every_body_0_1_0_was_sent_or_answered_reads_as_the_body_the_protocol_gives_its_method_and_path() {
    let mut unexchanged: BTreeSet<usize> = (0..ROUTES.len()).collect();
    for exchange in EXCHANGES.lines().map(Exchange::of) {
        let found = ROUTES.iter().position(|route| route.method == exchange.method && fills(route.path, &exchange.path));
        let index = found.unwrap_or_else(|| panic!("the protocol names no route that takes {} {}", exchange.method, exchange.path));
        (ROUTES[index].read)(&exchange);
        unexchanged.remove(&index);
    }
    let unexchanged: Vec<_> = unexchanged.into_iter().map(|index| (ROUTES[index].method, ROUTES[index].path)).collect();
    assert!(unexchanged.is_empty(), "the file holds no exchange at {unexchanged:?}");
}

#[test]
fn the_well_known_document_reads_today_and_is_written_back_as_equal_json() {
    let mut exchange = EXCHANGES.lines().map(Exchange::of).find(|exchange| exchange.path == WELL_KNOWN_PATH).unwrap();
    let document = exchange.line["answer"].take();

    assert_eq!(serde_json::to_value(read::<WellKnown>(&document)).unwrap(), document, "today writes the document otherwise");
}
