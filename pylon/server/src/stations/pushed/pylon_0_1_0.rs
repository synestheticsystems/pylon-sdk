//! What stations of Pylon 0.1.0 pushed, as the release made it, through today's check and import.
//! An installed station keeps the Ankurah and the models it was released with, so the server must
//! go on taking a station's own records from its events, with each event's id and parents as the
//! station gave them, since the station's next change names the head it holds as its parent; and
//! refusing a push that reaches into another station's records.
//!
//! Each file in `pylon-0.1.0/` is the JSON of a `push_events` request's frame. They were made once,
//! from the tag `pylon-v0.1.0` (commit 6996308), by a test added to a scratch checkout of that
//! commit beside its end-to-end harness (`pylon/server/tests/with_a_station`), which ran the
//! server's own binary on an SQLite store with the harness's stand-in identity provider, print
//! system and scale. Events made by later code could not show that later code still takes what
//! 0.1.0 stations push, so these are never made again.
//!
//! - `push.json`: what the station's library, run as the app runs it and registered as Pack bench
//!   3, pushes on each connection, as its own push builder read it from its store once it had
//!   stopped: its record's genesis and its renaming to Pack bench 3 as a person registered it, its
//!   scale's genesis, and its printer's genesis, its stock of 4x6 labels as a person chose it, its
//!   retirement as the print system stopped listing its queue, and its reopening as the queue came
//!   back.
//! - The other three: what a second station, Pack bench 4, its records on a node of the station's
//!   library that also held Pack bench 3's events, pushed with its own record's genesis to write
//!   into Pack bench 3's records: a device of Pack bench 3, a change to its printer, and a change
//!   to its record. Pack bench 4 had pushed its own records first, so 0.1.0's server held its
//!   record when it refused each of these as `not_authorized`.

use ankurah::{
    proto::{Attested, Clock, Event, EventId},
    storage::StorageEngine,
    Context, EntityId, View,
};
use ankurah_commons::{property::measure::Distance, records::ClosedView};
use koinon_commons::{
    devices::{DeviceView, MediaView, PrinterView, ScaleView, StationView},
    mime_type::{MimeType, MimeTypes},
};
use koinon_pylon_protocol::RequestToServer;

use super::{NotOwn, OwnRecords, PushRefused};
use crate::{
    pylon_0_1_0_run::{PACK_BENCH_3, PACK_BENCH_3_KEY, PACK_BENCH_4, PACK_BENCH_4_KEY, PRINTER, SCALE},
    records::{component, is_closed},
};

pub(in crate::stations) const PUSH: &str = include_str!("pylon-0.1.0/push.json");
const DEVICE_OF_ANOTHER_STATION: &str = include_str!("pylon-0.1.0/device-of-another-station.json");
pub(in crate::stations) const CHANGE_TO_ANOTHER_STATIONS_DEVICE: &str = include_str!("pylon-0.1.0/change-to-another-stations-device.json");
const CHANGE_TO_ANOTHER_STATIONS_RECORD: &str = include_str!("pylon-0.1.0/change-to-another-stations-record.json");

/// The device Pack bench 4 made under Pack bench 3's record.
const FORGED_DEVICE: &str = "O_UH7HIidAN1uAmzfda0w07osvypx3SkztV37AUUB2c";

fn id(text: &str) -> EntityId {
    EntityId::from_base64(text).unwrap()
}

/// The events a push's frame carries, read as today's server reads a request.
fn events(frame: &str) -> Vec<Attested<Event>> {
    match serde_json::from_str(frame).unwrap() {
        RequestToServer::PushEvents { events } => events,
        other => panic!("the file holds {other:?}, not a push"),
    }
}

fn millimeters(millimeters: f64) -> Distance {
    Distance::from_meters(millimeters / 1000.0).unwrap()
}

/// The parent that the change of `record` in `push`, one of Pack bench 4's writes into Pack
/// bench 3's records, names: the head of that record when Pack bench 4 made the change, on a node
/// that held Pack bench 3's events as Pack bench 3 had made them.
fn head_changed_in(push: &str, record: &str) -> Clock {
    events(push).into_iter().find(|event| event.payload.entity_id == id(record)).expect("the push changes the record").payload.parent
}

/// Each of Pack bench 3's records with the head the station left it on, by the ids it gave its
/// events, as the run at the tag kept them apart from the push: the heads that Pack bench 4's
/// changes to the station's record and to its printer name, and the scale's genesis, its only
/// event, whose id is the scale's.
fn heads_the_station_made() -> [(&'static str, Clock); 3] {
    [
        (PACK_BENCH_3, head_changed_in(CHANGE_TO_ANOTHER_STATIONS_RECORD, PACK_BENCH_3)),
        (PRINTER, head_changed_in(CHANGE_TO_ANOTHER_STATIONS_DEVICE, PRINTER)),
        (SCALE, Clock::genesis(EventId::from_base64(SCALE).unwrap())),
    ]
}

/// The ids of the events of `record` among `events`, in the order of the ids.
fn ids_of(record: &str, events: &[Attested<Event>]) -> Vec<EventId> {
    let mut ids: Vec<EventId> =
        events.iter().filter(|event| event.payload.entity_id == id(record)).map(|event| event.payload.id()).collect();
    ids.sort();
    ids
}

/// Checks that `storage` holds each of Pack bench 3's records as the events of it that `pushed`
/// holds, by their ids, ending on the head the station left it on. The station's next change of a
/// record names that head as its parent, so a record imported under other ids would not take it.
async fn holds_as_the_station_made_them(storage: &impl StorageEngine, pushed: &[Attested<Event>]) {
    for (record, head) in heads_the_station_made() {
        let held = storage.dump_entity_events(id(record)).await.unwrap();
        assert_eq!(ids_of(record, &held), ids_of(record, pushed), "{record} holds other events than the station pushed");
        let held_head = storage.get_state(id(record)).await.unwrap().payload.state.head;
        assert_eq!(held_head, head, "{record} ends on another event than the station's");
    }
}

#[tokio::test]
async fn the_push_of_a_0_1_0_station_passes_and_imports_with_its_records_events_and_heads_as_the_station_made_them() {
    let (server, context) = crate::node::tests::opened().await;
    let pushed = events(PUSH);

    OwnRecords::new().unwrap().check(&context, &pushed, id(PACK_BENCH_3), PACK_BENCH_3_KEY).await.unwrap();
    server.import_events(&pushed).await.unwrap();

    holds_as_the_station_made_them(server.storage.as_ref(), &pushed).await;
    // Replaying historical events preserves their exact identities and heads.
    server.import_events(&pushed).await.unwrap();
    holds_as_the_station_made_them(server.storage.as_ref(), &pushed).await;
    // Migrating adds current components on those same entities, retaining every old event.
    koinon_pylon_model::migration::upgrade(&context).await.unwrap();
    let station: StationView = context.get(id(PACK_BENCH_3)).await.unwrap();
    assert_eq!((station.public_key().unwrap().text(), station.name().unwrap()), (PACK_BENCH_3_KEY.to_owned(), "Pack bench 3".to_owned()));
    let printer: DeviceView = context.get(id(PRINTER)).await.unwrap();
    assert_eq!(
        (printer.station().unwrap().id(), printer.system_name().unwrap(), printer.name().unwrap()),
        (id(PACK_BENCH_3), "Zebra_GK420d".to_owned(), "Pack bench labels".to_owned())
    );
    let print_system = component::<PrinterView>(printer.entity()).unwrap().unwrap();
    let formats = ["application/vnd.cups-raw", "application/pdf", "application/x-zpl2"].map(|format| MimeType::new(format).unwrap());
    assert_eq!(
        (print_system.driver().unwrap(), print_system.document_formats().unwrap()),
        ("Zebra ZPL Label Printer".to_owned(), MimeTypes::new(formats.to_vec()).unwrap())
    );
    let stock = component::<MediaView>(printer.entity()).unwrap().unwrap();
    assert_eq!(
        (stock.name().unwrap(), stock.width().unwrap(), stock.height().unwrap()),
        ("4x6".to_owned(), millimeters(101.6), Some(millimeters(152.4)))
    );
    assert!(component::<ClosedView>(printer.entity()).unwrap().is_some(), "the printer carries the Closed of its retirement");
    assert!(!is_closed(printer.entity()).unwrap(), "and was reopened");
    let scale: DeviceView = context.get(id(SCALE)).await.unwrap();
    assert_eq!((scale.station().unwrap().id(), scale.name().unwrap()), (id(PACK_BENCH_3), "M10 10 lb Digital Postal Scale".to_owned()));
    assert!(component::<ScaleView>(scale.entity()).unwrap().is_some());
    for record in [PACK_BENCH_3, PRINTER, SCALE] {
        let held = server.storage.dump_entity_events(id(record)).await.unwrap();
        let held_ids = ids_of(record, &held);
        assert!(ids_of(record, &pushed).iter().all(|id| held_ids.contains(id)));
    }
}

#[tokio::test]
async fn a_0_1_0_push_that_writes_into_another_stations_records_is_refused_before_and_after_the_server_holds_the_pushing_stations_record() {
    let (server, context) = crate::node::tests::opened().await;
    server.import_events(&events(PUSH)).await.unwrap();

    each_push_of_pack_bench_4_is_refused(&context, "as Pack bench 4's first push, which makes its record").await;

    // As every push after a station's first: the server then holds the station's record, as
    // 0.1.0's held Pack bench 4's when it refused these. That record held only its genesis, with
    // which each of these pushes begins.
    server.import_events(&events(DEVICE_OF_ANOTHER_STATION)[..1]).await.unwrap();
    let held: StationView = context.get(id(PACK_BENCH_4)).await.unwrap();
    assert_eq!(held.public_key().unwrap().text(), PACK_BENCH_4_KEY);
    each_push_of_pack_bench_4_is_refused(&context, "once the server holds Pack bench 4's record").await;
}

/// Checks each push of Pack bench 4 into Pack bench 3's records against the records the server
/// holds through `context`, and expects the refusal its write earns; `when` says in a failure
/// which records those are.
async fn each_push_of_pack_bench_4_is_refused(context: &Context, when: &str) {
    for (push, refusal) in [
        (DEVICE_OF_ANOTHER_STATION, NotOwn::OtherStation(FORGED_DEVICE.to_owned())),
        (CHANGE_TO_ANOTHER_STATIONS_DEVICE, NotOwn::OtherRecord(PRINTER.to_owned())),
        (CHANGE_TO_ANOTHER_STATIONS_RECORD, NotOwn::OtherRecord(PACK_BENCH_3.to_owned())),
    ] {
        let checked = OwnRecords::new().unwrap().check(context, &events(push), id(PACK_BENCH_4), PACK_BENCH_4_KEY).await;
        assert!(
            matches!(&checked, Err(PushRefused::NotOwn(not_own)) if *not_own == refusal),
            "{when}: expected {refusal:?}, got {checked:?}"
        );
    }
}
