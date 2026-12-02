use ankurah::proto::{AuthorId, BackendOperation, Clock, Operation, OperationSet};
use koinon_pylon_model::migration::LegacyNodeGrant;

use super::*;
use crate::stations::test_station::StationNode;

const KEY: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

async fn checked(server: &Context, events: &[Attested<Event>], station: EntityId) -> Result<(), PushRefused> {
    OwnRecords::new().unwrap().check(server, events, station, KEY).await
}

fn refusal(checked: Result<(), PushRefused>) -> NotOwn {
    match checked {
        Err(PushRefused::NotOwn(not_own)) => not_own,
        other => panic!("expected the push to be refused as not the station's own, got {other:?}"),
    }
}

#[tokio::test]
async fn a_push_of_the_stations_record_and_its_devices_passes_and_imports() {
    let (server, context) = crate::node::tests::opened().await;
    let station = StationNode::new().await;
    let record = station.station(KEY).await;
    let printer = station.printer(record, "Pack bench 3 labels", &["application/vnd.cups-raw", "application/pdf"]).await;
    let scale = station.scale(record, "Pack bench 3 scale").await;
    let events = station.events(&[record, printer, scale]).await;

    checked(&context, &events, record).await.unwrap();

    server.import_events(&events).await.unwrap();
}

#[tokio::test]
async fn another_stations_record_or_device_is_refused() {
    let (_server, context) = crate::node::tests::opened().await;
    let station = StationNode::new().await;
    let (own, other) =
        (station.station(KEY).await, station.station("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c").await);
    let others_printer = station.printer(other, "Front desk", &["application/pdf"]).await;

    let pushed = station.events(&[own, other]).await;
    assert!(matches!(refusal(checked(&context, &pushed, own).await), NotOwn::Component { .. }), "a station record is no device");
    let pushed = station.events(&[own, others_printer]).await;
    assert!(matches!(refusal(checked(&context, &pushed, own).await), NotOwn::OtherStation(_)));
}

#[tokio::test]
async fn a_station_record_with_another_key_is_refused() {
    let (_server, context) = crate::node::tests::opened().await;
    let station = StationNode::new().await;
    let record = station.station("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c").await;

    assert_eq!(refusal(checked(&context, &station.events(&[record]).await, record).await), NotOwn::OtherKey);
}

#[tokio::test]
async fn a_change_of_the_stations_key_is_refused() {
    let (_server, context) = crate::node::tests::opened().await;
    let station = StationNode::new().await;
    let record = station.station(KEY).await;
    let transaction = station.context.begin();
    transaction
        .get::<Station>(&record)
        .await
        .unwrap()
        .public_key()
        .unwrap()
        .set(&koinon_commons::public_key::PublicKey::from_text("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c").unwrap())
        .unwrap();
    transaction.commit().await.unwrap();

    assert_eq!(refusal(checked(&context, &station.events(&[record]).await, record).await), NotOwn::OtherKey);
}

// A device that carried a registration's components would place its station wherever its
// writer chose.
#[tokio::test]
async fn a_device_that_carries_a_component_of_the_servers_records_is_refused() {
    let (_server, context) = crate::node::tests::opened().await;
    let station = StationNode::new().await;
    let record = station.station(KEY).await;
    let forged = station.device_with(record, "Forged", &LegacyNodeGrant { public_key: KEY.into() }).await;

    assert!(matches!(refusal(checked(&context, &station.events(&[record, forged]).await, record).await), NotOwn::Component { .. }));
}

#[tokio::test]
async fn a_change_to_a_device_the_server_holds_passes_and_to_one_it_does_not_is_refused() {
    let (server, context) = crate::node::tests::opened().await;
    let station = StationNode::new().await;
    let record = station.station(KEY).await;
    let scale = station.scale(record, "Pack bench 3 scale").await;
    let created = station.events(&[record, scale]).await;
    let transaction = station.context.begin();
    transaction.get::<Device>(&scale).await.unwrap().name().unwrap().set(&"Dock scale".to_owned()).unwrap();
    transaction.commit().await.unwrap();
    let renamed: Vec<_> = station.events(&[scale]).await.into_iter().filter(|event| !event.payload.is_entity_create()).collect();

    assert_eq!(refusal(checked(&context, &renamed, record).await), NotOwn::OtherRecord(scale.to_base64()));

    server.import_events(&created).await.unwrap();
    checked(&context, &renamed, record).await.unwrap();
}

// A person may register their own station under another station's id before that station's
// record arrives. Once the record has arrived, under the other station's key, their station
// reaches none of the other station's devices.
#[tokio::test]
async fn a_device_of_a_station_record_held_under_another_key_is_refused() {
    let (server, context) = crate::node::tests::opened().await;
    let station = StationNode::new().await;
    let others = station.station("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c").await;
    let others_scale = station.scale(others, "Front desk scale").await;
    server.import_events(&station.events(&[others, others_scale]).await).await.unwrap();
    let transaction = station.context.begin();
    transaction.get::<Device>(&others_scale).await.unwrap().name().unwrap().set(&"Taken".to_owned()).unwrap();
    transaction.commit().await.unwrap();
    let renamed: Vec<_> = station.events(&[others_scale]).await.into_iter().filter(|event| !event.payload.is_entity_create()).collect();
    let added = station.printer(others, "Forged", &["application/pdf"]).await;

    assert_eq!(refusal(checked(&context, &renamed, others).await), NotOwn::OtherKey);
    assert_eq!(refusal(checked(&context, &station.events(&[added]).await, others).await), NotOwn::OtherKey);
}

#[tokio::test]
async fn a_device_pushed_before_its_stations_record_has_arrived_is_refused_and_after_it_passes() {
    let (server, context) = crate::node::tests::opened().await;
    let station = StationNode::new().await;
    let record = station.station(KEY).await;
    let scale = station.scale(record, "Pack bench 3 scale").await;
    let device_alone = station.events(&[scale]).await;

    assert_eq!(refusal(checked(&context, &device_alone, record).await), NotOwn::StationMissing(scale.to_base64()));

    server.import_events(&station.events(&[record]).await).await.unwrap();
    checked(&context, &device_alone, record).await.unwrap();
}

#[tokio::test]
async fn an_operation_the_server_cannot_read_is_refused() {
    let (_server, context) = crate::node::tests::opened().await;
    let station = StationNode::new().await;
    let record = station.station(KEY).await;
    let genesis = station.events(&[record]).await.remove(0);
    let mut operations = OperationSet::default();
    operations.push(Operation::Backend { backend: "yrs".into(), operations: vec![BackendOperation { diff: vec![1, 2, 3] }] });
    let update = Event::update(record, Clock::singleton(&genesis.payload), AuthorId::Unknown, operations);

    let pushed = [genesis, Attested::from(update)];

    assert_eq!(refusal(checked(&context, &pushed, record).await), NotOwn::Unreadable(record.to_base64()));
}
