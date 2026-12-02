//! A station's conversation with the server over iroh, end to end: its hello, a person's
//! sign-in and its registration, the records it pushes, the catalog, and its signing out. Each
//! test dials a server on the loopback address, with no relay, as a station does.

use ankurah::{property::Ref, EntityId};
use axum::http::{Method, StatusCode};
use koinon_pylon_model::registry::ScopeMember;
use koinon_pylon_protocol::{
    rest::Person, station_sign_in_nonce, Acknowledged, Catalog, HelloReply, Pushed, RefusalCode, RegistrationScope, Reply, RequestToServer,
    SignInChecked,
};
use serde_json::json;

use super::{
    catalog,
    test_station::{Answers, FakeStation},
};
use crate::{
    registry::scopes::tests::admit,
    test_server::{principal, TestServer, SERVER_NAME, STATION_CLIENT},
};

async fn hello(station: &FakeStation) -> HelloReply {
    match station.ask(&RequestToServer::Hello {}).await {
        Reply::Answer(hello) => hello,
        Reply::Refusal(refusal) => panic!("hello was refused: {refusal}"),
        Reply::NotUnderstood { components } => panic!("unexpected unknown components: {components:?}"),
    }
}

fn refusal_code<A: std::fmt::Debug>(reply: Reply<A>) -> RefusalCode {
    match reply {
        Reply::Refusal(refusal) => refusal.code,
        Reply::Answer(answer) => panic!("expected a refusal, got {answer:?}"),
        Reply::NotUnderstood { components } => panic!("unexpected unknown components: {components:?}"),
    }
}

// The whole of a first sign-in: the person has no scope, names a first one, and then finds the
// station in it with the session the web app holds for them.
#[tokio::test]
async fn a_person_signs_a_station_in_registers_it_in_a_first_scope_and_finds_it_in_the_web_app() {
    let server = TestServer::start().await;
    let station = FakeStation::connect(&server, Answers::default()).await;
    assert_eq!(hello(&station).await, HelloReply { signed_in: false, server_name: SERVER_NAME.into() });

    let checked = station.sign_in(&server, "person-1").await;
    assert_eq!(
        checked,
        Reply::Answer(SignInChecked {
            person: Person { name: Some("Ada Lovelace".into()), email: Some("ada@example.com".into()) },
            scopes: vec![]
        })
    );
    let record = station.records.station(&station.key).await;
    let first = RegistrationScope::First { name: koinon_pylon_protocol::Name::new("Acme").unwrap() };
    let registered: Reply<Acknowledged> = station.ask(&RequestToServer::Register { station: record.to_base64(), scope: first }).await;
    assert_eq!(registered, Reply::Answer(Acknowledged {}));
    assert!(hello(&station).await.signed_in);
    let printer = station.records.printer(record, "Labels", &["application/vnd.cups-raw", "application/x-zpl2"]).await;
    assert_eq!(station.push(&[record, printer]).await, Reply::Answer(Pushed { count: 2 }));

    let session = server.session("person-1").await;
    let (status, listing) = server.request(Method::GET, "/api/scopes", Some(&session), None).await;
    assert_eq!(status, StatusCode::OK);
    let scope = &listing["scopes"][0];
    assert_eq!((&scope["name"], &scope["whole_scope"]), (&json!("Acme"), &json!(true)));
    assert_eq!(
        scope["stations"],
        json!([{
            "id": record.to_base64(),
            "key": station.key,
            "name": "Pack bench 3",
            "connected": true,
            "devices": [{
                "id": printer.to_base64(),
                "name": "Labels",
                "kind": "printer",
                "driver": "Zebra ZPL Label Printer",
                "document_formats": ["application/vnd.cups-raw", "application/x-zpl2"],
                "media": { "name": "4x6", "width_mm": 101.6, "height_mm": 152.4 },
            }],
        }])
    );
}

#[tokio::test]
async fn a_person_who_is_a_member_is_offered_their_scopes_and_registers_where_they_choose() {
    let server = TestServer::start().await;
    let session = server.session("person-1").await;
    let scope = server.scope(&session, "Acme").await;
    let (_, east) =
        server.request(Method::POST, &format!("/api/scopes/{scope}/sub-scopes"), Some(&session), Some(json!({ "name": "East" }))).await;
    let station = FakeStation::connect(&server, Answers::default()).await;

    let Reply::Answer(checked) = station.sign_in(&server, "person-1").await else { panic!("the sign-in was refused") };
    assert_eq!(
        serde_json::to_value(&checked.scopes).unwrap(),
        json!([{ "id": scope, "name": "Acme", "whole_scope": true, "sub_scopes": [east] }])
    );

    let in_east = RegistrationScope::Listed { id: scope.clone(), sub_scope: Some(east["id"].as_str().unwrap().into()) };
    station.register(&server, "person-1", in_east).await;
    let registration = crate::registry::registrations::open_for_key(&server.context, &station.key).await.unwrap().unwrap();
    assert_eq!(registration.placement.scope.id().to_base64(), east["id"].as_str().unwrap());
    let (_, listing) = server.request(Method::GET, "/api/scopes", Some(&session), None).await;
    assert_eq!(listing["scopes"][0]["stations"].as_array().unwrap().len(), 0, "the station is listed once its record arrives");
}

#[tokio::test]
async fn a_registration_is_refused_without_a_sign_in_where_the_person_is_no_member_and_under_another_stations_record() {
    let server = TestServer::start().await;
    let owner = server.session("owner").await;
    let scope = server.scope(&owner, "Acme").await;
    let station = FakeStation::connect(&server, Answers::default()).await;
    let record = station.records.station(&station.key).await;
    let in_acme = || RegistrationScope::Listed { id: scope.clone(), sub_scope: None };

    let unsigned: Reply<Acknowledged> = station.ask(&RequestToServer::Register { station: record.to_base64(), scope: in_acme() }).await;
    assert_eq!(refusal_code(unsigned), RefusalCode::NotSignedIn);

    station.sign_in(&server, "stranger").await;
    let elsewhere: Reply<Acknowledged> = station.ask(&RequestToServer::Register { station: record.to_base64(), scope: in_acme() }).await;
    assert_eq!(refusal_code(elsewhere), RefusalCode::NotAuthorized);

    // Another station, registered and pushed, holds its record under its own key.
    let other = FakeStation::connect(&server, Answers::default()).await;
    let others_record = other.register(&server, "owner", in_acme()).await;
    assert_eq!(other.push(&[others_record]).await, Reply::Answer(Pushed { count: 1 }));
    station.sign_in(&server, "owner").await;
    let usurping: Reply<Acknowledged> =
        station.ask(&RequestToServer::Register { station: others_record.to_base64(), scope: in_acme() }).await;
    assert_eq!(refusal_code(usurping), RefusalCode::NotAuthorized);
}

#[tokio::test]
async fn a_repeated_registration_writes_nothing_more_and_a_push_before_any_is_refused() {
    let server = TestServer::start().await;
    let station = FakeStation::connect(&server, Answers::default()).await;
    let record = station.records.station(&station.key).await;
    assert_eq!(refusal_code(station.push(&[record]).await), RefusalCode::NotSignedIn);

    station.sign_in(&server, "person-1").await;
    let first = || RegistrationScope::First { name: koinon_pylon_protocol::Name::new("Acme").unwrap() };
    for _ in 0..2 {
        let registered: Reply<Acknowledged> = station.ask(&RequestToServer::Register { station: record.to_base64(), scope: first() }).await;
        assert_eq!(registered, Reply::Answer(Acknowledged {}));
    }

    let session = server.session("person-1").await;
    let (_, listing) = server.request(Method::GET, "/api/scopes", Some(&session), None).await;
    assert_eq!(listing["scopes"].as_array().unwrap().len(), 1, "a repeat makes no second scope: {listing}");
}

// Were they acknowledged, the station would tell the person it was registered where it is not.
#[tokio::test]
async fn while_a_station_is_registered_a_registration_elsewhere_or_under_another_record_is_refused() {
    let server = TestServer::start().await;
    let owner = server.session("owner").await;
    let scope = server.scope(&owner, "Acme").await;
    let initech = server.scope(&owner, "Initech").await;
    let (_, east) =
        server.request(Method::POST, &format!("/api/scopes/{scope}/sub-scopes"), Some(&owner), Some(json!({ "name": "East" }))).await;
    let station = FakeStation::connect(&server, Answers::default()).await;
    let in_acme = || RegistrationScope::Listed { id: scope.clone(), sub_scope: None };
    let in_east = || RegistrationScope::Listed { id: scope.clone(), sub_scope: Some(east["id"].as_str().unwrap().into()) };
    let first_scope = |name: &str| RegistrationScope::First { name: koinon_pylon_protocol::Name::new(name).unwrap() };
    let record = station.register(&server, "owner", in_acme()).await;
    // A first scope named Acme is no repeat of a registration in one of Acme's sub-scopes.
    let in_a_sub_scope = FakeStation::connect(&server, Answers::default()).await;
    let record_in_east = in_a_sub_scope.register(&server, "owner", in_east()).await;
    let register = |record: ankurah::EntityId, scope| RequestToServer::Register { station: record.to_base64(), scope };

    for (asking, elsewhere) in [
        (&station, register(record, in_east())),
        (&station, register(record, RegistrationScope::Listed { id: initech, sub_scope: None })),
        (&station, register(record, first_scope("Globex"))),
        (&station, register(ankurah::EntityId::from_bytes([9; 32]), in_acme())),
        (&in_a_sub_scope, register(record_in_east, first_scope("Acme"))),
    ] {
        let Reply::Refusal(refusal) = asking.ask::<Acknowledged>(&elsewhere).await else { panic!("{elsewhere:?} was acknowledged") };
        assert_eq!(refusal.code, RefusalCode::NotAuthorized, "{elsewhere:?}");
        assert_eq!(
            refusal.message,
            "This station is registered on this server already, in another place or under another record. Sign it out of this server \
             before registering it elsewhere."
        );
    }

    assert_eq!(station.ask::<Acknowledged>(&register(record, in_acme())).await, Reply::Answer(Acknowledged {}), "a repeat");
    let registration = crate::registry::registrations::open_for_key(&server.context, &station.key).await.unwrap().unwrap();
    assert_eq!((registration.station, registration.placement.scope.id().to_base64()), (record, scope), "the registration is as it was");
}

// An acknowledgement tells the station that the grant names the person who asked. A colleague
// who repeats the registration word for word, though a member where it places the station, did
// not make it.
#[tokio::test]
async fn while_a_station_is_registered_a_repeat_by_someone_other_than_the_person_who_registered_it_is_refused() {
    let server = TestServer::start().await;
    let owner = server.session("owner").await;
    let scope = server.scope(&owner, "Acme").await;
    let colleague = server.session("colleague").await;
    let acme = ScopeMember { scope: Ref::new(EntityId::from_base64(&scope).unwrap()) };
    admit(&server.context, principal(&colleague), acme).await;
    let station = FakeStation::connect(&server, Answers::default()).await;
    let in_acme = || RegistrationScope::Listed { id: scope.clone(), sub_scope: None };
    let record = station.register(&server, "owner", in_acme()).await;
    let repeat = || RequestToServer::Register { station: record.to_base64(), scope: in_acme() };

    assert!(matches!(station.sign_in(&server, "colleague").await, Reply::Answer(_)));
    let Reply::Refusal(refusal) = station.ask::<Acknowledged>(&repeat()).await else { panic!("the colleague's repeat was acknowledged") };
    assert_eq!(refusal.code, RefusalCode::NotAuthorized);
    assert_eq!(
        refusal.message,
        "This station is registered on this server already, by someone else. Sign it out of this server before registering it again."
    );

    assert!(matches!(station.sign_in(&server, "owner").await, Reply::Answer(_)));
    assert_eq!(station.ask::<Acknowledged>(&repeat()).await, Reply::Answer(Acknowledged {}), "the owner's repeat");
    let registration = crate::registry::registrations::open_for_key(&server.context, &station.key).await.unwrap().unwrap();
    assert_eq!(registration.registered_by, principal(&owner), "the registration is the owner's still");
}

#[tokio::test]
async fn a_push_that_holds_another_stations_record_is_refused_whole() {
    let server = TestServer::start().await;
    let station = FakeStation::connect(&server, Answers::default()).await;
    let record =
        station.register(&server, "person-1", RegistrationScope::First { name: koinon_pylon_protocol::Name::new("Acme").unwrap() }).await;
    let own = station.records.scale(record, "Scale").await;
    let foreign_station = station.records.station("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c").await;
    let foreign = station.records.printer(foreign_station, "Front desk", &["application/pdf"]).await;

    let refused = station.push(&[record, own, foreign]).await;

    assert_eq!(refusal_code(refused), RefusalCode::NotAuthorized);
    let session = server.session("person-1").await;
    let (_, listing) = server.request(Method::GET, "/api/scopes", Some(&session), None).await;
    assert!(listing["scopes"][0]["stations"].as_array().unwrap().is_empty(), "nothing of the push was imported: {listing}");
}

// The server cannot tell a station's id from another's before the record arrives, so a person
// may register their own station under it; once the record has arrived, under its own key, their
// station's pushes reach none of that station's devices, and its scope lists only its own.
#[tokio::test]
async fn a_station_registered_under_another_stations_id_adds_no_device_to_it() {
    let server = TestServer::start().await;
    let owner = server.session("owner").await;
    let scope = server.scope(&owner, "Acme").await;
    let station = FakeStation::connect(&server, Answers::default()).await;
    let record = station.register(&server, "owner", RegistrationScope::Listed { id: scope, sub_scope: None }).await;
    let usurper = FakeStation::connect(&server, Answers::default()).await;
    usurper.sign_in(&server, "stranger").await;
    let mine = RegistrationScope::First { name: koinon_pylon_protocol::Name::new("Mine").unwrap() };
    let registered: Reply<Acknowledged> = usurper.ask(&RequestToServer::Register { station: record.to_base64(), scope: mine }).await;
    assert_eq!(registered, Reply::Answer(Acknowledged {}));
    assert_eq!(station.push(&[record]).await, Reply::Answer(Pushed { count: 1 }));

    let forged = usurper.records.scale(record, "Forged scale").await;

    assert_eq!(refusal_code(usurper.push(&[forged]).await), RefusalCode::NotAuthorized);
    let (_, listing) = server.request(Method::GET, "/api/scopes", Some(&owner), None).await;
    assert_eq!(listing["scopes"][0]["stations"][0]["devices"], json!([]), "{listing}");
}

// A token issued for a sign-in to another server is what that server holds once a person has
// signed in to it from a station, and could present here, with the seed, as its own station.
#[tokio::test]
async fn an_id_token_is_accepted_for_one_sign_in_and_only_by_the_server_it_was_issued_for() {
    let server = TestServer::start().await;
    let station = FakeStation::connect(&server, Answers::default()).await;
    let sign_in_to = |key: &iroh::PublicKey| {
        let nonce = station_sign_in_nonce(key, "seed");
        let id_token = server.provider.id_token(&server.provider.claims(STATION_CLIENT, &nonce, "person-1"));
        RequestToServer::SignIn { id_token, nonce_seed: "seed".into() }
    };

    let elsewhere = sign_in_to(&iroh::SecretKey::generate().public());
    assert_eq!(refusal_code(station.ask::<SignInChecked>(&elsewhere).await), RefusalCode::CredentialRefused);
    let here = sign_in_to(&server.endpoint.id());
    assert!(matches!(station.ask::<SignInChecked>(&here).await, Reply::Answer(_)));
    assert_eq!(refusal_code(station.ask::<SignInChecked>(&here).await), RefusalCode::CredentialRefused);
}

#[tokio::test]
async fn a_station_is_told_the_catalog() {
    let server = TestServer::start().await;
    let station = FakeStation::connect(&server, Answers::default()).await;

    let told: Reply<Catalog> = station.ask(&RequestToServer::GetCatalog {}).await;

    assert_eq!(told, Reply::Answer(catalog().unwrap()));
}

#[tokio::test]
async fn a_station_that_signs_out_is_no_longer_signed_in_listed_or_pushed_from() {
    let server = TestServer::start().await;
    let station = FakeStation::connect(&server, Answers::default()).await;
    let record =
        station.register(&server, "person-1", RegistrationScope::First { name: koinon_pylon_protocol::Name::new("Acme").unwrap() }).await;
    station.push(&[record]).await;

    for _ in 0..2 {
        assert_eq!(station.ask::<Acknowledged>(&RequestToServer::SignOut {}).await, Reply::Answer(Acknowledged {}));
    }

    assert!(!hello(&station).await.signed_in);
    assert_eq!(refusal_code(station.push(&[record]).await), RefusalCode::NotSignedIn);
    let registered: Reply<Acknowledged> = station
        .ask(&RequestToServer::Register {
            station: record.to_base64(),
            scope: RegistrationScope::First { name: koinon_pylon_protocol::Name::new("Elsewhere").unwrap() },
        })
        .await;
    assert_eq!(refusal_code(registered), RefusalCode::NotSignedIn, "signing out forgets the sign-in too");
    let session = server.session("person-1").await;
    let (_, listing) = server.request(Method::GET, "/api/scopes", Some(&session), None).await;
    assert!(listing["scopes"][0]["stations"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn a_request_that_does_not_read_is_refused_as_a_bad_request() {
    let server = TestServer::start().await;
    let station = FakeStation::connect(&server, Answers::default()).await;
    let (mut send, mut recv) = station.connection.open_bi().await.unwrap();
    koinon_pylon_protocol::write_frame(&mut send, &json!({ "op": "hello", "extra": 1 }), koinon_pylon_protocol::MAX_REQUEST_TO_SERVER_LEN)
        .await
        .unwrap();
    send.finish().unwrap();

    let reply: Reply<Acknowledged> = koinon_pylon_protocol::read_frame(&mut recv, koinon_pylon_protocol::MAX_REPLY_LEN).await.unwrap();

    assert_eq!(refusal_code(reply), RefusalCode::BadRequest);
}

#[tokio::test]
async fn a_push_whose_event_comes_before_its_parent_is_a_bad_request() {
    let server = TestServer::start().await;
    let station = FakeStation::connect(&server, Answers::default()).await;
    let record =
        station.register(&server, "person-1", RegistrationScope::First { name: koinon_pylon_protocol::Name::new("Acme").unwrap() }).await;
    let scale = station.records.scale(record, "Scale").await;
    assert_eq!(station.push(&[record, scale]).await, Reply::Answer(Pushed { count: 2 }));
    for name in ["Dock scale", "Bench scale"] {
        let transaction = station.records.context.begin();
        transaction.get::<koinon_commons::devices::Device>(&scale).await.unwrap().name().unwrap().set(&name.to_owned()).unwrap();
        transaction.commit().await.unwrap();
    }
    let renamed: Vec<_> = station.records.events(&[scale]).await.into_iter().filter(|event| !event.payload.is_entity_create()).collect();
    assert_eq!(renamed.len(), 2);

    let orphaned: Reply<Pushed> = station.ask(&RequestToServer::PushEvents { events: vec![renamed[1].clone()] }).await;

    assert_eq!(refusal_code(orphaned), RefusalCode::BadRequest);
}

#[tokio::test]
async fn invalid_legacy_stock_is_refused_before_any_event_is_stored() {
    use koinon_commons::devices::DeviceView;
    use koinon_pylon_model::migration::LegacyMedia;
    let server = TestServer::start().await;
    let station = FakeStation::connect(&server, Answers::default()).await;
    let record =
        station.register(&server, "owner", RegistrationScope::First { name: koinon_pylon_protocol::Name::new("Shop").unwrap() }).await;
    let invalid =
        station.records.device_with(record, "Invalid stock", &LegacyMedia { name: "bad".into(), width: -1.0, height: None }).await;
    assert_eq!(refusal_code(station.push(&[record, invalid]).await), RefusalCode::BadRequest);
    assert!(crate::records::get::<DeviceView>(&server.context, invalid).await.unwrap().is_none());
    assert!(
        crate::records::get::<koinon_commons::devices::StationView>(&server.context, record).await.unwrap().is_none(),
        "the entire batch stays unimported"
    );
}
