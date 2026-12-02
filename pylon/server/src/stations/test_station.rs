//! A station for tests: a durable node with a system of its own, seeded as a station seeds its
//! journal, on which a test makes the records a station would and reads back their events, in
//! the form a station pushes them; and a station that dials a test server with such a node,
//! asks it what a station asks, and answers its prints and weighs.

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};

use ankurah::{
    model::Mutable,
    policy::DEFAULT_CONTEXT,
    property::Ref,
    proto::{Attested, Event},
    storage::StorageEngine,
    Context, EntityId, Model, Node, PermissiveAgent,
};
use ankurah_commons::property::measure::Distance;
use ankurah_storage_sqlite::SqliteStorageEngine;
use iroh::{endpoint::Connection, Endpoint, SecretKey};
use koinon_commons::{
    devices::{Device, Media, Printer, Scale, Station},
    mime_type::{MimeType, MimeTypes},
};
use koinon_pylon_model::jobs::TaskState;
use koinon_pylon_protocol::{
    public_key_text, read_frame, station_sign_in_nonce, write_frame, Acknowledged, JobReport, Pushed, RegistrationScope, Reply,
    RequestToServer, RequestToStation, SignInChecked, Weight, WeightStatus, WeightUnit, MAX_REPLY_LEN, MAX_REQUEST_TO_SERVER_LEN,
    MAX_REQUEST_TO_STATION_LEN,
};
use serde::de::DeserializeOwned;

use crate::{
    records::stage,
    test_server::{TestServer, STATION_CLIENT},
};

pub(crate) struct StationNode {
    pub node: Node<SqliteStorageEngine, PermissiveAgent>,
    pub context: Context,
}

impl StationNode {
    pub async fn new() -> StationNode {
        let node = Node::new_durable(Arc::new(SqliteStorageEngine::open_in_memory().await.unwrap()), PermissiveAgent::new());
        node.system.create().await.unwrap();
        let context = node.context_async(DEFAULT_CONTEXT).await.unwrap();
        StationNode { node, context }
    }

    /// Makes the station's own record, holding `key`.
    pub async fn station(&self, key: &str) -> EntityId {
        let transaction = self.context.begin();
        let id = transaction
            .create(&Station {
                public_key: koinon_commons::public_key::PublicKey::from_text(key).unwrap(),
                name: "Pack bench 3".to_owned(),
            })
            .await
            .unwrap()
            .id();
        transaction.commit().await.unwrap();
        id
    }

    /// Makes a printer of `station`, whose print system takes `formats`, loaded with 4x6 labels.
    pub async fn printer(&self, station: EntityId, name: &str, formats: &[&str]) -> EntityId {
        let formats = MimeTypes::new(formats.iter().map(|format| MimeType::new(*format).unwrap()).collect()).unwrap();
        let millimeters = |side| Distance::from_meters(side / 1000.0).unwrap();
        let transaction = self.context.begin();
        let created = transaction.create(&device(station, name)).await.unwrap();
        stage(&self.context, created.entity(), &Printer { driver: "Zebra ZPL Label Printer".to_owned(), document_formats: formats })
            .await
            .unwrap();
        stage(
            &self.context,
            created.entity(),
            &Media { name: "4x6".to_owned(), width: millimeters(101.6), height: Some(millimeters(152.4)) },
        )
        .await
        .unwrap();
        let id = created.id();
        transaction.commit().await.unwrap();
        id
    }

    /// Makes a scale of `station`.
    pub async fn scale(&self, station: EntityId, name: &str) -> EntityId {
        self.device_with(station, name, &Scale {}).await
    }

    /// Makes a device of `station` that also carries `component`.
    pub async fn device_with<M: Model>(&self, station: EntityId, name: &str, component: &M) -> EntityId {
        let transaction = self.context.begin();
        let created = transaction.create(&device(station, name)).await.unwrap();
        stage(&self.context, created.entity(), component).await.unwrap();
        let id = created.id();
        transaction.commit().await.unwrap();
        id
    }

    /// Every event of the records `ids`, each record's parents before its children, as a
    /// station pushes them.
    pub async fn events(&self, ids: &[EntityId]) -> Vec<Attested<Event>> {
        let mut events = Vec::new();
        for id in ids {
            let mut made = self.node.storage.dump_entity_events(*id).await.unwrap();
            made.sort_by_key(|event| event.payload.generation());
            events.extend(made);
        }
        events
    }
}

fn device(station: EntityId, name: &str) -> Device {
    Device { station: Ref::new(station), system_name: name.replace(' ', "_"), name: name.to_owned() }
}

/// A station dialled into a test server: its node, its connection, and what it answers the
/// server's requests with, which it keeps for the test to read.
pub(crate) struct FakeStation {
    pub records: StationNode,
    /// The station's endpoint, which its connection lives on.
    _endpoint: Endpoint,
    pub connection: Connection,
    /// The text of the station's key.
    pub key: String,
    /// The requests the server sent the station, in the order they came.
    pub received: Arc<Mutex<Vec<RequestToStation>>>,
    answering: tokio::task::JoinHandle<()>,
}

impl Drop for FakeStation {
    fn drop(&mut self) {
        self.answering.abort();
    }
}

/// What a fake station answers the server's prints and weighs with.
#[derive(Clone)]
pub(crate) struct Answers {
    pub print: Reply<JobReport>,
    pub weigh: Reply<Weight>,
}

impl Default for Answers {
    /// A print that went to its printer, and a scale that reads 1.25 kilograms.
    fn default() -> Self {
        Answers {
            print: Reply::Answer(JobReport {
                state: TaskState::Sent,
                failure: None,
                accepted_ms: 1_795_000_000_000,
                finished_ms: Some(1_795_000_000_250),
            }),
            weigh: Reply::Answer(Weight::new(WeightStatus::Stable, 1.25, WeightUnit::Kilograms).unwrap()),
        }
    }
}

impl FakeStation {
    /// Dials `server` as a new station, which answers the server with `answers`.
    pub async fn connect(server: &TestServer, answers: Answers) -> FakeStation {
        FakeStation::connect_as(server, SecretKey::generate(), answers).await
    }

    /// Dials `server` as the station whose key is `secret_key`, which answers the server with
    /// `answers`. Its node is opened first, as a station's journal is open before it dials, so
    /// that the connection's time to sign a person in is not spent on it.
    pub async fn connect_as(server: &TestServer, secret_key: SecretKey, answers: Answers) -> FakeStation {
        let records = StationNode::new().await;
        let key = public_key_text(&secret_key.public());
        let (endpoint, connection) = server.dial(secret_key).await;
        let received = Arc::new(Mutex::new(Vec::new()));
        let answering = tokio::spawn(answer(connection.clone(), answers, Arc::clone(&received)));
        FakeStation { records, _endpoint: endpoint, connection, key, received, answering }
    }

    /// Asks the server `request` and reads its reply, as a station does.
    pub async fn ask<A: DeserializeOwned>(&self, request: &RequestToServer) -> Reply<A> {
        let (mut send, mut recv) = self.connection.open_bi().await.unwrap();
        write_frame(&mut send, request, MAX_REQUEST_TO_SERVER_LEN).await.unwrap();
        send.finish().unwrap();
        read_frame(&mut recv, MAX_REPLY_LEN).await.unwrap()
    }

    /// Signs the person whose account is `subject` in on the station, with a new ID token the
    /// test provider issued to the stations' client for a sign-in to `server`: each sign-in draws
    /// a seed of its own, as each of a station's authorization requests does.
    pub async fn sign_in(&self, server: &TestServer, subject: &str) -> Reply<SignInChecked> {
        static SIGN_INS: AtomicU64 = AtomicU64::new(0);
        let nonce_seed = format!("station seed {}", SIGN_INS.fetch_add(1, Ordering::Relaxed));
        let nonce = station_sign_in_nonce(&server.endpoint.id(), &nonce_seed);
        let id_token = server.provider.id_token(&server.provider.claims(STATION_CLIENT, &nonce, subject));
        self.ask(&RequestToServer::SignIn { id_token, nonce_seed }).await
    }

    /// Makes the station's own record, and registers it in `scope` as the person whose account
    /// is `subject`; answers with the record's id.
    pub async fn register(&self, server: &TestServer, subject: &str, scope: RegistrationScope) -> EntityId {
        assert!(matches!(self.sign_in(server, subject).await, Reply::Answer(_)));
        let record = self.records.station(&self.key).await;
        let registered: Reply<Acknowledged> = self.ask(&RequestToServer::Register { station: record.to_base64(), scope }).await;
        assert_eq!(registered, Reply::Answer(Acknowledged {}));
        record
    }

    /// Pushes the events of the records `ids`.
    pub async fn push(&self, ids: &[EntityId]) -> Reply<Pushed> {
        self.ask(&RequestToServer::PushEvents { events: self.records.events(ids).await }).await
    }
}

/// Answers each request the server opens a stream for with `answers`, keeping the request.
async fn answer(connection: Connection, answers: Answers, received: Arc<Mutex<Vec<RequestToStation>>>) {
    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
        let request: RequestToStation = read_frame(&mut recv, MAX_REQUEST_TO_STATION_LEN).await.unwrap();
        let is_print = matches!(request, RequestToStation::Print { .. });
        received.lock().unwrap().push(request);
        if is_print {
            write_frame(&mut send, &answers.print, MAX_REPLY_LEN).await.unwrap();
        } else {
            write_frame(&mut send, &answers.weigh, MAX_REPLY_LEN).await.unwrap();
        }
        send.finish().unwrap();
    }
}
