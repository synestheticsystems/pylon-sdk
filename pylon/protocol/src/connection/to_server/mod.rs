//! What a station asks its server, and what each request is answered with.

mod catalog;
mod sign_in;

pub use catalog::{Catalog, Fingerprint, StockChoice};
pub use sign_in::{
    check_sign_in_binding, provider_named_sign_in_nonce, registry_sign_in_nonce, station_sign_in_nonce, RegistrationScope, ScopeChoice,
    SignInBindingRefused, SignInChecked,
};

use ankurah::proto::{Attested, Event};
use serde::{Deserialize, Serialize};

/// A request a station sends its server, in a frame of at most
/// [`crate::MAX_REQUEST_TO_SERVER_LEN`]. A request that carries a field it does not define
/// does not read, so that the server never ignores part of what it was asked. A request
/// without fields is still written with braces, because serde checks the fields only of a
/// variant that has them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum RequestToServer {
    /// Asks whether the server holds an open grant for the station, which it knows by the
    /// key the connection was made with. Answered with a [`HelloReply`].
    Hello {},
    /// Hands the server the sign-in of a person who may register the station there. Answered
    /// with a [`SignInChecked`], which names the person and the scopes they are a member of.
    ///
    /// The station signs the person in itself, as a native app does (RFC 8252), and no page of
    /// the server takes part: it reads the server's [`crate::rest::StationSignIn`] from the
    /// well-known document, opens the identity provider's authorization page in the browser
    /// with PKCE (S256), a state, and the nonce [`crate::station_sign_in_nonce`] makes from the
    /// key the document names and a seed the station draws, takes the browser back at
    /// [`crate::rest::STATION_REDIRECT_URI`], and exchanges the code at the provider's token
    /// endpoint, without a secret, for the ID token it sends here with the seed.
    ///
    /// The server checks the token once: its signature by the keys the provider publishes, its
    /// issuer, its audience (the stations' client id), its expiry, and that it carries the
    /// nonce made from the server's own key and this seed, so that a token issued for a sign-in
    /// to another server is no sign-in here. A token that fails a check, or that the server has
    /// accepted before, is refused as `credential_refused`. The server holds the person it
    /// accepted on this connection, for a [`RequestToServer::Register`], until the connection
    /// closes or the station signs out.
    SignIn {
        /// The ID token, as the provider's token endpoint gave it.
        id_token: String,
        /// The seed that the nonce of the station's authorization request was made from, with
        /// this server's key.
        nonce_seed: String,
    },
    /// Registers the station where the person whose sign-in the server accepted on this
    /// connection chose. Answered with [`crate::Acknowledged`] once the server has written
    /// the legacy registration and its scope membership. The station then pushes its own
    /// records and keeps them updated. A legacy registration grants no delegation authority.
    ///
    /// Refused as `not_signed_in` on a connection where the server accepted no sign-in, and
    /// as `not_authorized` when the person may not register a station where it asks, or when
    /// the server holds a `Station` record under this id whose `public_key` is not the key
    /// the connection proves.
    ///
    /// A key holds one open grant at a time, and while the station's key holds one, the server
    /// writes nothing more. It acknowledges a request that repeats the registration that wrote
    /// the grant, as a station does after losing the answer: one asked by the person the grant's
    /// `Created` names, that names the grant's station record, and the grant's scope and
    /// sub-scope by their ids or, when the grant places the station in a scope as a whole, a
    /// first scope by that scope's name. It refuses any other as `not_authorized`: to register
    /// the station elsewhere, or as someone else, a person signs it out first.
    Register {
        /// The id of the station's `Station` record, in the base64 text Ankurah writes an
        /// entity's id in, so that the server can assign the station to its scope before the
        /// station has pushed its records.
        station: String,
        scope: RegistrationScope,
    },
    /// Hands the server the events of the station's own records, which the server imports
    /// with Ankurah's `Node::import_events`. Answered with [`Pushed`], and refused as
    /// `not_signed_in` while the server holds no open grant for the station's key.
    ///
    /// The station's own records are its `Station` record, the one its registration named,
    /// whose `public_key` is the text of the key the connection proves, and the records of
    /// its devices, whose `Device` names that record as its `station`. `import_events`
    /// applies no policy and leaves authorizing the events to its caller, so the server first
    /// confirms that every event pushed belongs to one of those records, and refuses the
    /// whole push as `not_authorized` when one does not.
    ///
    /// Each event is an `Attested<Event>`, the form `import_events` takes and the form the
    /// station's store holds it in. The server imports the events as they are, because an
    /// event's id is the hash of what it holds: only the station's own events give the server
    /// its records under the ids the station gave them, with the same history. Parents stand
    /// before their children, as `import_events` requires: a station whose events take more
    /// than one frame pushes them in several requests, each event after its parents. In JSON
    /// an event takes the human-readable form of Ankurah's own types, with ids as base64 text
    /// and bytes as arrays of numbers, and reads back unchanged.
    PushEvents { events: Vec<Attested<Event>> },
    /// Asks what the server knows of printers and their stock. Answered with a [`Catalog`].
    GetCatalog {},
    /// Signs the station out: the server closes its grant for the station's key, and forgets
    /// a sign-in it accepted on this connection. Answered with [`crate::Acknowledged`], also
    /// when the server holds no open grant for the key, so that a station that repeats the
    /// request after losing the answer still finishes signing out.
    SignOut {},
}

/// The answer to [`RequestToServer::Hello`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloReply {
    /// Whether the server holds an open grant for the station's key.
    pub signed_in: bool,
    /// What the server calls itself, for the station to show a person.
    pub server_name: String,
}

/// The answer to [`RequestToServer::PushEvents`], and to [`crate::RequestToRegistry::PushEvents`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pushed {
    /// How many events the server imported: all of those pushed, since an import commits
    /// every event or none. An event the server held already counts, and changes nothing.
    pub count: u64,
}

/// The answer to a push under version 2, read from the bytes of its frame.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{read_frame, write_frame, Name, MAX_REQUEST_TO_SERVER_LEN};
    use ankurah::proto::{
        Attestation, AttestationSet, AuthorId, BackendOperation, Clock, EntityId, Membership, ModelId, Operation, OperationSet, SystemModel,
    };
    use serde_json::json;

    /// A genesis made from fixed parts, so that its JSON is the same at every run.
    fn genesis() -> Event {
        let mut operations = OperationSet::default();
        operations.push(Operation::Backend { backend: "lww".into(), operations: vec![BackendOperation { diff: vec![1, 2, 3] }] });
        operations.push(Operation::Membership(Membership::Add(ModelId::EntityId(EntityId::from_bytes([3; 32])))));
        Event::genesis_from_parts([7; 32], 1_794_600_000_000, operations)
    }

    /// Events with every kind of part an event can hold: a genesis with a system root, and
    /// an update by a named author, with a parent and an attestation.
    fn events() -> Vec<Attested<Event>> {
        let mut operations = OperationSet::default();
        operations.push(Operation::Backend { backend: "yrs".into(), operations: vec![BackendOperation { diff: (0..=255).collect() }] });
        operations.push(Operation::Membership(Membership::Add(ModelId::EntityId(EntityId::from_bytes([3; 32])))));
        let created = Event::genesis(Some(EntityId::from_bytes([1; 32])), AuthorId::Root, operations);
        let mut later = OperationSet::default();
        later.push(Operation::Membership(Membership::Add(ModelId::System(SystemModel::Model))));
        let updated = Event::update(created.entity_id, Clock::singleton(&created), AuthorId::Id(EntityId::from_bytes([2; 32])), later);
        vec![Attested::from(created), Attested { payload: updated, attestations: AttestationSet(vec![Attestation(vec![9, 8, 7])]) }]
    }

    #[test]
    fn every_request_without_a_field_has_this_json_shape() {
        let requests = [
            (RequestToServer::Hello {}, "hello"),
            (RequestToServer::GetCatalog {}, "get_catalog"),
            (RequestToServer::SignOut {}, "sign_out"),
        ];
        for (request, op) in requests {
            assert_eq!(serde_json::to_value(&request).unwrap(), json!({ "op": op }));
            assert_eq!(serde_json::from_value::<RequestToServer>(json!({ "op": op })).unwrap(), request);
        }
    }

    // The station hands over the seed and never the nonce, which a server makes again from its
    // own key.
    #[test]
    fn a_sign_in_has_this_json_shape() {
        let sign_in = RequestToServer::SignIn {
            id_token: "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln".into(),
            nonce_seed: "kV3pQ8sN1xR6tB0yW4zH7mC2fJ9dL5gA8eU3oI1nT6c".into(),
        };
        let value = json!({
            "op": "sign_in",
            "id_token": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln",
            "nonce_seed": "kV3pQ8sN1xR6tB0yW4zH7mC2fJ9dL5gA8eU3oI1nT6c",
        });
        assert_eq!(serde_json::to_value(&sign_in).unwrap(), value);
        assert_eq!(serde_json::from_value::<RequestToServer>(value).unwrap(), sign_in);
    }

    #[test]
    fn a_registration_has_this_json_shape() {
        let in_a_sub_scope = RequestToServer::Register {
            station: "c3RhdGlvbi1wYWNrLTMtMDAwMDAwMDAwMDAwMDAwMDA".into(),
            scope: RegistrationScope::Listed {
                id: "c2NvcGUtYWNtZS0wMDAwMDAwMDAwMDAwMDAwMDAwMDA".into(),
                sub_scope: Some("c3ViLXNjb3BlLWVhc3QtMDAwMDAwMDAwMDAwMDAwMDA".into()),
            },
        };
        let value = json!({
            "op": "register",
            "station": "c3RhdGlvbi1wYWNrLTMtMDAwMDAwMDAwMDAwMDAwMDA",
            "scope": { "listed": {
                "id": "c2NvcGUtYWNtZS0wMDAwMDAwMDAwMDAwMDAwMDAwMDA",
                "sub_scope": "c3ViLXNjb3BlLWVhc3QtMDAwMDAwMDAwMDAwMDAwMDA",
            } },
        });
        assert_eq!(serde_json::to_value(&in_a_sub_scope).unwrap(), value);
        assert_eq!(serde_json::from_value::<RequestToServer>(value).unwrap(), in_a_sub_scope);

        let in_a_first_scope = RequestToServer::Register {
            station: "c3RhdGlvbi1wYWNrLTMtMDAwMDAwMDAwMDAwMDAwMDA".into(),
            scope: RegistrationScope::First { name: Name::new("Acme").unwrap() },
        };
        let value = json!({
            "op": "register",
            "station": "c3RhdGlvbi1wYWNrLTMtMDAwMDAwMDAwMDAwMDAwMDA",
            "scope": { "first": { "name": "Acme" } },
        });
        assert_eq!(serde_json::to_value(&in_a_first_scope).unwrap(), value);
        assert_eq!(serde_json::from_value::<RequestToServer>(value).unwrap(), in_a_first_scope);
    }

    #[test]
    fn a_push_carries_each_event_in_the_json_form_of_ankurahs_own_types() {
        let genesis = genesis();
        let entity = genesis.entity_id.to_base64();
        let model = EntityId::from_bytes([3; 32]).to_base64();
        let push = RequestToServer::PushEvents { events: vec![Attested::from(genesis)] };
        assert_eq!(
            serde_json::to_value(&push).unwrap(),
            json!({
                "op": "push_events",
                "events": [{
                    "payload": {
                        "entity_id": entity,
                        "parent": [],
                        "body": { "Genesis": {
                            "system": null,
                            "nonce": vec![7; 32],
                            "timestamp": 1_794_600_000_000u64,
                            "author": "Unknown",
                            "operations": [
                                { "Backend": { "backend": "lww", "operations": [{ "diff": [1, 2, 3] }] } },
                                { "Membership": { "Add": model } },
                            ],
                        } },
                    },
                    "attestations": [],
                }],
            })
        );
    }

    #[tokio::test]
    async fn pushed_events_cross_a_frame_unchanged_ids_and_all() {
        let events = events();
        let push = RequestToServer::PushEvents { events: events.clone() };
        let mut wire = Vec::new();
        write_frame(&mut wire, &push, MAX_REQUEST_TO_SERVER_LEN).await.unwrap();

        let read: RequestToServer = read_frame(&mut wire.as_slice(), MAX_REQUEST_TO_SERVER_LEN).await.unwrap();

        assert_eq!(read, push);
        let RequestToServer::PushEvents { events: read } = read else { panic!("a push read back as {read:?}") };
        for (sent, read) in events.iter().zip(&read) {
            assert_eq!(read.payload.id(), sent.payload.id());
            read.payload.validate_structure().unwrap();
        }
    }

    #[test]
    fn a_request_with_a_field_it_does_not_define_does_not_read() {
        let requests = [
            json!({ "op": "hello", "extra": 1 }),
            json!({ "op": "sign_in", "id_token": "t", "nonce_seed": "s", "extra": 1 }),
            json!({ "op": "register", "station": "s", "scope": { "first": { "name": "Acme" } }, "extra": 1 }),
            json!({ "op": "push_events", "events": [], "extra": 1 }),
            json!({ "op": "get_catalog", "extra": 1 }),
            json!({ "op": "sign_out", "extra": 1 }),
        ];
        for mut request in requests {
            assert!(serde_json::from_value::<RequestToServer>(request.clone()).is_err(), "{request}");
            request.as_object_mut().unwrap().remove("extra");
            assert!(serde_json::from_value::<RequestToServer>(request.clone()).is_ok(), "{request}");
        }
    }

    #[test]
    fn each_answer_has_this_json_shape() {
        let hello = HelloReply { signed_in: true, server_name: "Acme registry".into() };
        assert_eq!(serde_json::to_value(&hello).unwrap(), json!({ "signed_in": true, "server_name": "Acme registry" }));

        assert_eq!(serde_json::to_value(Pushed { count: 12 }).unwrap(), json!({ "count": 12 }));
    }
}
