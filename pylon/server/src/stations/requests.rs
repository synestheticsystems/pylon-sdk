//! The answers to what a station asks: whether it is signed in, the check of a person's sign-in
//! and its registration, the records it pushes, and its signing out.

use std::fmt::Display;

use ankurah::{
    error::MutationError,
    property::Ref,
    proto::{Attested, Event},
    storage::StorageEngine,
    EntityId,
};
use koinon_commons::devices::StationView;
use koinon_pylon_model::registry::ScopeMember;
use koinon_pylon_protocol::{
    rest::ListedSubScope, Acknowledged, HelloReply, Pushed, Refusal, RefusalCode, RegistrationScope, ScopeChoice, SignInChecked,
};
use tracing::{error, info};

use super::{
    pushed::PushRefused,
    service::{Shared, StationConnection},
};
use crate::{
    reach::ScopeGraph,
    records::get,
    registry::{
        registrations::{self, Registration},
        scopes,
    },
    sign_in::SignInError,
};

impl<SE: StorageEngine + Send + Sync + 'static> Shared<SE> {
    pub(super) async fn hello(&self, station: &StationConnection) -> Result<HelloReply, Refusal> {
        let registration = registrations::open_for_key(&self.context, &station.key).await.map_err(internal)?;
        Ok(HelloReply { signed_in: registration.is_some(), server_name: self.server_name.clone() })
    }

    /// Checks the ID token of a person's sign-in on the station, and holds the person on the
    /// connection, so that they can register it.
    pub(super) async fn sign_in(&self, station: &StationConnection, id_token: &str, nonce_seed: &str) -> Result<SignInChecked, Refusal> {
        let checked = if station.connection.alpn() == koinon_pylon_protocol::ALPN_2 {
            self.sign_in.station_v2(id_token, nonce_seed, &station.connection.remote_id()).await
        } else {
            self.sign_in.station(id_token, nonce_seed).await
        };
        let signed_in = checked.map_err(|error| match error {
            SignInError::Refused(reason) => {
                refusal(RefusalCode::CredentialRefused, format!("The sign-in was not accepted: {reason}. Sign in again."))
            }
            other => internal(other),
        })?;
        let placements = scopes::memberships(&self.context, signed_in.principal).await.map_err(internal)?;
        let scopes = scopes::reached(&self.context, &placements)
            .await
            .map_err(internal)?
            .into_iter()
            .map(|reached| ScopeChoice {
                id: reached.scope.id.to_base64(),
                name: reached.scope.name,
                whole_scope: reached.whole,
                sub_scopes: reached
                    .sub_scopes
                    .into_iter()
                    .map(|sub_scope| ListedSubScope { id: sub_scope.id.to_base64(), name: sub_scope.name })
                    .collect(),
            })
            .collect();
        let checked = SignInChecked { person: signed_in.person.clone(), scopes };
        station.set_signed_in(Some(signed_in));
        Ok(checked)
    }

    /// Registers the station where the person who signed in on this connection chose, or, when
    /// its key holds a registration already, acknowledges a repeat of that registration by the
    /// person who made it, and refuses any other.
    pub(super) async fn register(
        &self,
        station: &StationConnection,
        record: &str,
        scope: RegistrationScope,
    ) -> Result<Acknowledged, Refusal> {
        let Some(signed_in) = station.signed_in() else {
            return Err(refusal(RefusalCode::NotSignedIn, "Sign in on this station before registering it."));
        };
        let record = parse_id(record, "station")?;
        let _registering = self.registering.lock().await;
        if let Some(open) = registrations::open_for_key(&self.context, &station.key).await.map_err(internal)? {
            // An acknowledgement tells the station that the grant names the person who asked.
            if open.registered_by != signed_in.principal {
                return Err(refusal(
                    RefusalCode::NotAuthorized,
                    "This station is registered on this server already, by someone else. Sign it out of this server before registering \
                     it again.",
                ));
            }
            if !self.repeats(&open, record, &scope).await? {
                return Err(refusal(
                    RefusalCode::NotAuthorized,
                    "This station is registered on this server already, in another place or under another record. Sign it out of this \
                     server before registering it elsewhere.",
                ));
            }
            return Ok(Acknowledged {});
        }
        if let Some(held) = get::<StationView>(&self.context, record).await.map_err(internal)? {
            if held.public_key().map_err(internal)?.text() != station.key {
                return Err(refusal(RefusalCode::NotAuthorized, "This server holds that station's record under another station's key."));
            }
        }
        let registered = match scope {
            RegistrationScope::Listed { id, sub_scope } => {
                let placement = self.listed_placement(&id, sub_scope.as_deref()).await?;
                let memberships = scopes::memberships(&self.context, signed_in.principal).await.map_err(internal)?;
                let graph = ScopeGraph::load(&self.context).await.map_err(internal)?;
                if !memberships.iter().any(|membership| graph.reaches(membership, &placement)) {
                    return Err(refusal(RefusalCode::NotAuthorized, "You are not a member where you asked to register this station."));
                }
                registrations::register(&self.context, &station.key, record, placement, signed_in.principal).await
            }
            RegistrationScope::First { name } => {
                registrations::register_in_first_scope(&self.context, &station.key, record, &name, signed_in.principal).await
            }
        };
        let registration = registered.map_err(internal)?;
        info!(station = %station.key, registration = %registration.id.to_base64(), "a station was registered");
        Ok(Acknowledged {})
    }

    /// Whether registering the station whose record is `record` in `scope` repeats `open`, the
    /// registration its key holds: the same record, in the same place. A first scope is the same
    /// place when `open` places the station in a scope of that name, as a whole.
    async fn repeats(&self, open: &Registration, record: EntityId, scope: &RegistrationScope) -> Result<bool, Refusal> {
        if open.station != record {
            return Ok(false);
        }
        let placed = &open.placement;
        match scope {
            RegistrationScope::Listed { id, sub_scope } => {
                let sub_scope = sub_scope.as_deref().map(|sub_scope| parse_id(sub_scope, "sub-scope")).transpose()?;
                Ok(placed.scope.id() == sub_scope.unwrap_or(parse_id(id, "scope")?))
            }
            RegistrationScope::First { name } => {
                let held = scopes::scope(&self.context, placed.scope.id()).await.map_err(internal)?;
                Ok(held.is_some_and(|held| held.name == name.as_str()))
            }
        }
    }

    /// The placement a registration names by ids: a scope, and one of its own sub-scopes or none.
    /// A scope the server does not hold is refused as one the person may not register in, so
    /// that the refusal says nothing of which scopes exist.
    async fn listed_placement(&self, scope: &str, sub_scope: Option<&str>) -> Result<ScopeMember, Refusal> {
        let not_a_member = || refusal(RefusalCode::NotAuthorized, "You are not a member where you asked to register this station.");
        let scope = scopes::scope(&self.context, parse_id(scope, "scope")?).await.map_err(internal)?.ok_or_else(not_a_member)?;
        let sub_scope = match sub_scope {
            None => None,
            Some(sub_scope) => {
                let sub_scope = parse_id(sub_scope, "sub-scope")?;
                let of_scope = scopes::sub_scopes(&self.context, scope.id).await.map_err(internal)?;
                Some(of_scope.into_iter().find(|candidate| candidate.id == sub_scope).ok_or_else(not_a_member)?.id)
            }
        };
        Ok(ScopeMember { scope: sub_scope.map(Ref::new).unwrap_or(Ref::new(scope.id)) })
    }

    /// Imports the events of the station's own records, once they are checked to be its own.
    pub(super) async fn push_events(&self, station: &StationConnection, events: &[Attested<Event>]) -> Result<Pushed, Refusal> {
        let Some(registration) = registrations::open_for_key(&self.context, &station.key).await.map_err(internal)? else {
            return Err(refusal(RefusalCode::NotSignedIn, "This station is not signed in to this server."));
        };
        let count = events.len();
        let _importing = self.importing.lock().await;
        let received = events;
        let events = self.unseen_events(events).await.map_err(internal)?;
        super::legacy_values::check(&events).map_err(|error| refusal(RefusalCode::BadRequest, error.to_string()))?;
        self.own_records.check(&self.context, &events, registration.station, &station.key).await.map_err(|error| match error {
            PushRefused::NotOwn(not_own) => {
                refusal(RefusalCode::NotAuthorized, format!("The push holds more than this station's own records: {not_own}."))
            }
            PushRefused::Malformed(problem) => refusal(RefusalCode::BadRequest, problem),
            PushRefused::Store(error) => internal(error),
        })?;
        self.node.import_events(&events).await.map_err(|error| match error {
            MutationError::InvalidEvent
            | MutationError::EventStructure(_)
            | MutationError::InadmissibleEvent(_)
            | MutationError::LineageError(_)
            | MutationError::DecodeError(_) => {
                refusal(RefusalCode::BadRequest, format!("The events do not import, as when one comes before its parents: {error}."))
            }
            other => internal(other),
        })?;
        self.refresh_legacy(received).await.map_err(internal)?;
        Ok(Pushed { count: count as u64 })
    }

    /// Closes the station's registration, and forgets the sign-in accepted on this connection.
    pub(super) async fn sign_out(&self, station: &StationConnection) -> Result<Acknowledged, Refusal> {
        station.set_signed_in(None);
        let _registering = self.registering.lock().await;
        if let Some(registration) = registrations::open_for_key(&self.context, &station.key).await.map_err(internal)? {
            registrations::sign_out(&self.context, registration.id).await.map_err(internal)?;
            info!(station = %station.key, registration = %registration.id.to_base64(), "a station signed out");
        }
        Ok(Acknowledged {})
    }
}

/// The id a request names, in the base64 text Ankurah writes an entity's id in.
fn parse_id(text: &str, what: &str) -> Result<EntityId, Refusal> {
    EntityId::from_base64(text).map_err(|_| refusal(RefusalCode::BadRequest, format!("{text:?} is no {what}'s id.")))
}

fn refusal(code: RefusalCode, message: impl Into<String>) -> Refusal {
    Refusal { code, message: message.into() }
}

/// The refusal of a request the server failed at its own part of, which it logs.
fn internal(error: impl Display) -> Refusal {
    error!(%error, "the server failed to answer a station's request");
    refusal(RefusalCode::InternalFailure, "The server failed at its own part. Repeat the request.")
}

impl<SE: StorageEngine + Send + Sync + 'static> Shared<SE> {
    pub(super) async fn unseen_events(&self, events: &[Attested<Event>]) -> Result<Vec<Attested<Event>>, crate::records::StoreError> {
        let known = self.node.storage.get_events(events.iter().map(|event| event.payload.id()).collect()).await?;
        let known: std::collections::HashSet<_> = known.into_iter().map(|event| event.payload.id()).collect();
        Ok(events.iter().filter(|event| !known.contains(&event.payload.id())).cloned().collect())
    }

    pub(super) async fn refresh_legacy(&self, events: &[Attested<Event>]) -> Result<(), anyhow::Error> {
        use koinon_pylon_model::migration::{refresh_legacy_closed, refresh_legacy_media, LegacyClosed, LegacyMedia};
        use koinon_pylon_protocol::event_validation::{properties, written};
        let old_media = properties::<LegacyMedia>()?;
        let old_closed = properties::<LegacyClosed>()?;
        let media = properties::<koinon_commons::devices::Media>()?;
        let closed = properties::<ankurah_commons::records::Closed>()?;
        let mut touched = std::collections::BTreeMap::<EntityId, [bool; 4]>::new();
        for event in events {
            let flags = touched.entry(event.payload.entity_id).or_default();
            for (property, _) in written(&event.payload)? {
                for (flag, properties) in flags.iter_mut().zip([&old_media, &old_closed, &media, &closed]) {
                    *flag |= properties.contains(&property);
                }
            }
        }
        for (id, [old_media, old_closed, media, closed]) in touched {
            if old_media && !media {
                refresh_legacy_media(&self.context, id).await?;
            }
            if old_closed && !closed {
                refresh_legacy_closed(&self.context, id).await?;
            }
        }
        Ok(())
    }
}
