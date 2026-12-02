//! Authenticated imports for version two. Ownership comes from the existing record, or
//! from a peer-bound genesis, before any event is imported. Authority-bearing grant fields
//! cannot be changed in place and closure cannot be undone through this transport.

use crate::records::{component, get, is_closed, now};
use ankurah::{
    proto::{Attested, Event, Membership},
    Context, EntityId, Model, ModelId, Property, PropertyId, Value, View,
};
use ankurah_commons::{
    authority::{Grant, GrantView},
    identity::{KeyOwnership, KeyOwnershipView, Principal, PrincipalKind, PrincipalView},
    property::{Identity, Timestamp},
    records::{Closed, ClosedView, Expiry, ExpiryView},
};
use koinon_commons::{
    devices::{Device, DeviceView, Media, Printer, Scale, Station, StationView},
    public_key::PublicKey,
};
use koinon_pylon_model::migration::{LegacyClosed, LegacyMedia};
use koinon_pylon_protocol::event_validation::{model_id, properties, property_id, written};
use std::collections::{BTreeSet, HashMap};

#[derive(Debug, thiserror::Error)]
#[error("event import refused: {0}")]
pub(super) struct ImportRefused(String);
type Result<T> = std::result::Result<T, ImportRefused>;
type Writes = Vec<(PropertyId, Option<Value>)>;
fn refused(error: impl std::fmt::Display) -> ImportRefused {
    ImportRefused(error.to_string())
}

#[derive(Clone)]
enum Owned {
    Station { principal: bool },
    Principal,
    Device { station: EntityId },
    Grant { grant: Grant, expiry: Option<Timestamp> },
}

#[derive(Default)]
struct Schema {
    models: BTreeSet<ModelId>,
    properties: BTreeSet<PropertyId>,
}
impl Schema {
    fn with<M: Model>(mut self) -> Result<Self> {
        self.models.insert(model_id::<M>().map_err(refused)?);
        self.properties.extend(properties::<M>().map_err(refused)?);
        Ok(self)
    }
    fn check(&self, event: &Event, writes: &Writes) -> Result<()> {
        for Membership::Add(model) in event.operations().memberships() {
            if !self.models.contains(model) {
                return Err(refused("the record carries an unauthorized component"));
            }
        }
        if writes.iter().any(|(property, _)| !self.properties.contains(property)) {
            return Err(refused("the record writes an unauthorized property"));
        }
        Ok(())
    }
}
fn adds<M: Model>(event: &Event) -> Result<bool> {
    let id = model_id::<M>().map_err(refused)?;
    Ok(event.operations().memberships().any(|membership| matches!(membership, Membership::Add(model) if *model == id)))
}
fn field<M: Model, P: Property>(writes: &Writes, name: &str) -> Result<P> {
    let id = property_id::<M>(name).map_err(refused)?;
    P::from_value(writes.iter().rev().find(|(property, _)| *property == id).and_then(|(_, value)| value.clone())).map_err(refused)
}
fn unchanged<M: Model, P: Property>(writes: &Writes, name: &str, expected: &P) -> Result<()> {
    let id = property_id::<M>(name).map_err(refused)?;
    let expected = expected.into_value().map_err(refused)?;
    if writes.iter().any(|(property, value)| *property == id && *value != expected) {
        return Err(refused(format!("immutable {name} changed")));
    }
    Ok(())
}
fn grant(writes: &Writes) -> Result<Grant> {
    Ok(Grant {
        grantor: field::<Grant, _>(writes, "grantor")?,
        grantee: field::<Grant, _>(writes, "grantee")?,
        parent: field::<Grant, _>(writes, "parent")?,
        may_delegate: field::<Grant, _>(writes, "may_delegate")?,
        permissions: field::<Grant, _>(writes, "permissions")?,
        targets: field::<Grant, _>(writes, "targets")?,
    })
}
async fn owner(context: &Context, id: EntityId, key: Identity) -> Result<bool> {
    let owner = get::<KeyOwnershipView>(context, id).await.map_err(refused)?;
    Ok(match owner {
        Some(owner) => owner.key().map_err(refused)? == key && !is_closed(owner.entity()).map_err(refused)?,
        None => false,
    })
}
async fn held(context: &Context, id: EntityId, key: PublicKey) -> Result<Option<Owned>> {
    let identity = Identity::Ed25519(*key.as_bytes());
    if let Some(station) = get::<StationView>(context, id).await.map_err(refused)? {
        if station.public_key().map_err(refused)? != key {
            return Err(refused("another station owns this record"));
        }
        let principal = component::<PrincipalView>(station.entity()).map_err(refused)?.is_some();
        if let Some(ownership) = component::<KeyOwnershipView>(station.entity()).map_err(refused)? {
            if ownership.key().map_err(refused)? != identity {
                return Err(refused("station record has another existing owner"));
            }
        }
        if principal && !owner(context, id, identity).await? {
            return Err(refused("station principal has another owner or is closed"));
        }
        return Ok(Some(Owned::Station { principal }));
    }
    if get::<PrincipalView>(context, id).await.map_err(refused)?.is_some() {
        if !owner(context, id, identity).await? {
            return Err(refused("another principal owns this record"));
        }
        return Ok(Some(Owned::Principal));
    }
    if let Some(device) = get::<DeviceView>(context, id).await.map_err(refused)? {
        let station = device.station().map_err(refused)?.id();
        let parent = get::<StationView>(context, station).await.map_err(refused)?.ok_or_else(|| refused("device station missing"))?;
        if parent.public_key().map_err(refused)? != key {
            return Err(refused("another station owns this device"));
        }
        return Ok(Some(Owned::Device { station }));
    }
    if let Some(grant) = get::<GrantView>(context, id).await.map_err(refused)? {
        let data = grant.to_model().map_err(refused)?;
        if !owner(context, data.grantor.id(), identity).await? {
            return Err(refused("another principal issued this grant"));
        }
        let ownership: KeyOwnershipView = grant.entity().cast().map_err(refused)?;
        if ownership.key().map_err(refused)? != identity {
            return Err(refused("grant owner differs from grantor"));
        }
        let expiry =
            component::<ExpiryView>(grant.entity()).map_err(refused)?.map(|expiry| expiry.expires()).transpose().map_err(refused)?;
        return Ok(Some(Owned::Grant { grant: data, expiry }));
    }
    Ok(None)
}

/// Check the complete batch before importing any of it. New grants must come after their
/// grantor's self-principal events. Existing grant authority is read from the local store.
pub(super) async fn check(context: &Context, events: &[Attested<Event>], key: PublicKey, registry: EntityId) -> Result<()> {
    let principal_schema = Schema::default().with::<Principal>()?.with::<KeyOwnership>()?.with::<Closed>()?;
    let station_schema =
        Schema::default().with::<Station>()?.with::<Principal>()?.with::<KeyOwnership>()?.with::<Closed>()?.with::<LegacyClosed>()?;
    let device_schema = Schema::default()
        .with::<Device>()?
        .with::<Printer>()?
        .with::<Scale>()?
        .with::<Media>()?
        .with::<Closed>()?
        .with::<LegacyMedia>()?
        .with::<LegacyClosed>()?;
    let grant_schema = Schema::default().with::<Grant>()?.with::<KeyOwnership>()?.with::<Expiry>()?.with::<Closed>()?;
    let identity = Identity::Ed25519(*key.as_bytes());
    let mut closed_in_batch = BTreeSet::new();
    let mut established = HashMap::<EntityId, Owned>::new();
    for attested in events {
        let event = &attested.payload;
        let writes = written(event).map_err(refused)?;
        let id = event.entity_id;
        let existing = match established.get(&id) {
            Some(owned) => Some(owned.clone()),
            None => held(context, id, key).await?,
        };
        let new = existing.is_none();
        let mut owned = match existing {
            Some(owned) => owned,
            None if !event.is_entity_create() => return Err(refused("an update names no owned record")),
            None if adds::<Station>(event)? => {
                if field::<Station, PublicKey>(&writes, "public_key")? != key {
                    return Err(refused("station key differs from peer"));
                }
                let _: String = field::<Station, _>(&writes, "name")?;
                Owned::Station { principal: false }
            }
            None if adds::<Principal>(event)? => {
                if !adds::<KeyOwnership>(event)? || field::<KeyOwnership, Identity>(&writes, "key")? != identity {
                    return Err(refused("self principal requires the authenticated owner"));
                }
                Owned::Principal
            }
            None if adds::<Device>(event)? => {
                Owned::Device { station: field::<Device, ankurah::property::Ref<Station>>(&writes, "station")?.id() }
            }
            None if adds::<Grant>(event)? => {
                if !adds::<KeyOwnership>(event)? || field::<KeyOwnership, Identity>(&writes, "key")? != identity {
                    return Err(refused("grant requires the authenticated owner"));
                }
                Owned::Grant { grant: grant(&writes)?, expiry: None }
            }
            None => return Err(refused("genesis names no permitted peer-owned record")),
        };
        let closed = property_id::<Closed>("closed").map_err(refused)?;
        let legacy_closed = property_id::<LegacyClosed>("closed").map_err(refused)?;
        let stored_closed = get::<ClosedView>(context, id)
            .await
            .map_err(refused)?
            .map(|closed| closed.closed())
            .transpose()
            .map_err(refused)?
            .flatten()
            .is_some();
        // Device availability can close and reopen. Authority closure cannot. Historical
        // pre-principal station/device availability is imported as history, then migrated.
        let authority = matches!(&owned, Owned::Grant { .. } | Owned::Principal | Owned::Station { principal: true });
        for (property, value) in writes.iter().filter(|(property, _)| *property == closed || *property == legacy_closed) {
            if authority && *property == closed {
                if value.is_none() && (matches!(&owned, Owned::Grant { .. }) || stored_closed || closed_in_batch.contains(&id)) {
                    return Err(refused("closure cannot be removed"));
                }
                if value.is_some() {
                    closed_in_batch.insert(id);
                }
            }
        }
        match &mut owned {
            Owned::Station { principal } => {
                station_schema.check(event, &writes)?;
                unchanged::<Station, _>(&writes, "public_key", &key)?;
                unchanged::<KeyOwnership, _>(&writes, "key", &identity)?;
                unchanged::<Principal, _>(&writes, "kind", &PrincipalKind::Application)?;
                if adds::<Principal>(event)? {
                    if !adds::<KeyOwnership>(event)? && !*principal {
                        return Err(refused("station principal lacks ownership"));
                    }
                    if field::<Principal, PrincipalKind>(&writes, "kind")? != PrincipalKind::Application {
                        return Err(refused("principal is not an application"));
                    }
                    let _: String = field::<Principal, _>(&writes, "handle")?;
                    let _: String = field::<Principal, _>(&writes, "display_name")?;
                    if field::<KeyOwnership, Identity>(&writes, "key")? != identity {
                        return Err(refused("station owner differs from peer"));
                    }
                    *principal = true;
                }
            }
            Owned::Principal => {
                principal_schema.check(event, &writes)?;
                unchanged::<KeyOwnership, _>(&writes, "key", &identity)?;
                unchanged::<Principal, _>(&writes, "kind", &PrincipalKind::Application)?;
                if new {
                    let _: String = field::<Principal, _>(&writes, "handle")?;
                    let _: String = field::<Principal, _>(&writes, "display_name")?;
                    if field::<Principal, PrincipalKind>(&writes, "kind")? != PrincipalKind::Application {
                        return Err(refused("principal is not an application"));
                    }
                }
            }
            Owned::Device { station } => {
                device_schema.check(event, &writes)?;
                unchanged::<Device, _>(&writes, "station", &ankurah::property::Ref::<Station>::new(*station))?;
                if !matches!(established.get(station), Some(Owned::Station { .. }))
                    && !matches!(held(context, *station, key).await?, Some(Owned::Station { .. }))
                {
                    return Err(refused("device has no owned station"));
                }
            }
            Owned::Grant { grant, expiry } => {
                grant_schema.check(event, &writes)?;
                unchanged::<KeyOwnership, _>(&writes, "key", &identity)?;
                unchanged::<Grant, _>(&writes, "grantor", &grant.grantor)?;
                unchanged::<Grant, _>(&writes, "grantee", &grant.grantee)?;
                unchanged::<Grant, _>(&writes, "parent", &grant.parent)?;
                unchanged::<Grant, _>(&writes, "may_delegate", &grant.may_delegate)?;
                unchanged::<Grant, _>(&writes, "permissions", &grant.permissions)?;
                unchanged::<Grant, _>(&writes, "targets", &grant.targets)?;
                if grant.grantee.id() != registry || grant.parent.is_some() {
                    return Err(refused("station root grant must name this registry"));
                }
                let grantor = grant.grantor.id();
                if closed_in_batch.contains(&grantor) {
                    return Err(refused("grantor was closed earlier in this batch"));
                }
                if !matches!(established.get(&grantor), Some(Owned::Principal | Owned::Station { principal: true }))
                    && !owner(context, grantor, identity).await?
                {
                    return Err(refused("grantor is not the authenticated principal"));
                }
                if grant.targets.0.is_empty() {
                    return Err(refused("root grant names no targets"));
                }
                for target in &grant.targets.0 {
                    let own_target = match established.get(target) {
                        Some(owned) => Some(owned.clone()),
                        None => held(context, *target, key).await?,
                    };
                    if !matches!(own_target, Some(Owned::Station { .. } | Owned::Device { .. })) {
                        return Err(refused("grant names an unowned target"));
                    }
                }
                let expires = property_id::<Expiry>("expires").map_err(refused)?;
                for (_, value) in writes.iter().filter(|(property, _)| *property == expires) {
                    let value = Timestamp::from_value(value.clone()).map_err(refused)?;
                    if expiry.is_some_and(|old| value.unix_millis() > old.unix_millis()) {
                        return Err(refused("grant expiry cannot be extended"));
                    }
                    if new && value.unix_millis() <= now().unix_millis() {
                        return Err(refused("new grant has expired"));
                    }
                    *expiry = Some(value);
                }
            }
        }
        established.insert(id, owned);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::stage;
    use ankurah::{property::Ref, storage::StorageEngine, Mutable};
    use ankurah_commons::property::RefList;

    struct Fixture {
        source: ankurah::Node<ankurah_storage_sqlite::SqliteStorageEngine, ankurah_jwt_auth::JwtAgent>,
        context: Context,
        key: PublicKey,
        station: EntityId,
        registry: EntityId,
        grant: EntityId,
    }
    impl Fixture {
        async fn new() -> Self {
            let (source, context) = crate::node::tests::opened().await;
            let key = PublicKey::from_bytes(*iroh::SecretKey::generate().public().as_bytes()).unwrap();
            let transaction = context.begin();
            let station = transaction.create(&Station { public_key: key, name: "Bench".into() }).await.unwrap();
            stage(
                &context,
                station.entity(),
                &Principal { kind: PrincipalKind::Application, handle: "bench".into(), display_name: "Bench".into() },
            )
            .await
            .unwrap();
            stage(&context, station.entity(), &KeyOwnership { key: Identity::Ed25519(*key.as_bytes()) }).await.unwrap();
            let station = station.id();
            let registry = EntityId::from_bytes([9; 32]);
            let grant = transaction
                .create(&Grant {
                    grantor: station.into(),
                    grantee: registry.into(),
                    parent: None,
                    may_delegate: true,
                    permissions: RefList(vec![EntityId::from_bytes([7; 32])]),
                    targets: RefList(vec![station]),
                })
                .await
                .unwrap();
            stage(&context, grant.entity(), &KeyOwnership { key: Identity::Ed25519(*key.as_bytes()) }).await.unwrap();
            let grant = grant.id();
            transaction.commit().await.unwrap();
            Self { source, context, key, station, registry, grant }
        }
        async fn events(&self, id: EntityId) -> Vec<Attested<Event>> {
            let mut events = self.source.storage.dump_entity_events(id).await.unwrap();
            events.sort_by_key(|event| event.payload.generation());
            events
        }
    }

    #[tokio::test]
    async fn split_bootstrap_imports_the_actual_station_root_and_refuses_authority_rewrite() {
        let fixture = Fixture::new().await;
        let (server, context) = crate::node::tests::opened().await;
        for id in [fixture.station, fixture.grant] {
            let events = fixture.events(id).await;
            check(&context, &events, fixture.key, fixture.registry).await.unwrap();
            server.import_events(&events).await.unwrap();
            check(&context, &events, fixture.key, fixture.registry).await.unwrap();
        }
        let transaction = fixture.context.begin();
        let changed = transaction.get::<Grant>(&fixture.grant).await.unwrap();
        changed.targets().unwrap().set(&RefList(vec![EntityId::from_bytes([1; 32])])).unwrap();
        transaction.commit().await.unwrap();
        let events = fixture.events(fixture.grant).await;
        assert!(check(&context, &events[1..], fixture.key, fixture.registry).await.is_err());
        let held = context.get::<GrantView>(fixture.grant).await.unwrap();
        assert_eq!(held.targets().unwrap(), RefList(vec![fixture.station]));
    }

    #[tokio::test]
    async fn a_foreign_peer_and_a_closed_grant_reopen_are_refused() {
        let fixture = Fixture::new().await;
        let (server, context) = crate::node::tests::opened().await;
        let mut events = fixture.events(fixture.station).await;
        events.extend(fixture.events(fixture.grant).await);
        let other = PublicKey::from_bytes(*iroh::SecretKey::generate().public().as_bytes()).unwrap();
        assert!(check(&context, &events, other, fixture.registry).await.is_err());
        check(&context, &events, fixture.key, fixture.registry).await.unwrap();
        server.import_events(&events).await.unwrap();
        let transaction = fixture.context.begin();
        let grant = transaction.get::<Grant>(&fixture.grant).await.unwrap();
        stage(
            &fixture.context,
            grant.entity(),
            &Closed { closed: Some(now()), by: Some(Ref::new(fixture.station)), outcome: Some("withdrawn".into()), reason: None },
        )
        .await
        .unwrap();
        transaction.commit().await.unwrap();
        let events = fixture.events(fixture.grant).await;
        check(&context, &events[1..], fixture.key, fixture.registry).await.unwrap();
        server.import_events(&events[1..]).await.unwrap();
        let transaction = fixture.context.begin();
        transaction.get::<Closed>(&fixture.grant).await.unwrap().closed().unwrap().set(&None).unwrap();
        transaction.commit().await.unwrap();
        let events = fixture.events(fixture.grant).await;
        assert!(check(&context, &events[2..], fixture.key, fixture.registry).await.is_err());
        assert!(is_closed(context.get::<GrantView>(fixture.grant).await.unwrap().entity()).unwrap());
    }
    #[tokio::test]
    async fn upgraded_station_history_keeps_legacy_media_and_device_reopening() {
        use crate::pylon_0_1_0_run::{PACK_BENCH_3, PACK_BENCH_3_KEY, PRINTER, SCALE};
        let (source, source_context) = crate::node::tests::opened().await;
        let koinon_pylon_protocol::RequestToServer::PushEvents { events } =
            serde_json::from_str(include_str!("pushed/pylon-0.1.0/push.json")).unwrap()
        else {
            panic!("fixture must be events")
        };
        source.import_events(&events).await.unwrap();
        let id = |text| EntityId::from_base64(text).unwrap();
        let key = PublicKey::from_text(PACK_BENCH_3_KEY).unwrap();
        let transaction = source_context.begin();
        let station = transaction.get::<Station>(&id(PACK_BENCH_3)).await.unwrap();
        stage(
            &source_context,
            station.entity(),
            &Principal { kind: PrincipalKind::Application, handle: "bench".into(), display_name: "Bench".into() },
        )
        .await
        .unwrap();
        stage(&source_context, station.entity(), &KeyOwnership { key: Identity::Ed25519(*key.as_bytes()) }).await.unwrap();
        transaction.commit().await.unwrap();
        koinon_pylon_model::migration::upgrade(&source_context).await.unwrap();
        let mut events = Vec::new();
        for record in [id(PACK_BENCH_3), id(PRINTER), id(SCALE)] {
            let mut history = source.storage.dump_entity_events(record).await.unwrap();
            history.sort_by_key(|event| event.payload.generation());
            events.extend(history);
        }
        let (server, context) = crate::node::tests::opened().await;
        check(&context, &events, key, EntityId::from_bytes([9; 32])).await.unwrap();
        server.import_events(&events).await.unwrap();
        let printer = context.get::<koinon_commons::devices::MediaView>(id(PRINTER)).await.unwrap();
        assert_eq!(printer.width().unwrap().meters(), 0.1016);
        assert!(!is_closed(printer.entity()).unwrap());
    }
    #[tokio::test]
    async fn grant_closure_removes_registration_without_reviving_legacy_approval() {
        use crate::registry::{registrations, scopes};
        let fixture = Fixture::new().await;
        let person = EntityId::from_bytes([13; 32]);
        let scope = scopes::make_scope(&fixture.context, &koinon_pylon_protocol::Name::new("Workshop").unwrap(), person).await.unwrap();
        let member = koinon_pylon_model::registry::ScopeMember { scope: scope.id.into() };
        registrations::register(&fixture.context, &fixture.key.text(), fixture.station, member.clone(), person).await.unwrap();
        let registration =
            registrations::register_for(&fixture.context, &fixture.key.text(), fixture.station, fixture.registry, member, person)
                .await
                .unwrap();
        assert_eq!(registration.grant, Some(fixture.grant));
        assert_eq!(registrations::open_in_scope_for(&fixture.context, scope.id, fixture.registry).await.unwrap().len(), 1);
        let transaction = fixture.context.begin();
        let grant = transaction.get::<Grant>(&fixture.grant).await.unwrap();
        stage(
            &fixture.context,
            grant.entity(),
            &Closed { closed: Some(now()), by: Some(fixture.station.into()), outcome: Some("withdrawn".into()), reason: None },
        )
        .await
        .unwrap();
        transaction.commit().await.unwrap();
        assert!(registrations::open_for(&fixture.context, &fixture.key.text(), fixture.registry).await.unwrap().is_none());
        assert!(registrations::open_in_scope_for(&fixture.context, scope.id, fixture.registry).await.unwrap().is_empty());
    }
}
