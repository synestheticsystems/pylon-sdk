//! Registry-only checkpoints. Never attach these to a station's exported records.
//! The checkpoint and converted properties share one event. A later write to a current
//! property permanently ends projection for that component; replay cannot undo that edit.

use super::*;
use ankurah::{Component, PropertyId, Value, View};
use bincode::Options;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Component, Debug, Clone)]
#[component(mint = "legacy_projection.evpack", no_ffi)]
pub struct LegacyProjection {
    pub media: Option<Vec<u8>>,
    pub closed: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    generation: u32,
    event_id: ankurah::proto::EventId,
}
#[derive(Serialize, Deserialize)]
struct Entry {
    value: Option<Value>,
    rank: Rank,
}
type Entries = BTreeMap<PropertyId, Entry>;

fn field<M: Model>(name: &str) -> anyhow::Result<PropertyId> {
    let field = M::descriptor().field_by_name(name).context("missing compiled field")?;
    Ok(PropertyId::EntityId(EntityId::from_base64(field.explicit_id.context("unminted field")?)?))
}
fn entries(entity: &ankurah::entity::Entity) -> anyhow::Result<Entries> {
    let state = entity.to_state()?;
    let bytes = state.state_buffers.get("lww").context("missing LWW state")?;
    let (version, payload) = bytes.split_first().context("empty LWW state")?;
    anyhow::ensure!(*version == 0xA2, "unsupported LWW state version for migration provenance");
    Ok(bincode::DefaultOptions::new().with_fixint_encoding().with_limit(8 * 1024 * 1024).reject_trailing_bytes().deserialize(payload)?)
}
fn source<M: Model>(entries: &Entries) -> anyhow::Result<Vec<u8>> {
    let mut snapshot = BTreeMap::new();
    for property in M::descriptor().properties {
        let id = field::<M>(property.field)?;
        // An unset optional field may never have been written. Keep absence as a missing
        // map entry; a later explicit write (even None) then changes the checkpoint.
        if let Some(entry) = entries.get(&id) {
            snapshot.insert(id, entry);
        }
    }
    let mut bytes = vec![1];
    bytes.extend(bincode::serialize(&snapshot)?);
    Ok(bytes)
}

/// An empty/protected checkpoint is represented by [0], distinct from a source snapshot.
async fn checkpoint<Old: Model, New: Model>(
    context: &Context,
    id: EntityId,
    name: &str,
) -> anyhow::Result<(Option<Vec<u8>>, Vec<u8>, bool)> {
    context.resolve_model_id::<LegacyProjection>().await?;
    context.resolve_model_id::<New>().await?;
    let old = context.get::<Old::View>(id).await?;
    let values = entries(old.entity())?;
    let source = source::<Old>(&values)?;
    let marker_id = field::<LegacyProjection>(name)?;
    let marker = values.get(&marker_id);
    let kept = marker.and_then(|entry| match &entry.value {
        Some(Value::Binary(value)) => Some(value.clone()),
        _ => None,
    });
    let current = match context.get::<New::View>(id).await {
        Ok(_) => true,
        Err(RetrievalError::MissingComponent { .. }) => false,
        Err(error) => return Err(error.into()),
    };
    let changed = if kept.is_none() {
        current
    } else if let Some(marker) = marker {
        New::descriptor()
            .properties
            .iter()
            .any(|property| field::<New>(property.field).ok().and_then(|id| values.get(&id)).is_some_and(|entry| entry.rank > marker.rank))
    } else {
        current
    };
    Ok((kept, source, changed))
}

async fn write<Old: Model, New: Model>(
    context: &Context,
    id: EntityId,
    name: &str,
    source: Vec<u8>,
    component: Option<&New>,
) -> anyhow::Result<()> {
    let projection = context.resolve_model_id::<LegacyProjection>().await?;
    let new = context.resolve_model_id::<New>().await?;
    let transaction = context.begin();
    let old = transaction.get::<Old>(&id).await?;
    if let Some(component) = component {
        component.initialize_new_entity(old.entity(), new, old.entity().system_epoch())?;
    }
    match context.get::<LegacyProjectionView>(id).await {
        Ok(_) => {
            let marker = transaction.get::<LegacyProjection>(&id).await?;
            if name == "media" {
                marker.media()?.set(&Some(source))?;
            } else {
                marker.closed()?.set(&Some(source))?;
            }
        }
        Err(RetrievalError::MissingComponent { .. }) => {
            let marker = if name == "media" {
                LegacyProjection { media: Some(source), closed: None }
            } else {
                LegacyProjection { media: None, closed: Some(source) }
            };
            marker.initialize_new_entity(old.entity(), projection, old.entity().system_epoch())?;
        }
        Err(error) => return Err(error.into()),
    }
    transaction.commit().await?;
    Ok(())
}

pub(super) async fn media(context: &Context, id: EntityId) -> anyhow::Result<bool> {
    let (kept, source, changed) = checkpoint::<LegacyMedia, Media>(context, id, "media").await?;
    if kept.as_deref() == Some(&[0]) || kept.as_ref() == Some(&source) {
        return Ok(false);
    }
    if changed {
        write::<LegacyMedia, Media>(context, id, "media", vec![0], None).await?;
        return Ok(false);
    }
    let old = context.get::<legacy::media::MediaView>(id).await?;
    let new = Media { name: old.name()?, width: millimeters(old.width()?)?, height: old.height()?.map(millimeters).transpose()? };
    write::<LegacyMedia, Media>(context, id, "media", source, Some(&new)).await?;
    Ok(true)
}

pub(super) async fn closed(context: &Context, id: EntityId) -> anyhow::Result<bool> {
    let (kept, source, changed) = checkpoint::<LegacyClosed, Closed>(context, id, "closed").await?;
    if kept.as_deref() == Some(&[0]) || kept.as_ref() == Some(&source) {
        return Ok(false);
    }
    if changed {
        write::<LegacyClosed, Closed>(context, id, "closed", vec![0], None).await?;
        return Ok(false);
    }
    let old = context.get::<legacy::closed::ClosedView>(id).await?;
    let new = Closed { closed: old.closed()?, by: old.by()?.map(|by| Ref::new(by.id())), outcome: old.outcome()?, reason: old.reason()? };
    write::<LegacyClosed, Closed>(context, id, "closed", source, Some(&new)).await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ankurah::{policy::DEFAULT_CONTEXT, storage::StorageEngine, Node, PermissiveAgent};
    use ankurah_commons::{property::Timestamp, records::ClosedView};
    use ankurah_storage_sqlite::SqliteStorageEngine;
    use koinon_commons::devices::MediaView;
    use std::sync::Arc;

    #[tokio::test]
    async fn registry_retries_interrupted_projection_and_protects_current_edits() {
        let node = Node::new_durable(Arc::new(SqliteStorageEngine::open_in_memory().await.unwrap()), PermissiveAgent::new());
        node.system.create().await.unwrap();
        let context = node.context_async(DEFAULT_CONTEXT).await.unwrap();
        let transaction = context.begin();
        let record = transaction.create(&LegacyMedia { name: "old".into(), width: 100.0, height: None }).await.unwrap();
        let model = context.resolve_model_id::<LegacyClosed>().await.unwrap();
        LegacyClosed { closed: None, by: None, outcome: None, reason: None }
            .initialize_new_entity(record.entity(), model, record.entity().system_epoch())
            .unwrap();
        let id = record.id();
        transaction.commit().await.unwrap();
        upgrade_registry(&context).await.unwrap();
        // This commit stands for an authenticated import followed by a crash before refresh.
        let transaction = context.begin();
        transaction.get::<LegacyMedia>(&id).await.unwrap().width().unwrap().set(&200.0).unwrap();
        transaction.get::<LegacyClosed>(&id).await.unwrap().closed().unwrap().set(&Some(Timestamp::from_unix_millis(10))).unwrap();
        transaction.commit().await.unwrap();
        upgrade_registry(&context).await.unwrap();
        assert_eq!(context.get::<MediaView>(id).await.unwrap().width().unwrap().meters(), 0.2);
        assert!(context.get::<ClosedView>(id).await.unwrap().closed().unwrap().is_some());
        let count = node.storage.dump_entity_events(id).await.unwrap().len();
        refresh_legacy_media(&context, id).await.unwrap();
        refresh_legacy_closed(&context, id).await.unwrap();
        assert_eq!(node.storage.dump_entity_events(id).await.unwrap().len(), count, "replay writes no new projection");
        // A current-format user edit wins over later legacy updates, on startup and replay.
        let transaction = context.begin();
        transaction.get::<Media>(&id).await.unwrap().width().unwrap().set(&Distance::from_meters(0.08).unwrap()).unwrap();
        transaction.get::<Closed>(&id).await.unwrap().closed().unwrap().set(&None).unwrap();
        transaction.commit().await.unwrap();
        let transaction = context.begin();
        transaction.get::<LegacyMedia>(&id).await.unwrap().width().unwrap().set(&300.0).unwrap();
        transaction.get::<LegacyClosed>(&id).await.unwrap().closed().unwrap().set(&Some(Timestamp::from_unix_millis(20))).unwrap();
        transaction.commit().await.unwrap();
        upgrade_registry(&context).await.unwrap();
        refresh_legacy_media(&context, id).await.unwrap();
        refresh_legacy_closed(&context, id).await.unwrap();
        assert_eq!(context.get::<MediaView>(id).await.unwrap().width().unwrap().meters(), 0.08);
        assert!(context.get::<ClosedView>(id).await.unwrap().closed().unwrap().is_none());
    }
    #[tokio::test]
    async fn an_existing_current_component_is_protected_even_when_another_checkpoint_was_created_first() {
        let node = Node::new_durable(Arc::new(SqliteStorageEngine::open_in_memory().await.unwrap()), PermissiveAgent::new());
        node.system.create().await.unwrap();
        let context = node.context_async(DEFAULT_CONTEXT).await.unwrap();
        let transaction = context.begin();
        let old = transaction.create(&LegacyMedia { name: "old".into(), width: 100.0, height: None }).await.unwrap();
        let current = context.resolve_model_id::<Media>().await.unwrap();
        Media { name: "current".into(), width: Distance::from_meters(0.08).unwrap(), height: None }
            .initialize_new_entity(old.entity(), current, old.entity().system_epoch())
            .unwrap();
        let lifecycle = context.resolve_model_id::<LegacyClosed>().await.unwrap();
        LegacyClosed { closed: None, by: None, outcome: None, reason: None }
            .initialize_new_entity(old.entity(), lifecycle, old.entity().system_epoch())
            .unwrap();
        let id = old.id();
        transaction.commit().await.unwrap();
        upgrade_registry(&context).await.unwrap();
        assert_eq!(context.get::<MediaView>(id).await.unwrap().width().unwrap().meters(), 0.08);
    }
    #[tokio::test]
    async fn persisted_legacy_optional_fields_may_have_no_write_rank() {
        use ankurah::{
            proto::{Attested, BackendOperation, Event, Membership, Operation, OperationSet},
            Property,
        };
        let storage = Arc::new(SqliteStorageEngine::open_in_memory().await.unwrap());
        let node = Node::new_durable(Arc::clone(&storage), PermissiveAgent::new());
        node.system.create().await.unwrap();
        let context = node.context_async(DEFAULT_CONTEXT).await.unwrap();
        let media = context.resolve_model_id::<LegacyMedia>().await.unwrap();
        let closed = context.resolve_model_id::<LegacyClosed>().await.unwrap();
        // Historical writers may omit unset optional fields entirely. Construct that real
        // genesis, rather than the current derive's explicit writes of None.
        let values = BTreeMap::from([
            (field::<LegacyMedia>("name").unwrap(), "old".to_owned().into_value().unwrap()),
            (field::<LegacyMedia>("width").unwrap(), 100.0f64.into_value().unwrap()),
        ]);
        let diff = bincode::serialize(&(2u8, bincode::serialize(&values).unwrap())).unwrap();
        let event = Event::genesis_from_parts(
            [37; 32],
            42,
            OperationSet(vec![
                Operation::Membership(Membership::Add(media)),
                Operation::Membership(Membership::Add(closed)),
                Operation::Backend { backend: "lww".into(), operations: vec![BackendOperation { diff }] },
            ]),
        );
        let id = event.entity_id;
        let original = event.id();
        node.import_events(&[Attested::opt(event, None)]).await.unwrap();
        let old = context.get::<legacy::media::MediaView>(id).await.unwrap();
        let held = entries(old.entity()).unwrap();
        assert!(!held.contains_key(&field::<LegacyMedia>("height").unwrap()));
        for name in ["closed", "by", "outcome", "reason"] {
            assert!(!held.contains_key(&field::<LegacyClosed>(name).unwrap()));
        }
        drop((old, context, node));
        // Load the persisted event in a new node, as the registry does at startup.
        let node = Node::new_durable(storage, PermissiveAgent::new());
        let context = node.context_async(DEFAULT_CONTEXT).await.unwrap();
        let migrated = upgrade_registry(&context).await.unwrap();
        assert_eq!((migrated.media, migrated.lifecycle), (1, 1));
        let media = context.get::<MediaView>(id).await.unwrap();
        assert_eq!(media.width().unwrap().meters(), 0.1);
        assert_eq!(media.height().unwrap(), None);
        let closed = context.get::<ClosedView>(id).await.unwrap();
        assert_eq!(
            (closed.closed().unwrap(), closed.by().unwrap(), closed.outcome().unwrap(), closed.reason().unwrap()),
            (None, None, None, None)
        );
        let history = node.storage.dump_entity_events(id).await.unwrap();
        assert!(history.iter().any(|event| event.payload.id() == original));
        assert_eq!(upgrade_registry(&context).await.unwrap(), Report::default());
        refresh_legacy_media(&context, id).await.unwrap();
        refresh_legacy_closed(&context, id).await.unwrap();
        assert_eq!(node.storage.dump_entity_events(id).await.unwrap().len(), history.len());
        // A first actual write to an omitted field changes its source checkpoint.
        let transaction = context.begin();
        transaction.get::<LegacyMedia>(&id).await.unwrap().height().unwrap().set(&Some(80.0)).unwrap();
        transaction.get::<LegacyClosed>(&id).await.unwrap().closed().unwrap().set(&Some(Timestamp::from_unix_millis(10))).unwrap();
        transaction.commit().await.unwrap();
        refresh_legacy_media(&context, id).await.unwrap();
        refresh_legacy_closed(&context, id).await.unwrap();
        assert_eq!(context.get::<MediaView>(id).await.unwrap().height().unwrap().unwrap().meters(), 0.08);
        assert_eq!(context.get::<ClosedView>(id).await.unwrap().closed().unwrap(), Some(Timestamp::from_unix_millis(10)));
    }
}
