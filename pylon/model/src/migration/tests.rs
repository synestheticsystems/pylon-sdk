use super::*;
use ankurah::{policy::DEFAULT_CONTEXT, storage::StorageEngine, Node, PermissiveAgent};
use ankurah_commons::{
    identity::PrincipalView,
    property::Timestamp,
    records::ClosedView,
    scopes::{ScopeMemberView, ScopeView},
};
use ankurah_storage_sqlite::SqliteStorageEngine;
use koinon_commons::devices::MediaView;
use std::sync::Arc;

#[tokio::test]
async fn upgrade_keeps_ids_history_closure_and_units_and_does_not_repeat() {
    let node = Node::new_durable(Arc::new(SqliteStorageEngine::open_in_memory().await.unwrap()), PermissiveAgent::new());
    node.system.create().await.unwrap();
    node.wait_ready().await.unwrap();
    let context = node.context_async(DEFAULT_CONTEXT).await.unwrap();
    let closed_model = context.resolve_model_id::<legacy::closed::Closed>().await.unwrap();
    let placement_model = context.resolve_model_id::<legacy::placement::Placement>().await.unwrap();
    let transaction = context.begin();
    let person = transaction
        .create(&legacy::principal::Principal { kind: "human".into(), handle: "alice".into(), display_name: "Alice".into() })
        .await
        .unwrap()
        .id();
    let parent = transaction.create(&legacy::scope::Scope { name: "Warehouse".into(), parent: None }).await.unwrap().id();
    let child = transaction.create(&legacy::scope::Scope { name: "Packing".into(), parent: Some(Ref::new(parent)) }).await.unwrap().id();
    let media = transaction.create(&legacy::media::Media { name: "4x6".into(), width: 101.6, height: Some(152.4) }).await.unwrap();
    let printer = media.id();
    let old_closed = legacy::closed::Closed {
        closed: Some(Timestamp::from_unix_millis(1)),
        by: Some(Ref::new(person)),
        outcome: Some("removed".into()),
        reason: Some("queue removed".into()),
    };
    old_closed.initialize_new_entity(media.entity(), closed_model, media.entity().system_epoch()).unwrap();
    legacy::placement::Placement { scope: Ref::new(parent), sub_scope: Some(Ref::new(child)) }
        .initialize_new_entity(media.entity(), placement_model, media.entity().system_epoch())
        .unwrap();
    transaction.commit().await.unwrap();
    let history = node.storage.dump_entity_events(printer).await.unwrap();

    let report = upgrade(&context).await.unwrap();
    assert_eq!(
        report,
        Report { identities: 1, lifecycle: 1, scopes: 2, relationships: 1, assignments: 1, media: 1, invalid_media: Vec::new() }
    );
    let media = context.get::<MediaView>(printer).await.unwrap();
    assert!((media.width().unwrap().meters() - 0.1016).abs() < 1e-12);
    assert!((media.height().unwrap().unwrap().meters() - 0.1524).abs() < 1e-12);
    assert_eq!(context.get::<legacy::media::MediaView>(printer).await.unwrap().width().unwrap(), 101.6);
    assert_eq!(context.get::<ScopeView>(child).await.unwrap().title().unwrap(), "Packing");
    assert_eq!(context.get::<ScopeMemberView>(printer).await.unwrap().scope().unwrap().id(), child);
    assert_eq!(context.get::<PrincipalView>(person).await.unwrap().display_name().unwrap(), "Alice");
    let closed = context.get::<ClosedView>(printer).await.unwrap();
    assert_eq!(closed.closed().unwrap(), old_closed.closed);
    assert_eq!(closed.by().unwrap().unwrap().id(), person);
    let edges = context.fetch::<DynEdgeView>("true").await.unwrap();
    assert_eq!((edges[0].from().unwrap(), edges[0].to().unwrap()), (child, parent));
    let after = node.storage.dump_entity_events(printer).await.unwrap();
    assert!(history.iter().all(|old| after.iter().any(|event| event.payload.id() == old.payload.id())));
    assert_eq!(upgrade(&context).await.unwrap(), Report::default());
    assert_eq!(node.storage.dump_entity_events(printer).await.unwrap().len(), after.len());

    // A later user edit is never overwritten by the next startup's historical reader.
    let transaction = context.begin();
    transaction.get::<Media>(&printer).await.unwrap().width().unwrap().set(&Distance::from_meters(0.08).unwrap()).unwrap();
    transaction.commit().await.unwrap();
    assert_eq!(upgrade(&context).await.unwrap(), Report::default());
    assert_eq!(context.get::<MediaView>(printer).await.unwrap().width().unwrap().meters(), 0.08);
}

#[tokio::test]
async fn invalid_old_stock_is_reported_without_discarding_the_record() {
    let node = Node::new_durable(Arc::new(SqliteStorageEngine::open_in_memory().await.unwrap()), PermissiveAgent::new());
    node.system.create().await.unwrap();
    node.wait_ready().await.unwrap();
    let context = node.context_async(DEFAULT_CONTEXT).await.unwrap();
    let transaction = context.begin();
    let id = transaction.create(&legacy::media::Media { name: "Invalid stock".into(), width: 0.0, height: None }).await.unwrap().id();
    transaction.commit().await.unwrap();
    assert_eq!(upgrade(&context).await.unwrap().invalid_media, vec![id]);
    assert_eq!(context.get::<legacy::media::MediaView>(id).await.unwrap().width().unwrap(), 0.0);
    assert!(matches!(context.get::<MediaView>(id).await, Err(RetrievalError::MissingComponent { .. })));
}
