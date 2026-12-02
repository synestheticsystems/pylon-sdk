//! Scope records and their graph membership, projected into the existing scope picker.

use crate::{
    reach::{subscope_kind, ScopeGraph},
    records::{get, is_closed, now, query, stage, StoreError},
};
use ankurah::{model::Mutable, property::Ref, transaction::Transaction, Context, EntityId, View};
use ankurah_commons::{graph::DynEdge, records::Created};
use koinon_pylon_model::{
    access::{Membership, MembershipView},
    registry::{Scope, ScopeMember, ScopeMemberView, ScopeView},
};
use koinon_pylon_protocol::Name;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NamedScope {
    pub id: EntityId,
    pub name: String,
}

/// A root and its reachable descendants for the scope picker. Storage has only ordinary
/// scopes and graph edges; a scope with two parents can appear under either root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reached {
    pub scope: NamedScope,
    pub whole: bool,
    pub sub_scopes: Vec<NamedScope>,
}

impl Reached {
    pub fn holds(&self, member: &ScopeMember) -> bool {
        (self.whole && member.scope.id() == self.scope.id) || self.sub_scopes.iter().any(|scope| scope.id == member.scope.id())
    }
    pub fn is_served_by(&self, station: &ScopeMember, graph: &ScopeGraph) -> bool {
        graph.contains(self.scope.id, station.scope.id())
            && (self.whole || self.sub_scopes.iter().any(|scope| graph.serves(station, &ScopeMember { scope: scope.id.into() })))
    }
}

pub(crate) async fn memberships(context: &Context, person: EntityId) -> Result<Vec<ScopeMember>, StoreError> {
    let found: Vec<(MembershipView, ScopeMemberView)> = context.fetch(query("principal = ?", [person.into()])?).await?;
    let mut memberships = Vec::new();
    for (membership, scope) in found {
        if !is_closed(membership.entity())? {
            memberships.push(scope.to_model()?);
        }
    }
    Ok(memberships)
}

pub(crate) async fn reached(context: &Context, memberships: &[ScopeMember]) -> Result<Vec<Reached>, StoreError> {
    let graph = ScopeGraph::load(context).await?;
    let mut reached = BTreeMap::new();
    for membership in memberships {
        let member = membership.scope.id();
        for root in graph.roots(member) {
            let entry = reached.entry(root).or_insert_with(|| Reached {
                scope: NamedScope { id: root, name: graph.names[&root].clone() },
                whole: false,
                sub_scopes: Vec::new(),
            });
            entry.whole |= root == member;
            for (&child, name) in &graph.names {
                if child != root
                    && graph.contains(member, child)
                    && graph.contains(root, child)
                    && !entry.sub_scopes.iter().any(|scope| scope.id == child)
                {
                    entry.sub_scopes.push(NamedScope { id: child, name: name.clone() });
                }
            }
        }
    }
    let mut reached: Vec<_> = reached.into_values().collect();
    for scope in &mut reached {
        scope.sub_scopes.sort_by(|one, other| one.name.cmp(&other.name).then(one.id.cmp(&other.id)));
    }
    reached.sort_by(|one, other| one.scope.name.cmp(&other.scope.name).then(one.scope.id.cmp(&other.scope.id)));
    Ok(reached)
}

pub(crate) async fn scope(context: &Context, id: EntityId) -> Result<Option<NamedScope>, StoreError> {
    match get::<ScopeView>(context, id).await? {
        Some(scope) if !is_closed(scope.entity())? => Ok(Some(NamedScope { id, name: scope.title()? })),
        _ => Ok(None),
    }
}

pub(crate) async fn sub_scopes(context: &Context, scope: EntityId) -> Result<Vec<NamedScope>, StoreError> {
    let graph = ScopeGraph::load(context).await?;
    let mut scopes: Vec<_> = graph
        .names
        .iter()
        .filter(|(id, _)| **id != scope && graph.contains(scope, **id))
        .map(|(&id, name)| NamedScope { id, name: name.clone() })
        .collect();
    scopes.sort_by(|one, other| one.name.cmp(&other.name).then(one.id.cmp(&other.id)));
    Ok(scopes)
}

pub(crate) async fn make_scope(context: &Context, name: &Name, person: EntityId) -> Result<NamedScope, StoreError> {
    let transaction = context.begin();
    let scope = make_scope_in(context, &transaction, name, person).await?;
    transaction.commit().await?;
    Ok(scope)
}

pub(super) async fn make_scope_in(
    context: &Context,
    transaction: &Transaction,
    name: &Name,
    person: EntityId,
) -> Result<NamedScope, StoreError> {
    let created = Created { created: now(), by: Ref::new(person) };
    let scope = transaction.create(&Scope { title: name.to_string() }).await?;
    stage(context, scope.entity(), &created).await?;
    let id = scope.id();
    let membership = transaction.create(&Membership { principal: Ref::new(person) }).await?;
    stage(context, membership.entity(), &ScopeMember { scope: Ref::new(id) }).await?;
    stage(context, membership.entity(), &created).await?;
    Ok(NamedScope { id, name: name.to_string() })
}

pub(crate) async fn make_sub_scope(context: &Context, parent: EntityId, name: &Name, person: EntityId) -> Result<NamedScope, StoreError> {
    let transaction = context.begin();
    let scope = transaction.create(&Scope { title: name.to_string() }).await?;
    stage(context, scope.entity(), &Created { created: now(), by: Ref::new(person) }).await?;
    let id = scope.id();
    transaction.create(&DynEdge { from: id, to: parent, kind: Ref::new(subscope_kind()) }).await?;
    transaction.commit().await?;
    Ok(NamedScope { id, name: name.to_string() })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A person, by an id the store need not hold: memberships name a principal by reference.
    pub(crate) fn person(byte: u8) -> EntityId {
        EntityId::from_bytes([byte; 32])
    }

    pub(crate) fn name(text: &str) -> Name {
        Name::new(text).unwrap()
    }

    /// Makes `person` a member of `placement`, as an administrator would.
    pub(crate) async fn admit(context: &Context, person: EntityId, placement: ScopeMember) {
        let transaction = context.begin();
        let membership = transaction.create(&Membership { principal: Ref::new(person) }).await.unwrap();
        stage(context, membership.entity(), &placement).await.unwrap();
        transaction.commit().await.unwrap();
    }

    #[tokio::test]
    async fn the_maker_of_a_scope_is_its_member_as_a_whole_and_reaches_its_sub_scopes() {
        let (_node, context) = crate::node::tests::opened().await;
        let acme = make_scope(&context, &name("Acme"), person(1)).await.unwrap();
        let east = make_sub_scope(&context, acme.id, &name("East"), person(1)).await.unwrap();
        let west = make_sub_scope(&context, acme.id, &name("West"), person(1)).await.unwrap();

        let placements = memberships(&context, person(1)).await.unwrap();

        assert_eq!(placements.len(), 1);
        assert_eq!(reached(&context, &placements).await.unwrap(), [Reached { scope: acme, whole: true, sub_scopes: vec![east, west] }]);
        assert!(memberships(&context, person(2)).await.unwrap().is_empty(), "and no one else is a member");
    }

    #[tokio::test]
    async fn a_member_of_a_sub_scope_alone_reaches_that_sub_scope_and_not_the_whole() {
        let (_node, context) = crate::node::tests::opened().await;
        let acme = make_scope(&context, &name("Acme"), person(1)).await.unwrap();
        let east = make_sub_scope(&context, acme.id, &name("East"), person(1)).await.unwrap();
        make_sub_scope(&context, acme.id, &name("West"), person(1)).await.unwrap();
        admit(&context, person(2), ScopeMember { scope: Ref::new(east.id) }).await;

        let reached = reached(&context, &memberships(&context, person(2)).await.unwrap()).await.unwrap();

        assert_eq!(reached, [Reached { scope: acme.clone(), whole: false, sub_scopes: vec![east.clone()] }]);
        assert!(reached[0].holds(&ScopeMember { scope: Ref::new(east.id) }));
        assert!(!reached[0].holds(&ScopeMember { scope: Ref::new(acme.id) }));
    }

    #[tokio::test]
    async fn a_member_of_a_sub_scope_alone_is_served_by_the_stations_of_that_sub_scope_and_of_the_whole() {
        let (_node, context) = crate::node::tests::opened().await;
        let acme = make_scope(&context, &name("Acme"), person(1)).await.unwrap();
        let east = make_sub_scope(&context, acme.id, &name("East"), person(1)).await.unwrap();
        let west = make_sub_scope(&context, acme.id, &name("West"), person(1)).await.unwrap();
        let globex = make_scope(&context, &name("Globex"), person(1)).await.unwrap();
        admit(&context, person(2), ScopeMember { scope: Ref::new(east.id) }).await;

        let reached = reached(&context, &memberships(&context, person(2)).await.unwrap()).await.unwrap();
        let graph = ScopeGraph::load(&context).await.unwrap();

        let placed =
            |scope: EntityId, sub_scope: Option<EntityId>| ScopeMember { scope: sub_scope.map(Ref::new).unwrap_or(Ref::new(scope)) };
        assert!(reached[0].is_served_by(&placed(acme.id, Some(east.id)), &graph));
        assert!(reached[0].is_served_by(&placed(acme.id, None), &graph), "a station of the whole scope serves each sub-scope");
        assert!(!reached[0].is_served_by(&placed(acme.id, Some(west.id)), &graph));
        assert!(!reached[0].is_served_by(&placed(globex.id, None), &graph));
    }

    #[tokio::test]
    async fn every_scope_is_a_scope_including_one_with_a_parent() {
        let (_node, context) = crate::node::tests::opened().await;
        let acme = make_scope(&context, &name("Acme"), person(1)).await.unwrap();
        let east = make_sub_scope(&context, acme.id, &name("East"), person(1)).await.unwrap();

        assert_eq!(scope(&context, acme.id).await.unwrap(), Some(acme));
        assert_eq!(scope(&context, east.id).await.unwrap(), Some(east));
        assert_eq!(scope(&context, person(9)).await.unwrap(), None, "nor is an id the server does not hold");
    }
    #[tokio::test]
    async fn a_deep_membership_is_served_by_an_intermediate_ancestor() {
        let (_node, context) = crate::node::tests::opened().await;
        let root = make_scope(&context, &name("Company"), person(1)).await.unwrap();
        let site = make_sub_scope(&context, root.id, &name("Site"), person(1)).await.unwrap();
        let room = make_sub_scope(&context, site.id, &name("Room"), person(1)).await.unwrap();
        let membership = ScopeMember { scope: room.id.into() };
        let reached = reached(&context, &[membership]).await.unwrap();
        let graph = ScopeGraph::load(&context).await.unwrap();
        assert!(reached[0].is_served_by(&ScopeMember { scope: site.id.into() }, &graph));
    }
}
