//! Scope reach follows the shared `subscope_of` edges. A membership in a scope reaches
//! its descendants; a device host and a caller meet when either one's scope contains the other.

use std::collections::{BTreeMap, BTreeSet};

use ankurah::{Context, EntityId, View};
use ankurah_commons::{
    graph::{DynEdgeView, EDGE_KINDS},
    scopes::ScopeView,
};
use koinon_pylon_model::registry::ScopeMember;

use crate::records::{is_closed, StoreError};

pub(crate) fn subscope_kind() -> EntityId {
    EDGE_KINDS
        .iter()
        .find(|kind| kind.name == "subscope_of")
        .expect("Commons supplies the subscope_of edge kind")
        .id
        .parse()
        .expect("minted edge kind ID")
}

/// One consistent view of the scope graph for a request. Closed scopes and edges confer no reach.
#[derive(Default)]
pub(crate) struct ScopeGraph {
    pub names: BTreeMap<EntityId, String>,
    parents: BTreeMap<EntityId, BTreeSet<EntityId>>,
}

impl ScopeGraph {
    pub async fn load(context: &Context) -> Result<Self, StoreError> {
        let scopes: Vec<ScopeView> = context.fetch("true").await?;
        let mut graph = Self::default();
        for scope in scopes {
            if !is_closed(scope.entity())? {
                graph.names.insert(scope.id(), scope.title()?);
            }
        }
        let kind = subscope_kind();
        let edges: Vec<DynEdgeView> = context.fetch("true").await?;
        for edge in edges {
            if edge.kind()?.id() != kind || is_closed(edge.entity())? {
                continue;
            }
            let (child, parent) = (edge.from()?, edge.to()?);
            if graph.names.contains_key(&child) && graph.names.contains_key(&parent) {
                graph.parents.entry(child).or_default().insert(parent);
            }
        }
        Ok(graph)
    }

    pub fn ancestors(&self, scope: EntityId) -> BTreeSet<EntityId> {
        if !self.names.contains_key(&scope) {
            return BTreeSet::new();
        }
        let mut found = BTreeSet::new();
        let mut pending = vec![scope];
        while let Some(next) = pending.pop() {
            if found.insert(next) {
                if let Some(parents) = self.parents.get(&next) {
                    pending.extend(parents);
                }
            }
        }
        found
    }

    pub fn roots(&self, scope: EntityId) -> Vec<EntityId> {
        self.ancestors(scope).into_iter().filter(|id| self.parents.get(id).is_none_or(BTreeSet::is_empty)).collect()
    }

    pub fn contains(&self, parent: EntityId, child: EntityId) -> bool {
        self.ancestors(child).contains(&parent)
    }

    pub fn reaches(&self, holder: &ScopeMember, record: &ScopeMember) -> bool {
        self.contains(holder.scope.id(), record.scope.id())
    }

    pub fn serves(&self, station: &ScopeMember, holder: &ScopeMember) -> bool {
        self.reaches(holder, station) || self.reaches(station, holder)
    }

    /// Prefer the broadest matching membership; break incomparable ties by ID so a caller's
    /// job identity does not depend on query ordering.
    pub fn serving<'a>(&self, holders: &'a [ScopeMember], station: &ScopeMember) -> Option<&'a ScopeMember> {
        let mut served: Vec<_> = holders.iter().filter(|holder| self.serves(station, holder)).collect();
        served.sort_by_key(|holder| holder.scope.id());
        served.iter().copied().find(|candidate| {
            !served.iter().any(|other| other.scope != candidate.scope && self.reaches(other, candidate) && !self.reaches(candidate, other))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ankurah::property::Ref;

    fn id(value: u8) -> EntityId {
        EntityId::from_bytes([value; 32])
    }
    fn member(value: u8) -> ScopeMember {
        ScopeMember { scope: Ref::new(id(value)) }
    }
    fn graph() -> ScopeGraph {
        ScopeGraph {
            names: (1..=5).map(|value| (id(value), value.to_string())).collect(),
            parents: [(id(2), [id(1)].into()), (id(3), [id(1)].into()), (id(4), [id(2), id(5)].into())].into(),
        }
    }

    #[test]
    fn a_scope_can_belong_to_two_parents_without_reaching_its_siblings() {
        let graph = graph();
        assert!(graph.reaches(&member(1), &member(4)));
        assert!(graph.reaches(&member(5), &member(4)));
        assert!(!graph.reaches(&member(2), &member(3)));
        assert!(!graph.reaches(&member(4), &member(1)));
        assert_eq!(graph.roots(id(4)), [id(1), id(5)]);
        assert!(graph.serves(&member(1), &member(4)));
        assert!(graph.serves(&member(4), &member(1)));
    }

    #[test]
    fn cycles_are_bounded_and_unknown_scopes_confer_no_reach() {
        let mut graph = graph();
        graph.parents.insert(id(1), [id(4)].into());
        assert!(graph.contains(id(2), id(1)));
        assert!(!graph.contains(id(9), id(9)));
        let holders = [member(4), member(5)];
        assert_eq!(graph.serving(&holders, &member(4)).unwrap().scope, member(5).scope);
    }
}
