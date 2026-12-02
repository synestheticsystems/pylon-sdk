//! The routes of API keys: listing a scope's keys, issuing one, and revoking one, each by a
//! person, who may act only on keys placed where they are a member.

use std::sync::Arc;

use ankurah::{property::Ref, EntityId};
use axum::{
    extract::{Path, State},
    Json,
};
use koinon_pylon_model::registry::ScopeMember;
use koinon_pylon_protocol::{
    rest::{ApiErrorCode, IssuedKey, KeyListing, ListedKey, NewKey},
    Acknowledged,
};

use super::{
    credential::Credential,
    failure::{ApiFailure, Body},
    scopes::reached_scope,
    Api,
};
use crate::{
    reach::ScopeGraph,
    registry::{keys, scopes},
};

/// `GET` a scope's keys that are not revoked, placed where the person is a member.
pub(super) async fn list(
    State(api): State<Arc<Api>>,
    Path(scope): Path<String>,
    credential: Credential,
) -> Result<Json<KeyListing>, ApiFailure> {
    let reached = reached_scope(&api.context, credential.person()?, &scope).await?;
    let keys = keys::of_scope(&api.context, reached.scope.id).await.map_err(ApiFailure::internal)?;
    let keys = keys.into_iter().filter(|key| reached.holds(&key.placement)).map(|key| listed(key, reached.scope.id)).collect();
    Ok(Json(KeyListing { keys }))
}

/// `POST` a new key for the scope, placed in the whole scope or one of its sub-scopes. A person
/// places a key only where they are a member: in the whole scope only as a member of the whole.
pub(super) async fn issue(
    State(api): State<Arc<Api>>,
    Path(scope): Path<String>,
    credential: Credential,
    Body(new): Body<NewKey>,
) -> Result<Json<IssuedKey>, ApiFailure> {
    let person = credential.person()?;
    let reached = reached_scope(&api.context, person, &scope).await?;
    let sub_scope = match new.sub_scope.as_deref() {
        None => None,
        Some(sub_scope) => {
            let of_scope = scopes::sub_scopes(&api.context, reached.scope.id).await.map_err(ApiFailure::internal)?;
            let id = EntityId::from_base64(sub_scope).ok().filter(|id| of_scope.iter().any(|candidate| candidate.id == *id));
            Some(id.ok_or_else(|| ApiFailure::new(ApiErrorCode::NotFound, "The scope has no sub-scope with this id."))?)
        }
    };
    let placement = ScopeMember { scope: sub_scope.map(Ref::new).unwrap_or(Ref::new(reached.scope.id)) };
    if !reached.holds(&placement) {
        return Err(ApiFailure::new(ApiErrorCode::NotAuthorized, "You may place a key only where you are a member."));
    }
    let (key, secret) =
        keys::issue_for(&api.context, &new.name, placement, person, Some(api.registry.principal)).await.map_err(ApiFailure::internal)?;
    Ok(Json(IssuedKey { key: listed(key, reached.scope.id), secret }))
}

/// `DELETE` a key: revoked, by a person who reaches where it is placed. A key revoked already is
/// answered the same, so that a repeat after a lost answer finishes the revocation.
pub(super) async fn revoke(
    State(api): State<Arc<Api>>,
    Path(key): Path<String>,
    credential: Credential,
) -> Result<Json<Acknowledged>, ApiFailure> {
    let person = credential.person()?;
    let not_found = || ApiFailure::new(ApiErrorCode::NotFound, "No key you reach has this id.");
    let id = EntityId::from_base64(&key).map_err(|_| not_found())?;
    let (key, revoked) = keys::key(&api.context, id).await.map_err(ApiFailure::internal)?.ok_or_else(not_found)?;
    let memberships = scopes::memberships(&api.context, person).await.map_err(ApiFailure::internal)?;
    let graph = ScopeGraph::load(&api.context).await.map_err(ApiFailure::internal)?;
    if !memberships.iter().any(|membership| graph.reaches(membership, &key.placement)) {
        return Err(not_found());
    }
    if !revoked {
        keys::revoke(&api.context, id, person).await.map_err(ApiFailure::internal)?;
    }
    Ok(Json(Acknowledged {}))
}

fn listed(key: keys::Key, root: EntityId) -> ListedKey {
    ListedKey {
        id: key.id.to_base64(),
        name: key.name,
        sub_scope: (key.placement.scope.id() != root).then(|| key.placement.scope.id().to_base64()),
    }
}
