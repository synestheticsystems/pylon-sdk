//! The routes of scopes: what a credential reaches, and the making of scopes and sub-scopes.

use std::sync::Arc;

use ankurah::{Context, EntityId};
use axum::{
    extract::{Path, State},
    Json,
};
use koinon_pylon_model::registry::ScopeMember;
use koinon_pylon_protocol::rest::{ApiErrorCode, ListedScope, ListedSubScope, NewScope, ScopeListing};

use super::{
    credential::Credential,
    failure::{ApiFailure, Body},
    Api,
};
use crate::registry::{
    listing::listing,
    scopes::{self, Reached},
};

/// `GET` the scopes: every scope a person is a member of, or a key's scope.
pub(super) async fn list(State(api): State<Arc<Api>>, credential: Credential) -> Result<Json<ScopeListing>, ApiFailure> {
    let placements = credential.placements(&api.context).await.map_err(ApiFailure::internal)?;
    Ok(Json(listing(&api.context, &placements, &api.connected, &api.registry).await.map_err(ApiFailure::internal)?))
}

/// `POST` a scope: made with the person who asks as its member as a whole.
pub(super) async fn make(
    State(api): State<Arc<Api>>,
    credential: Credential,
    Body(new): Body<NewScope>,
) -> Result<Json<ListedScope>, ApiFailure> {
    let scope = scopes::make_scope(&api.context, &new.name, credential.person()?).await.map_err(ApiFailure::internal)?;
    Ok(Json(ListedScope { id: scope.id.to_base64(), name: scope.name, whole_scope: true, sub_scopes: Vec::new(), stations: Vec::new() }))
}

/// `POST` a sub-scope of a scope, by a person who is a member of the scope as a whole.
pub(super) async fn make_sub_scope(
    State(api): State<Arc<Api>>,
    Path(scope): Path<String>,
    credential: Credential,
    Body(new): Body<NewScope>,
) -> Result<Json<ListedSubScope>, ApiFailure> {
    let person = credential.person()?;
    let reached = reached_scope(&api.context, person, &scope).await?;
    if !reached.whole {
        return Err(ApiFailure::new(ApiErrorCode::NotAuthorized, "Only a member of the whole scope may make a sub-scope of it."));
    }
    let sub_scope = scopes::make_sub_scope(&api.context, reached.scope.id, &new.name, person).await.map_err(ApiFailure::internal)?;
    Ok(Json(ListedSubScope { id: sub_scope.id.to_base64(), name: sub_scope.name }))
}

/// What `person` reaches of the scope a path names. A scope the person reaches nothing of is
/// refused as one the server does not hold, so that a refusal says nothing of others' scopes.
pub(super) async fn reached_scope(context: &Context, person: EntityId, scope: &str) -> Result<Reached, ApiFailure> {
    let not_found = || ApiFailure::new(ApiErrorCode::NotFound, "No scope you are a member of has this id.");
    let scope = EntityId::from_base64(scope).map_err(|_| not_found())?;
    let memberships: Vec<ScopeMember> = scopes::memberships(context, person).await.map_err(ApiFailure::internal)?;
    scopes::reached(context, &memberships)
        .await
        .map_err(ApiFailure::internal)?
        .into_iter()
        .find(|reached| reached.scope.id == scope)
        .ok_or_else(not_found)
}
