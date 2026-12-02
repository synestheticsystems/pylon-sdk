//! The routes by which callers and people print and weigh on the devices they reach.

use std::sync::Arc;

use axum::{extract::State, Json};
use koinon_pylon_protocol::{
    rest::{PrintRequest, WeighRequest},
    JobReport, Weight,
};

use super::{
    credential::Credential,
    failure::{ApiFailure, Body},
    Api,
};

/// `POST` a print: answered with the job's report.
pub(super) async fn print(
    State(api): State<Arc<Api>>,
    credential: Credential,
    Body(request): Body<PrintRequest>,
) -> Result<Json<JobReport>, ApiFailure> {
    let acting = credential.acting(&api.context, api.registry.principal).await.map_err(ApiFailure::internal)?;
    debug_assert_eq!(acting.application, api.registry.principal);
    let placements = acting.placements;
    Ok(Json(api.dispatch.print(&placements, request).await?))
}

/// `POST` a weigh: answered with the scale's reading.
pub(super) async fn weigh(
    State(api): State<Arc<Api>>,
    credential: Credential,
    Body(request): Body<WeighRequest>,
) -> Result<Json<Weight>, ApiFailure> {
    let acting = credential.acting(&api.context, api.registry.principal).await.map_err(ApiFailure::internal)?;
    debug_assert_eq!(acting.application, api.registry.principal);
    let placements = acting.placements;
    Ok(Json(api.dispatch.weigh(&placements, request).await?))
}
