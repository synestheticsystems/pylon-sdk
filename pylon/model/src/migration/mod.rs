//! Upgrade historical Pylon records without changing their entity IDs or deleting history.
//! New components are attached once; subsequent starts preserve edits made with the new schema.

mod legacy;
mod projection;

/// The historical registration component, solely for released v1 clients.
pub use legacy::node_grant::{NodeGrant as LegacyNodeGrant, NodeGrantView as LegacyNodeGrantView};
/// Historical v1 printer/lifecycle definitions for authenticated legacy event validation.
pub use legacy::{closed::Closed as LegacyClosed, media::Media as LegacyMedia};

use ankurah::{error::RetrievalError, property::Ref, Context, EntityId, Model, Mutable};
use ankurah_commons::{
    graph::{DynEdge, DynEdgeView},
    identity::{IdentityBinding, Principal, PrincipalKind},
    property::measure::Distance,
    records::{Closed, Created},
    scopes::{Scope, ScopeMember},
};
use anyhow::{bail, Context as _};
use koinon_commons::{devices::Media, registry::StationAssignment};

use crate::catalog::MediaChoice;

/// The kinds of records upgraded on this run. Zero on a store already upgraded.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub identities: usize,
    pub lifecycle: usize,
    pub scopes: usize,
    pub relationships: usize,
    pub assignments: usize,
    pub media: usize,
    pub invalid_media: Vec<EntityId>,
}

/// Runs with the caller's local administrative context before serving requests.
/// Each record commits atomically, and every step may safely be repeated after interruption.
/// Invalid historical stock is retained and reported without preventing other records from upgrading.
pub async fn upgrade(context: &Context) -> anyhow::Result<Report> {
    upgrade_inner(context, false).await
}

/// Registry copies carry local provenance; station exports must never carry it.
pub async fn upgrade_registry(context: &Context) -> anyhow::Result<Report> {
    upgrade_inner(context, true).await
}

async fn upgrade_inner(context: &Context, registry: bool) -> anyhow::Result<Report> {
    let mut report = Report::default();
    for old in context.fetch::<legacy::principal::PrincipalView>("true").await? {
        let kind = match old.kind()?.as_str() {
            "human" => PrincipalKind::Human,
            "agent" => PrincipalKind::Agent,
            "application" => PrincipalKind::Application,
            other => bail!("principal {} has an unknown historical kind {other:?}", old.id()),
        };
        report.identities += attach::<legacy::principal::Principal, _>(
            context,
            old.id(),
            &Principal { kind, handle: old.handle()?, display_name: old.display_name()? },
        )
        .await? as usize;
    }
    for old in context.fetch::<legacy::identity_binding::IdentityBindingView>("true").await? {
        report.identities += attach::<legacy::identity_binding::IdentityBinding, _>(
            context,
            old.id(),
            &IdentityBinding { principal: Ref::new(old.principal()?.id()), subject: old.subject()? },
        )
        .await? as usize;
    }
    for old in context.fetch::<legacy::created::CreatedView>("true").await? {
        report.lifecycle +=
            attach::<legacy::created::Created, _>(context, old.id(), &Created { created: old.created()?, by: Ref::new(old.by()?.id()) })
                .await? as usize;
    }
    for old in context.fetch::<legacy::closed::ClosedView>("true").await? {
        if registry {
            report.lifecycle += projection::closed(context, old.id()).await? as usize;
            continue;
        }
        report.lifecycle += attach::<legacy::closed::Closed, _>(
            context,
            old.id(),
            &Closed { closed: old.closed()?, by: old.by()?.map(|by| Ref::new(by.id())), outcome: old.outcome()?, reason: old.reason()? },
        )
        .await? as usize;
    }
    let scopes = context.fetch::<legacy::scope::ScopeView>("true").await?;
    for old in &scopes {
        report.scopes += attach::<legacy::scope::Scope, _>(context, old.id(), &Scope { title: old.name()? }).await? as usize;
    }
    let subscope = EntityId::from_base64("r2kgy3aQrDNO1eu0dM2Y7lTJs8GeQ3kQkCuxar0rZmE")?;
    let mut relationships = std::collections::BTreeSet::new();
    for edge in context.fetch::<DynEdgeView>("true").await? {
        if edge.kind()?.id() == subscope {
            relationships.insert((edge.from()?, edge.to()?));
        }
    }
    for old in &scopes {
        if let Some(parent) = old.parent()? {
            let pair = (old.id(), parent.id());
            if !relationships.contains(&pair) {
                let transaction = context.begin();
                transaction.create(&DynEdge { from: pair.0, to: pair.1, kind: Ref::new(subscope) }).await?;
                transaction.commit().await?;
                relationships.insert(pair);
                report.relationships += 1;
            }
        }
    }
    for old in context.fetch::<legacy::placement::PlacementView>("true").await? {
        report.assignments += attach::<legacy::placement::Placement, _>(
            context,
            old.id(),
            &ScopeMember { scope: Ref::new(old.sub_scope()?.unwrap_or(old.scope()?).id()) },
        )
        .await? as usize;
    }
    for old in context.fetch::<legacy::station_assignment::ScopeAssignmentView>("true").await? {
        report.assignments +=
            attach::<legacy::station_assignment::ScopeAssignment, _>(context, old.id(), &StationAssignment { station: old.station()? })
                .await? as usize;
    }
    for old in context.fetch::<legacy::media::MediaView>("true").await? {
        let converted = old
            .width()
            .ok()
            .and_then(|width| millimeters(width).ok())
            .zip(old.height().ok().and_then(|height| height.map(millimeters).transpose().ok()));
        let Some((width, height)) = converted else {
            report.invalid_media.push(old.id());
            continue;
        };
        let Ok(name) = old.name() else {
            report.invalid_media.push(old.id());
            continue;
        };
        if registry {
            report.media += projection::media(context, old.id()).await? as usize;
        } else {
            report.media += attach::<LegacyMedia, _>(context, old.id(), &Media { name, width, height }).await? as usize;
        }
    }
    for old in context.fetch::<legacy::media_choice::MediaChoiceView>("true").await? {
        let converted = old
            .width()
            .ok()
            .and_then(|width| millimeters(width).ok())
            .zip(old.height().ok().and_then(|height| height.map(millimeters).transpose().ok()));
        let Some((width, height)) = converted else {
            report.invalid_media.push(old.id());
            continue;
        };
        let Ok(name) = old.name() else {
            report.invalid_media.push(old.id());
            continue;
        };
        report.media +=
            attach::<legacy::media_choice::MediaChoice, _>(context, old.id(), &MediaChoice { name, width, height }).await? as usize;
    }
    Ok(report)
}

fn millimeters(value: f64) -> anyhow::Result<Distance> {
    if value <= 0.0 {
        bail!("historical media has a nonpositive side: {value} mm");
    }
    Distance::from_meters(value / 1000.0).context("historical media has an invalid side")
}

async fn attach<Old: Model, New: Model>(context: &Context, id: EntityId, component: &New) -> anyhow::Result<bool> {
    match context.get::<New::View>(id).await {
        Ok(_) => return Ok(false),
        Err(RetrievalError::MissingComponent { .. }) => {}
        Err(error) => return Err(error.into()),
    }
    let model = context.resolve_model_id::<New>().await?;
    let transaction = context.begin();
    let old = transaction.get::<Old>(&id).await?;
    component.initialize_new_entity(old.entity(), model, old.entity().system_epoch())?;
    transaction.commit().await?;
    Ok(true)
}

#[cfg(test)]
mod tests;

/// Retry a registry's local projection after import or replay. Its source checkpoint is
/// atomic with converted fields, and later current-format edits permanently take precedence.
pub async fn refresh_legacy_media(context: &Context, id: EntityId) -> anyhow::Result<()> {
    projection::media(context, id).await.map(|_| ())
}
pub async fn refresh_legacy_closed(context: &Context, id: EntityId) -> anyhow::Result<()> {
    projection::closed(context, id).await.map(|_| ())
}
