//! This registry's own application principal and its signed discovery statement.

use crate::records::{component, is_closed, stage, StoreError};
use ankurah::{Context, EntityId, Model, Mutable, View};
use ankurah_commons::{
    identity::{KeyOwnership, KeyOwnershipView, Principal, PrincipalKind, PrincipalView},
    property::Identity,
};
use iroh::SecretKey;
use koinon_commons::authority::{ForApplication, ForApplicationView};
use koinon_pylon_model::{
    access::{ApiKey, ApiKeyView},
    jobs::{DeviceTask, DeviceTaskView},
    migration::{LegacyNodeGrant, LegacyNodeGrantView},
};
use koinon_pylon_protocol::{
    authority::ApplicationKey,
    rest::{HostedApplication, SignedStatement},
    Name,
};

pub(crate) struct RegistryIdentity {
    pub principal: EntityId,
    pub name: String,
    pub key: SecretKey,
    pub statement: SignedStatement,
}

impl RegistryIdentity {
    pub async fn load(context: &Context, key: SecretKey, name: &str, address: &str) -> anyhow::Result<Self> {
        let identity = Identity::Ed25519(*key.public().as_bytes());
        let existing: Vec<(PrincipalView, KeyOwnershipView)> = context.fetch("kind = 'application'").await?;
        let mut matching = Vec::new();
        for (principal, ownership) in existing {
            if ownership.key()? == identity && !is_closed(principal.entity())? {
                matching.push(principal.id());
            }
        }
        anyhow::ensure!(matching.len() <= 1, "multiple registry principals use this configured key");
        let principal = match matching.first() {
            Some(id) => *id,
            None => {
                let transaction = context.begin();
                let created = transaction
                    .create(&Principal { kind: PrincipalKind::Application, handle: address.into(), display_name: name.into() })
                    .await?;
                stage(context, created.entity(), &KeyOwnership { key: identity }).await?;
                let id = created.id();
                transaction.commit().await?;
                id
            }
        };
        bind_to_first_application(context, principal).await?;
        let application = HostedApplication {
            application: principal,
            name: Name::new(name)?,
            key: ApplicationKey::new(key.public()),
            address: address.into(),
        };
        let statement = application.endorse(principal, &key)?;
        Ok(Self { principal, name: name.into(), key, statement })
    }
}

/// Attribute the old single-application records once. An existing application association is
/// preserved; an empty key/job namespace can never silently move to a different product.
pub(crate) async fn bind_to_first_application(context: &Context, application: EntityId) -> Result<(), StoreError> {
    async fn attach<M: Model>(context: &Context, ids: Vec<EntityId>, application: EntityId) -> Result<(), StoreError> {
        for id in ids {
            let transaction = context.begin();
            let record = transaction.get::<M>(&id).await?;
            stage(context, record.entity(), &ForApplication { application: application.into() }).await?;
            transaction.commit().await?;
        }
        Ok(())
    }
    fn missing<V: View>(rows: Vec<V>) -> Result<Vec<EntityId>, StoreError> {
        let mut ids = Vec::new();
        for row in rows {
            if component::<ForApplicationView>(row.entity())?.is_none() {
                ids.push(row.entity().id());
            }
        }
        Ok(ids)
    }
    attach::<ApiKey>(context, missing(context.fetch::<ApiKeyView>("true").await?)?, application).await?;
    attach::<DeviceTask>(context, missing(context.fetch::<DeviceTaskView>("true").await?)?, application).await?;
    attach::<LegacyNodeGrant>(context, missing(context.fetch::<LegacyNodeGrantView>("true").await?)?, application).await?;
    Ok(())
}
