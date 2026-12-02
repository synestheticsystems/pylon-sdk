//! API keys, by which callers print and weigh: issued by a person for a placement, listed
//! without their secrets, revoked, and checked when a caller presents one's secret.
//!
//! A key's secret is `pylon_key_`, the id of the key's record, a full stop, and 32 random
//! bytes in unpadded base64url. The record keeps the SHA-256 of the random part alone, since
//! its id is the hash of what it holds and so cannot hold a hash of itself. The id finds the
//! record; the digest is then compared in constant time, so that how long a check takes says
//! nothing of how much of a secret was right.

use ankurah::{model::Mutable, property::Ref, Context, EntityId, View};
use ankurah_commons::records::{Closed, Created};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use koinon_pylon_model::{
    access::{ApiKey, ApiKeyView},
    registry::{ScopeMember, ScopeMemberView},
};
use koinon_pylon_protocol::Name;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::records::{close, component, get, is_closed, now, sha256_hex, stage, StoreError};

/// What every key's secret begins with, so that the server can tell a key from a session token,
/// and a person a secret for what it is.
pub(crate) const SECRET_PREFIX: &str = "pylon_key_";

/// An API key the server holds.
#[derive(Debug, Clone)]
pub(crate) struct Key {
    pub id: EntityId,
    pub name: String,
    pub placement: ScopeMember,
}

/// Issues a key named `name` for `placement`, issued by `person`, and answers with it and its
/// secret, which the server does not keep.
#[cfg(test)]
pub(crate) async fn issue(context: &Context, name: &Name, placement: ScopeMember, person: EntityId) -> Result<(Key, String), StoreError> {
    issue_for(context, name, placement, person, None).await
}

pub(crate) async fn issue_for(
    context: &Context,
    name: &Name,
    placement: ScopeMember,
    person: EntityId,
    application: Option<EntityId>,
) -> Result<(Key, String), StoreError> {
    let mut random = [0u8; 32];
    getrandom::getrandom(&mut random).map_err(StoreError::Randomness)?;
    let random = URL_SAFE_NO_PAD.encode(random);
    let transaction = context.begin();
    let key = transaction.create(&ApiKey { name: name.to_string(), secret_hash: sha256_hex(random.as_bytes()) }).await?;
    stage(context, key.entity(), &placement).await?;
    stage(context, key.entity(), &Created { created: now(), by: Ref::new(person) }).await?;
    if let Some(application) = application {
        stage(context, key.entity(), &koinon_commons::authority::ForApplication { application: application.into() }).await?;
    }
    let id = key.id();
    transaction.commit().await?;
    let secret = format!("{SECRET_PREFIX}{}.{random}", id.to_base64());
    Ok((Key { id, name: name.to_string(), placement }, secret))
}

/// The keys of the scope `scope` that are not revoked, in the order of their names.
pub(crate) async fn of_scope(context: &Context, scope: EntityId) -> Result<Vec<Key>, StoreError> {
    let graph = crate::reach::ScopeGraph::load(context).await?;
    let found: Vec<(ApiKeyView, ScopeMemberView)> = context.fetch("true").await?;
    let mut keys = Vec::with_capacity(found.len());
    for (key, placement) in found {
        if !is_closed(key.entity())? && graph.contains(scope, placement.scope()?.id()) {
            keys.push(Key { id: key.id(), name: key.name()?, placement: placement.to_model()? });
        }
    }
    keys.sort_by(|one, other| one.name.cmp(&other.name));
    Ok(keys)
}

/// The key `id`, and whether it is revoked, when the server holds it.
pub(crate) async fn key(context: &Context, id: EntityId) -> Result<Option<(Key, bool)>, StoreError> {
    match get::<ApiKeyView>(context, id).await? {
        Some(record) => read(&record),
        None => Ok(None),
    }
}

/// The key a record holds, and whether it is revoked; None for a record placed nowhere.
fn read(record: &ApiKeyView) -> Result<Option<(Key, bool)>, StoreError> {
    let Some(placement) = component::<ScopeMemberView>(record.entity())? else { return Ok(None) };
    let key = Key { id: record.id(), name: record.name()?, placement: placement.to_model()? };
    Ok(Some((key, is_closed(record.entity())?)))
}

/// Revokes the key `id`, by `person`'s word.
pub(crate) async fn revoke(context: &Context, id: EntityId, person: EntityId) -> Result<(), StoreError> {
    let transaction = context.begin();
    let revoked = Closed { closed: Some(now()), by: Some(Ref::new(person)), outcome: Some("revoked".into()), reason: None };
    close::<ApiKey>(context, &transaction, id, &revoked).await?;
    transaction.commit().await?;
    Ok(())
}

/// Why a presented secret could not be checked against its key's record: the server failed at
/// its own part, which a caller hears as such rather than as a secret it got wrong.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SecretCheckError {
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The record keeps a digest the server never writes, which no secret can match.
    #[error("the API key {0}'s record keeps a digest that is not 64 hexadecimal digits")]
    UnreadableDigest(String),
}

/// The key whose secret a caller presents, when the secret is one the server issued and the key
/// is not revoked.
pub(crate) async fn presented(context: &Context, secret: &str) -> Result<Option<Key>, SecretCheckError> {
    let Some((id, random)) = secret.strip_prefix(SECRET_PREFIX).and_then(|rest| rest.split_once('.')) else { return Ok(None) };
    let Ok(id) = EntityId::from_base64(id) else { return Ok(None) };
    let Some(record) = get::<ApiKeyView>(context, id).await.map_err(StoreError::from)? else { return Ok(None) };
    let Some((key, revoked)) = read(&record)? else { return Ok(None) };
    let presented = Sha256::digest(random.as_bytes());
    let kept =
        decode_hex(&record.secret_hash().map_err(StoreError::from)?).ok_or_else(|| SecretCheckError::UnreadableDigest(id.to_base64()))?;
    let matches: bool = presented.as_slice().ct_eq(&kept).into();
    Ok((matches && !revoked).then_some(key))
}

/// The 32 bytes 64 hexadecimal digits write.
fn decode_hex(digits: &str) -> Option<[u8; 32]> {
    if digits.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (byte, pair) in bytes.iter_mut().zip(digits.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::scopes::{
        make_scope, make_sub_scope,
        tests::{name, person},
    };

    fn ids(keys: &[Key]) -> Vec<EntityId> {
        keys.iter().map(|key| key.id).collect()
    }

    #[tokio::test]
    async fn an_issued_secret_presents_its_key_until_the_key_is_revoked() {
        let (_node, context) = crate::node::tests::opened().await;
        let acme = make_scope(&context, &name("Acme"), person(1)).await.unwrap();
        let placement = ScopeMember { scope: Ref::new(acme.id) };
        let (key, secret) = issue(&context, &name("Warehouse system"), placement, person(1)).await.unwrap();
        assert!(secret.starts_with(SECRET_PREFIX));

        let found = presented(&context, &secret).await.unwrap().expect("the secret presents its key");
        assert_eq!((found.id, found.name.as_str(), found.placement.scope.id()), (key.id, "Warehouse system", acme.id));
        revoke(&context, key.id, person(1)).await.unwrap();

        assert!(presented(&context, &secret).await.unwrap().is_none());
        assert_eq!(super::key(&context, key.id).await.unwrap().map(|(_, revoked)| revoked), Some(true));
    }

    #[tokio::test]
    async fn a_secret_changed_anywhere_presents_no_key() {
        let (_node, context) = crate::node::tests::opened().await;
        let acme = make_scope(&context, &name("Acme"), person(1)).await.unwrap();
        let whole = ScopeMember { scope: Ref::new(acme.id) };
        let (key, secret) = issue(&context, &name("Warehouse system"), whole.clone(), person(1)).await.unwrap();
        let (other, _) = issue(&context, &name("Billing"), whole, person(1)).await.unwrap();
        let random = secret.rsplit_once('.').unwrap().1;

        let changed = [
            format!("{secret}x"),
            secret[..secret.len() - 1].to_owned(),
            secret.replacen(SECRET_PREFIX, "pylon_kez_", 1),
            format!("{SECRET_PREFIX}{}.{random}", other.id.to_base64()),
            format!("{SECRET_PREFIX}{}", key.id.to_base64()),
            String::new(),
        ];
        for presented_secret in changed {
            assert!(presented(&context, &presented_secret).await.unwrap().is_none(), "{presented_secret:?}");
        }
    }

    #[tokio::test]
    async fn a_scopes_keys_are_listed_by_name_without_the_revoked_ones() {
        let (_node, context) = crate::node::tests::opened().await;
        let acme = make_scope(&context, &name("Acme"), person(1)).await.unwrap();
        let east = make_sub_scope(&context, acme.id, &name("East"), person(1)).await.unwrap();
        let other = make_scope(&context, &name("Other"), person(1)).await.unwrap();
        let whole = ScopeMember { scope: Ref::new(acme.id) };
        let in_east = ScopeMember { scope: Ref::new(east.id) };
        let (warehouse, _) = issue(&context, &name("Warehouse"), whole.clone(), person(1)).await.unwrap();
        let (billing, _) = issue(&context, &name("Billing"), in_east, person(1)).await.unwrap();
        let (gone, _) = issue(&context, &name("Retired"), whole, person(1)).await.unwrap();
        issue(&context, &name("Elsewhere"), ScopeMember { scope: Ref::new(other.id) }, person(1)).await.unwrap();
        revoke(&context, gone.id, person(1)).await.unwrap();

        assert_eq!(ids(&of_scope(&context, acme.id).await.unwrap()), [billing.id, warehouse.id]);
    }
}
