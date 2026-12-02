use super::{before, Error, Station};
use ankurah::{
    model::Mutable,
    policy::DEFAULT_CONTEXT,
    proto::{Attested, Event},
    storage::StorageEngine,
    EntityId, Model, Node, PermissiveAgent,
};
use ankurah_commons::{
    identity::{KeyOwnership, KeyOwnershipView, Principal, PrincipalKind, PrincipalView},
    property::Identity,
};
use ankurah_storage_sled::SledStorageEngine;
use iroh::SecretKey;
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    sync::Arc,
};

pub(crate) fn private_directory(path: &Path) -> Result<(), Error> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).map_err(before)?;
    // A pre-existing directory may be shared; never silently put signing keys in it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(path).map_err(before)?.permissions().mode() & 0o077 != 0 {
            return Err(before("sender directory must be private (chmod 700)"));
        }
    }
    Ok(())
}

fn private_file(path: &Path) -> std::io::Result<fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

// Make the new key or atomic pairing replacement durable beyond the file's own contents.
fn sync_parent(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

pub(crate) fn load_key(path: &Path) -> Result<SecretKey, Error> {
    match fs::read(path) {
        Ok(bytes) => Ok(SecretKey::from_bytes(&bytes.try_into().map_err(|_| before("sender key must contain exactly 32 bytes"))?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let key = SecretKey::generate();
            let mut file = private_file(path).map_err(before)?;
            file.write_all(&key.to_bytes()).map_err(before)?;
            file.sync_all().map_err(before)?;
            sync_parent(path).map_err(before)?;
            Ok(key)
        }
        Err(error) => Err(before(error)),
    }
}

pub(crate) fn load_stations(path: &Path) -> Result<BTreeMap<String, Station>, Error> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(before),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(error) => Err(before(error)),
    }
}

pub(crate) fn save_stations(path: &Path, stations: &BTreeMap<String, Station>) -> Result<(), Error> {
    let bytes = serde_json::to_vec_pretty(stations).map_err(before)?;
    let temporary = path.with_extension(format!("tmp-{}", ankurah_commons::property::Ulid::new()));
    let result = (|| {
        let mut file = private_file(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        sync_parent(path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result.map_err(before)
}

pub(crate) async fn own_principal(
    path: &Path,
    key: &SecretKey,
    name: &str,
) -> Result<(EntityId, Vec<Attested<Event>>, Arc<SledStorageEngine>), Error> {
    let storage = Arc::new(SledStorageEngine::with_path(path.join("records")).map_err(before)?);
    let node = Node::new_durable(storage.clone(), PermissiveAgent::new());
    node.system.wait_loaded().await.map_err(before)?;
    if !node.system.is_system_ready() {
        node.system.create().await.map_err(before)?;
    }
    node.wait_ready().await.map_err(before)?;
    let context = node.context_async(DEFAULT_CONTEXT).await.map_err(before)?;
    let principals: Vec<(PrincipalView, KeyOwnershipView)> = context.fetch("true").await.map_err(before)?;
    let identity = Identity::Ed25519(*key.public().as_bytes());
    let id = if let Some((principal, ownership)) = principals.first() {
        if principals.len() != 1 || ownership.key().map_err(before)? != identity {
            return Err(before("local application ownership differs from the signing key"));
        }
        principal.id()
    } else {
        let ownership_model = context.resolve_model_id::<KeyOwnership>().await.map_err(before)?;
        let transaction = context.begin();
        let principal = transaction
            .create(&Principal {
                kind: PrincipalKind::Application,
                handle: koinon_pylon_protocol::public_key_text(&key.public()),
                display_name: name.into(),
            })
            .await
            .map_err(before)?;
        KeyOwnership { key: identity }
            .initialize_new_entity(principal.entity(), ownership_model, principal.entity().system_epoch())
            .map_err(before)?;
        let id = principal.id();
        transaction.commit().await.map_err(before)?;
        id
    };
    // Pairing exports this identity to another computer. It must survive a crash before
    // that computer records its grant, not just sled's next periodic flush.
    let database = storage.database.lock().map_err(before)?.clone();
    database.db.flush_async().await.map_err(before)?;
    let mut events = node.storage.dump_entity_events(id).await.map_err(before)?;
    events.sort_by_key(|event| event.payload.generation());
    Ok((id, events, storage))
}
