//! Stations' registrations on this server. A registration is one entity that carries the
//! model's `LegacyNodeGrant` for the station's key, its `StationAssignment` naming the station's record,
//! and the `ScopeMember` where the station serves, with `Created` naming the person who registered
//! it. The three are written together when a person registers the station, and closed together
//! when it signs out, so that a station's devices are offered only under the key that registered
//! them: a person who registers their own station under another station's id gains nothing,
//! because that record holds another key.

use koinon_pylon_model::migration::{LegacyNodeGrant, LegacyNodeGrantView};

use ankurah::{model::Mutable, property::Ref, transaction::Transaction, Context, EntityId, View};
use ankurah_commons::records::{Closed, Created, CreatedView};
use koinon_commons::devices::StationView;
use koinon_pylon_model::registry::{ScopeMember, ScopeMemberView, StationAssignment, StationAssignmentView};
use koinon_pylon_protocol::Name;

use super::scopes;
use crate::records::{close, get, is_closed, now, query, stage, StoreError};

/// An open registration of a station.
#[derive(Debug, Clone)]
pub(crate) struct Registration {
    pub id: EntityId,
    /// The text of the key the station's node proves, as the protocol writes it.
    pub key: String,
    /// The station's `Station` record, which the server may not hold yet.
    pub station: EntityId,
    pub placement: ScopeMember,
    /// The principal of the person who registered the station, whom the grant's `Created` names.
    pub registered_by: EntityId,
    pub application: Option<EntityId>,
    pub grant: Option<EntityId>,
    pub registered_ms: i64,
}

/// The open registration of the station whose key's text is `key`, under koinon/pylon/1. A key
/// has at most one, since the server registers a key only while it has none.
pub(crate) async fn open_for_key(context: &Context, key: &str) -> Result<Option<Registration>, StoreError> {
    Ok(open(context.fetch(query("public_key = ?", [key.into()])?).await?)?.into_iter().next())
}

/// The open registrations of stations that serve the scope `scope`, or any of its sub-scopes.
pub(crate) async fn open_in_scope(context: &Context, scope: EntityId) -> Result<Vec<Registration>, StoreError> {
    let graph = crate::reach::ScopeGraph::load(context).await?;
    Ok(open(context.fetch("true").await?)?
        .into_iter()
        .filter(|registration| graph.contains(scope, registration.placement.scope.id()))
        .collect())
}

/// Of the registrations `found`, those that are open. The server writes a grant's `Created` in
/// the transaction that writes the grant, so a grant without one does not read as a
/// registration, rather than reading as one that no one made.
fn open(found: Vec<(LegacyNodeGrantView, StationAssignmentView, ScopeMemberView)>) -> Result<Vec<Registration>, StoreError> {
    let mut registrations = Vec::with_capacity(found.len());
    for (grant, assignment, placement) in found {
        if !is_closed(grant.entity())? {
            let created: CreatedView = grant.entity().cast()?;
            registrations.push(Registration {
                id: grant.id(),
                key: grant.public_key()?,
                station: assignment.station()?.id(),
                placement: placement.to_model()?,
                registered_by: created.by()?.id(),
                application: None,
                grant: None,
                registered_ms: created.created()?.unix_millis(),
            });
        }
    }
    Ok(registrations)
}

/// Registers the station whose record is `station`, and whose node proves the key `key`, in
/// `placement`, by `person`'s word.
pub(crate) async fn register(
    context: &Context,
    key: &str,
    station: EntityId,
    placement: ScopeMember,
    person: EntityId,
) -> Result<Registration, StoreError> {
    let transaction = context.begin();
    let registration = register_in(context, &transaction, key, station, placement, person).await?;
    transaction.commit().await?;
    Ok(registration)
}

/// Registers the station whose record is `station`, and whose node proves the key `key`, in a
/// first scope named `name`, which `person` makes, as its member as a whole. The scope and the
/// registration are written in one transaction: a failure writes neither, so the station's
/// repeat of the registration makes its one scope, not a second beside one left without it.
pub(crate) async fn register_in_first_scope(
    context: &Context,
    key: &str,
    station: EntityId,
    name: &Name,
    person: EntityId,
) -> Result<Registration, StoreError> {
    let transaction = context.begin();
    let scope = scopes::make_scope_in(context, &transaction, name, person).await?;
    let placement = ScopeMember { scope: Ref::new(scope.id) };
    let registration = register_in(context, &transaction, key, station, placement, person).await?;
    transaction.commit().await?;
    Ok(registration)
}

/// Writes, in `transaction`, which `context` began, the registration [`register`] writes: none
/// of it is written until the transaction commits.
async fn register_in(
    context: &Context,
    transaction: &Transaction,
    key: &str,
    station: EntityId,
    placement: ScopeMember,
    person: EntityId,
) -> Result<Registration, StoreError> {
    let grant = transaction.create(&LegacyNodeGrant { public_key: key.to_owned() }).await?;
    stage(context, grant.entity(), &StationAssignment { station: Ref::new(station) }).await?;
    stage(context, grant.entity(), &placement).await?;
    stage(context, grant.entity(), &Created { created: now(), by: Ref::new(person) }).await?;
    Ok(Registration {
        id: grant.id(),
        key: key.to_owned(),
        station,
        placement,
        registered_by: person,
        application: None,
        grant: None,
        registered_ms: now().unix_millis(),
    })
}

/// Closes the registration `id`, as its station asked by signing out. A station has no
/// principal of its own to name as the one who closed it.
pub(crate) async fn sign_out(context: &Context, id: EntityId) -> Result<(), StoreError> {
    let transaction = context.begin();
    let signed_out = Closed { closed: Some(now()), by: None, outcome: Some("signed_out".into()), reason: None };
    close::<LegacyNodeGrant>(context, &transaction, id, &signed_out).await?;
    transaction.commit().await?;
    Ok(())
}

/// The station that serves under `registration`: its record, when the server holds it and the
/// station [`serves_under`] the registration.
pub(crate) async fn serving_station(context: &Context, registration: &Registration) -> Result<Option<StationView>, StoreError> {
    match get::<StationView>(context, registration.station).await? {
        Some(station) if serves_under(&station, registration)? => Ok(Some(station)),
        _ => Ok(None),
    }
}

/// Whether the station whose record is `station` serves under `registration`: the record is the
/// one the registration names, it holds the key that registered it, and the station has not
/// retired it. Only a station that serves is listed, and only its devices take work.
pub(crate) fn serves_under(station: &StationView, registration: &Registration) -> Result<bool, StoreError> {
    Ok(station.id() == registration.station && station.public_key()?.text() == registration.key && !is_closed(station.entity())?)
}

/// Current registrations point to a station-authored root Grant. Legacy transport approvals
/// are read only through `open_for_key` and never satisfy this path.
pub(crate) async fn open_for(context: &Context, key: &str, application: EntityId) -> Result<Option<Registration>, StoreError> {
    use koinon_commons::{authority::ForApplicationView, registry::RegistrationView};
    let rows: Vec<(RegistrationView, StationAssignmentView, ScopeMemberView, ForApplicationView)> = context.fetch("true").await?;
    for (registration, station, scope, for_application) in rows {
        if for_application.application()?.id() != application || is_closed(registration.entity())? {
            continue;
        }
        let station_id = station.station()?.id();
        let Some(held) = get::<StationView>(context, station_id).await? else {
            continue;
        };
        if held.public_key()?.text() != key || is_closed(held.entity())? {
            continue;
        }
        let grant = registration.grant()?.id();
        if !valid_root(context, grant, key, station_id, application).await? {
            continue;
        }
        let created: CreatedView = registration.entity().cast()?;
        return Ok(Some(Registration {
            id: registration.id(),
            key: key.into(),
            station: station_id,
            placement: scope.to_model()?,
            registered_by: created.by()?.id(),
            application: Some(application),
            grant: Some(grant),
            registered_ms: registration.registered()?.unix_millis(),
        }));
    }
    Ok(None)
}

async fn valid_root(context: &Context, id: EntityId, key: &str, station: EntityId, application: EntityId) -> Result<bool, StoreError> {
    use ankurah_commons::{authority::GrantView, identity::KeyOwnershipView, property::Identity, records::ExpiryView};
    let Some(grant) = get::<GrantView>(context, id).await? else {
        return Ok(false);
    };
    if is_closed(grant.entity())?
        || grant.grantor()?.id() != station
        || grant.grantee()?.id() != application
        || grant.parent()?.is_some()
        || !grant.targets()?.0.contains(&station)
    {
        return Ok(false);
    }
    let Some(owner) = get::<KeyOwnershipView>(context, station).await? else {
        return Ok(false);
    };
    let Some(grant_owner) = get::<KeyOwnershipView>(context, id).await? else {
        return Ok(false);
    };
    let Ok(key) = koinon_commons::public_key::PublicKey::from_text(key) else {
        return Ok(false);
    };
    let identity = Identity::Ed25519(*key.as_bytes());
    if owner.key()? != identity || grant_owner.key()? != identity || is_closed(owner.entity())? {
        return Ok(false);
    }
    if let Some(expiry) = crate::records::component::<ExpiryView>(grant.entity())? {
        if expiry.expires()?.unix_millis() <= now().unix_millis() {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn root_for(context: &Context, key: &str, station: EntityId, application: EntityId) -> Result<EntityId, StoreError> {
    use ankurah_commons::authority::GrantView;
    let mut roots = Vec::new();
    for grant in context.fetch::<GrantView>("true").await? {
        if valid_root(context, grant.id(), key, station, application).await? {
            roots.push(grant.id());
        }
    }
    if roots.len() != 1 {
        return Err(StoreError::Invariant("registration requires exactly one active station-issued root grant".into()));
    }
    Ok(roots[0])
}

pub(crate) async fn register_for(
    context: &Context,
    key: &str,
    station: EntityId,
    application: EntityId,
    placement: ScopeMember,
    person: EntityId,
) -> Result<Registration, StoreError> {
    if let Some(open) = open_for(context, key, application).await? {
        if open.station == station && open.placement.scope == placement.scope && open.registered_by == person {
            return Ok(open);
        }
        return Err(StoreError::Invariant("this station is already registered elsewhere for the application".into()));
    }
    let root = root_for(context, key, station, application).await?;
    let transaction = context.begin();
    let registration = register_for_in(context, &transaction, key, station, application, root, placement, person).await?;
    transaction.commit().await?;
    Ok(registration)
}

pub(crate) async fn register_first_for(
    context: &Context,
    key: &str,
    station: EntityId,
    application: EntityId,
    name: &Name,
    person: EntityId,
) -> Result<Registration, StoreError> {
    let root = root_for(context, key, station, application).await?;
    let transaction = context.begin();
    let scope = scopes::make_scope_in(context, &transaction, name, person).await?;
    let registration =
        register_for_in(context, &transaction, key, station, application, root, ScopeMember { scope: scope.id.into() }, person).await?;
    transaction.commit().await?;
    Ok(registration)
}

#[allow(clippy::too_many_arguments)]
async fn register_for_in(
    context: &Context,
    transaction: &Transaction,
    key: &str,
    station: EntityId,
    application: EntityId,
    grant: EntityId,
    placement: ScopeMember,
    person: EntityId,
) -> Result<Registration, StoreError> {
    use koinon_commons::{authority::ForApplication, registry::Registration as SharedRegistration};
    let registered = now();
    let record = transaction.create(&SharedRegistration { grant: grant.into(), registered }).await?;
    stage(context, record.entity(), &StationAssignment { station: station.into() }).await?;
    stage(context, record.entity(), &placement).await?;
    stage(context, record.entity(), &ForApplication { application: application.into() }).await?;
    stage(context, record.entity(), &Created { created: registered, by: person.into() }).await?;
    Ok(Registration {
        id: record.id(),
        key: key.into(),
        station,
        placement,
        registered_by: person,
        application: Some(application),
        grant: Some(grant),
        registered_ms: registered.unix_millis(),
    })
}

pub(crate) async fn open_in_scope_for(context: &Context, scope: EntityId, application: EntityId) -> Result<Vec<Registration>, StoreError> {
    use koinon_commons::{authority::ForApplicationView, registry::RegistrationView};
    let graph = crate::reach::ScopeGraph::load(context).await?;
    let rows: Vec<(RegistrationView, StationAssignmentView, ForApplicationView)> = context.fetch("true").await?;
    let mut upgraded = std::collections::BTreeSet::new();
    let mut current = Vec::new();
    for (_, station, for_application) in rows {
        if for_application.application()?.id() != application {
            continue;
        }
        upgraded.insert(station.station()?.id());
        let Some(station) = get::<StationView>(context, station.station()?.id()).await? else {
            continue;
        };
        if let Some(registration) = open_for(context, &station.public_key()?.text(), application).await? {
            if graph.contains(scope, registration.placement.scope.id())
                && !current.iter().any(|held: &Registration| held.id == registration.id)
            {
                current.push(registration);
            }
        }
    }
    for legacy in open_in_scope(context, scope).await? {
        if !upgraded.contains(&legacy.station) {
            current.push(legacy);
        }
    }
    Ok(current)
}

/// A historical v2 association prevents legacy approval from reviving withdrawn authority.
pub(crate) async fn was_registered_for(context: &Context, station: EntityId, application: EntityId) -> Result<bool, StoreError> {
    use koinon_commons::{authority::ForApplicationView, registry::RegistrationView};
    let rows: Vec<(RegistrationView, StationAssignmentView, ForApplicationView)> = context.fetch("true").await?;
    for (_, assignment, for_application) in rows {
        if assignment.station()?.id() == station && for_application.application()?.id() == application {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use ankurah_storage_sqlite::SqliteStorageEngine;

    use super::*;
    use crate::registry::scopes::{
        make_scope,
        tests::{name, person},
    };

    #[tokio::test]
    async fn a_registration_is_open_for_its_key_and_its_scope_until_the_station_signs_out() {
        let (_node, context) = crate::node::tests::opened().await;
        let acme = make_scope(&context, &name("Acme"), person(1)).await.unwrap();
        let placement = ScopeMember { scope: Ref::new(acme.id) };
        let station = EntityId::from_bytes([3; 32]);

        let registration =
            register(&context, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", station, placement, person(1))
                .await
                .unwrap();

        let found = open_for_key(&context, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
            .await
            .unwrap()
            .expect("the key's registration is open");
        assert_eq!(
            (found.id, found.key.as_str(), found.station, found.placement.scope.id(), found.registered_by),
            (registration.id, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", station, acme.id, person(1))
        );
        assert_eq!(open_in_scope(&context, acme.id).await.unwrap().iter().map(|found| found.id).collect::<Vec<_>>(), [registration.id]);
        assert!(open_for_key(&context, "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c").await.unwrap().is_none());

        sign_out(&context, registration.id).await.unwrap();

        assert!(open_for_key(&context, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").await.unwrap().is_none());
        assert!(open_in_scope(&context, acme.id).await.unwrap().is_empty());
    }

    // A person may register their own station under another station's id; the record that
    // arrives holds the other station's key, so no station serves under their registration.
    #[tokio::test]
    async fn a_station_serves_under_a_registration_only_when_its_record_holds_the_key_that_registered_it() {
        let (_node, context) = crate::node::tests::opened().await;
        let acme = make_scope(&context, &name("Acme"), person(1)).await.unwrap();
        let placement = ScopeMember { scope: Ref::new(acme.id) };
        let transaction = context.begin();
        let station = transaction
            .create(&koinon_commons::devices::Station {
                public_key: koinon_commons::public_key::PublicKey::from_text(
                    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                )
                .unwrap(),
                name: "Pack bench 3".into(),
            })
            .await
            .unwrap()
            .id();
        transaction.commit().await.unwrap();

        let own =
            register(&context, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", station, placement.clone(), person(1))
                .await
                .unwrap();
        let usurping =
            register(&context, "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", station, placement, person(2))
                .await
                .unwrap();

        assert_eq!(serving_station(&context, &own).await.unwrap().map(|serving| serving.id()), Some(station));
        assert!(serving_station(&context, &usurping).await.unwrap().is_none());
        let not_yet_pushed = Registration { station: EntityId::from_bytes([4; 32]), ..own };
        assert!(serving_station(&context, &not_yet_pushed).await.unwrap().is_none());
    }

    // A store that fails as a station's first registration is written leaves no scope behind,
    // beside which the station's repeat of the registration would make a second.
    #[tokio::test]
    async fn a_first_scope_is_written_with_the_registration_in_it_or_not_at_all() {
        let engine = SqliteStorageEngine::open_in_memory().await.unwrap();
        let store = engine.pool().clone();
        let (_node, context) = crate::node::open(engine, &crate::test_keys::session_keys()).await.unwrap();
        // The store refuses to write an entity that carries a grant. Ankurah's SQLite engine, at
        // the revision this workspace pins, writes each of an entity's models as a row of
        // `_ankurah_entity_model` holding the model's id as bincode writes it; were that to
        // change, the trigger would not be made, or would refuse nothing, and the test fail.
        let grant: String = bincode::serialize(&context.resolve_model_id::<LegacyNodeGrant>().await.unwrap())
            .unwrap()
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect();
        let refuse_grants = format!(
            r#"CREATE TRIGGER "refuse_grants" BEFORE INSERT ON "_ankurah_entity_model" WHEN NEW."model_key" = X'{grant}'
               BEGIN SELECT RAISE(ABORT, 'the store refuses grants'); END;"#
        );
        store.get().await.unwrap().with_connection(move |connection| Ok(connection.execute_batch(&refuse_grants)?)).await.unwrap();

        let refused = register_in_first_scope(
            &context,
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            EntityId::from_bytes([3; 32]),
            &name("Acme"),
            person(1),
        )
        .await;

        assert!(refused.is_err(), "the store refused the grant");
        assert!(scopes::memberships(&context, person(1)).await.unwrap().is_empty(), "and so no scope was made");
    }
}
