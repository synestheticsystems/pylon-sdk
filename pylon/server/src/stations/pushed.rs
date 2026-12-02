//! The check that a push holds the station's own records and nothing else, made before the
//! server imports it. Ankurah's `import_events` applies no policy, so without it a station could
//! write into another station's record, or give its own device the components of a
//! registration, an API key or a membership, and so place itself, or anything, where it likes.
//!
//! The station's own records are its `Station` record, the one its registration names, which
//! holds the key its connection proves, and its devices, whose `Device` names that record. Each
//! may carry only the components the Koinon Commons gives it, and keep them its own: a station
//! record keeps the station's key, and a device keeps its station.
//!
//! Ankurah offers no way to read what an event writes without storing it, so the values an
//! event's last-write-wins operations write are read here from Ankurah's own encoding of them,
//! at the revision this workspace pins. A test reads events Ankurah made, so that a change of the
//! encoding fails it, and an operation that does not read, or of another kind, is refused.

use std::collections::{BTreeSet, HashMap};

use ankurah::{
    property::Ref,
    proto::{Attested, Event, Membership},
    Context, EntityId, Model, ModelId, Property, PropertyId, View,
};
use ankurah_commons::{
    identity::{KeyOwnership, KeyOwnershipView, Principal, PrincipalKind},
    property::Identity,
    records::Closed,
};
use koinon_commons::devices::{Device, DeviceView, Media, Printer, Scale, Station, StationView};
use koinon_pylon_model::migration::{LegacyClosed, LegacyMedia};

use crate::records::{component, get, StoreError};
use koinon_pylon_protocol::event_validation::written;

/// Why a push is refused.
#[derive(Debug, thiserror::Error)]
pub(crate) enum PushRefused {
    /// The push reaches beyond the station's own records.
    #[error(transparent)]
    NotOwn(#[from] NotOwn),
    /// An event is not one Ankurah would take.
    #[error("an event is malformed: {0}")]
    Malformed(String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// How a push reaches beyond the station's own records.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum NotOwn {
    #[error("an event changes the record {0}, which is neither this station's record nor one of its devices that the server holds")]
    OtherRecord(String),
    #[error("an event gives the record {record} a component that a station's records do not carry ({model})")]
    Component { record: String, model: String },
    #[error("an event writes a property of a component that the record {0} does not carry")]
    Property(String),
    #[error("this station's record holds, or an event gives it, a key other than the one its connection proves")]
    OtherKey,
    #[error("an event makes the record {0} a device of another station")]
    OtherStation(String),
    #[error("an event changes the device {0} before this station's record, which the server does not hold and the push does not make")]
    StationMissing(String),
    #[error("an event creates the record {0} without the component that makes it this station's or one of its devices")]
    Unplaced(String),
    #[error("an event of the record {0} holds an operation the server cannot read")]
    Unreadable(String),
}

/// Which of the station's own records an event belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Record {
    Station,
    Device,
}

/// The minted ids by which an event names what the station's own records carry.
pub(crate) struct OwnRecords {
    station_model: ModelId,
    device_model: ModelId,
    /// The components each kind of record may carry, and the properties they declare.
    station_components: BTreeSet<ModelId>,
    station_properties: BTreeSet<PropertyId>,
    device_components: BTreeSet<ModelId>,
    device_properties: BTreeSet<PropertyId>,
    /// `Station.public_key` and `Device.station`, which must stay the station's.
    public_key: PropertyId,
    owner_key: PropertyId,
    principal_kind: PropertyId,
    device_station: PropertyId,
}

/// A model of the Koinon Commons or the Ankurah Commons that declares no minted id, or no field
/// the check reads: a build of a commons crate this server was not written against.
#[derive(Debug, thiserror::Error)]
#[error("the model {0} does not declare the minted ids the push check reads")]
pub(crate) struct UndeclaredIds(&'static str);

impl OwnRecords {
    /// The ids the models of the station's records declare.
    pub fn new() -> Result<Self, UndeclaredIds> {
        let model =
            |descriptor: &'static ankurah::core::schema::ModelStructDescriptor| -> Result<(ModelId, BTreeSet<PropertyId>), UndeclaredIds> {
                let id = |text: Option<&str>| text.and_then(|text| EntityId::from_base64(text).ok()).ok_or(UndeclaredIds(descriptor.label));
                let properties = descriptor
                    .properties
                    .iter()
                    .map(|property| id(property.explicit_id).map(PropertyId::EntityId))
                    .collect::<Result<_, _>>()?;
                Ok((ModelId::EntityId(id(descriptor.explicit_id)?), properties))
            };
        let field = |descriptor: &'static ankurah::core::schema::ModelStructDescriptor, name: &str| {
            descriptor
                .field_by_name(name)
                .and_then(|property| property.explicit_id)
                .and_then(|text| EntityId::from_base64(text).ok())
                .map(PropertyId::EntityId)
                .ok_or(UndeclaredIds(descriptor.label))
        };
        let union = |models: &[(ModelId, BTreeSet<PropertyId>)]| -> (BTreeSet<ModelId>, BTreeSet<PropertyId>) {
            (
                models.iter().map(|(model, _)| *model).collect(),
                models.iter().flat_map(|(_, properties)| properties.iter().copied()).collect(),
            )
        };
        let (station, device, closed) = (model(Station::descriptor())?, model(Device::descriptor())?, model(Closed::descriptor())?);
        let (printer, scale, media) = (model(Printer::descriptor())?, model(Scale::descriptor())?, model(Media::descriptor())?);
        let legacy_closed = model(LegacyClosed::descriptor())?;
        let (station_components, station_properties) = union(&[
            station.clone(),
            closed.clone(),
            legacy_closed.clone(),
            model(Principal::descriptor())?,
            model(KeyOwnership::descriptor())?,
        ]);
        let (device_components, device_properties) =
            union(&[device.clone(), printer, scale, media, closed, legacy_closed, model(LegacyMedia::descriptor())?]);
        Ok(OwnRecords {
            station_model: station.0,
            device_model: device.0,
            station_components,
            station_properties,
            device_components,
            device_properties,
            public_key: field(Station::descriptor(), "public_key")?,
            owner_key: field(KeyOwnership::descriptor(), "key")?,
            principal_kind: field(Principal::descriptor(), "kind")?,
            device_station: field(Device::descriptor(), "station")?,
        })
    }

    /// Checks that `events` hold only the records of the station whose record is `station` and
    /// whose key's text is `key`, reading through `context` the records the server holds that
    /// the events change.
    pub async fn check(&self, context: &Context, events: &[Attested<Event>], station: EntityId, key: &str) -> Result<(), PushRefused> {
        let station_held = self.station_held(context, station, key).await?;
        // A device is the station's own only while the record it names is: held under the key,
        // or made by this push, whose making `check_event` holds to the key.
        let station_made = events.iter().any(|attested| attested.payload.entity_id == station && attested.payload.is_entity_create());
        // The records each earlier event of the push established as the station's own.
        let mut established: HashMap<EntityId, Record> = HashMap::new();
        for event in events.iter().map(|attested| &attested.payload) {
            event.validate_structure().map_err(|error| PushRefused::Malformed(error.to_string()))?;
            let entity = event.entity_id;
            let record = match established.get(&entity) {
                Some(record) => *record,
                None if entity == station => {
                    if !station_held && !event.is_entity_create() {
                        return Err(NotOwn::OtherRecord(entity.to_base64()).into());
                    }
                    Record::Station
                }
                None if event.is_entity_create() => Record::Device,
                None => {
                    self.check_held_device(context, entity, station).await?;
                    Record::Device
                }
            };
            if record == Record::Device && !station_held && !station_made {
                return Err(NotOwn::StationMissing(entity.to_base64()).into());
            }
            self.check_event(event, record, station, key)?;
            established.insert(entity, record);
        }
        Ok(())
    }

    /// Whether the server holds the station's record `station`, which must then hold `key`. A
    /// registration may name a record the server does not hold yet, so a person may register
    /// their own station under another station's id before that station's record arrives; once
    /// it has, under the other station's key, nothing their station pushes is its own.
    async fn station_held(&self, context: &Context, station: EntityId, key: &str) -> Result<bool, PushRefused> {
        match get::<StationView>(context, station).await.map_err(StoreError::from)? {
            Some(held) if held.public_key().map_err(StoreError::from)?.text() != key => Err(NotOwn::OtherKey.into()),
            Some(held) => {
                if let Some(owner) = component::<KeyOwnershipView>(held.entity()).map_err(StoreError::from)? {
                    let expected = koinon_commons::public_key::PublicKey::from_text(key).map_err(|_| NotOwn::OtherKey)?;
                    if owner.key().map_err(StoreError::from)? != Identity::Ed25519(*expected.as_bytes()) {
                        return Err(NotOwn::OtherKey.into());
                    }
                }
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Checks that the server holds `entity`, which an event changes, as a device of the
    /// station whose record is `station`.
    async fn check_held_device(&self, context: &Context, entity: EntityId, station: EntityId) -> Result<(), PushRefused> {
        let other = || NotOwn::OtherRecord(entity.to_base64());
        let held = get::<DeviceView>(context, entity).await.map_err(StoreError::from)?.ok_or_else(other)?;
        if held.station().map_err(StoreError::from)?.id() != station {
            return Err(other().into());
        }
        Ok(())
    }

    /// Checks what one event does to `record`.
    fn check_event(&self, event: &Event, record: Record, station: EntityId, key: &str) -> Result<(), NotOwn> {
        let entity = event.entity_id.to_base64();
        let (components, properties) = match record {
            Record::Station => (&self.station_components, &self.station_properties),
            Record::Device => (&self.device_components, &self.device_properties),
        };
        let mut added = BTreeSet::new();
        for Membership::Add(model) in event.operations().memberships() {
            if !components.contains(model) {
                return Err(NotOwn::Component { record: entity, model: model.to_string() });
            }
            added.insert(*model);
        }
        let written = written(event).map_err(|_| NotOwn::Unreadable(entity.clone()))?;
        for (property, value) in &written {
            if !properties.contains(property) {
                return Err(NotOwn::Property(entity));
            }
            if record == Record::Station && *property == self.public_key && String::from_value(value.clone()).ok().as_deref() != Some(key) {
                return Err(NotOwn::OtherKey);
            }
            if record == Record::Station && *property == self.owner_key {
                let expected = koinon_commons::public_key::PublicKey::from_text(key)
                    .map(|key| Identity::Ed25519(*key.as_bytes()))
                    .map_err(|_| NotOwn::OtherKey)?;
                if Identity::from_value(value.clone()).ok() != Some(expected) {
                    return Err(NotOwn::OtherKey);
                }
            }
            if record == Record::Station
                && *property == self.principal_kind
                && PrincipalKind::from_value(value.clone()).ok() != Some(PrincipalKind::Application)
            {
                return Err(NotOwn::OtherKey);
            }
            if record == Record::Device
                && *property == self.device_station
                && Ref::<Station>::from_value(value.clone()).map(|named| named.id()).ok() != Some(station)
            {
                return Err(NotOwn::OtherStation(entity));
            }
        }
        if event.is_entity_create() {
            // A record is made the station's by what its creation writes: the key of a station's
            // record, the station of a device.
            let (model, property) = match record {
                Record::Station => (self.station_model, self.public_key),
                Record::Device => (self.device_model, self.device_station),
            };
            if !added.contains(&model) || !written.iter().any(|(written, _)| *written == property) {
                return Err(NotOwn::Unplaced(entity));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod pylon_0_1_0;
#[cfg(test)]
mod tests;
