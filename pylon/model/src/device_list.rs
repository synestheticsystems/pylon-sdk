//! A list of a station's devices, as one property: the devices an invitation to pair offers.

use std::fmt;

use ankurah::{
    property::{PropertyError, Ref},
    value::Value,
    EntityId, Property,
};
use koinon_commons::devices::Device;
use serde::{Deserialize, Serialize};

/// Devices of a station that a record names, such as those an invitation to pair offers: at least
/// one, and none twice, in the order the station's person chose them. Stored as a JSON array of
/// their ids, each in the base64 text Ankurah writes an entity's id in, as `MimeTypes` stores its
/// types. This retained representation keeps existing invitations readable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<Ref<Device>>", into = "Vec<Ref<Device>>")]
pub struct DeviceList(Vec<Ref<Device>>);

impl DeviceList {
    pub fn new(devices: Vec<Ref<Device>>) -> Result<Self, NotADeviceList> {
        if devices.is_empty() {
            return Err(NotADeviceList::Empty);
        }
        for (index, device) in devices.iter().enumerate() {
            if devices[..index].contains(device) {
                return Err(NotADeviceList::Twice(device.id()));
            }
        }
        Ok(DeviceList(devices))
    }

    pub fn devices(&self) -> &[Ref<Device>] {
        &self.0
    }

    /// Whether the list names the device whose record is `device`.
    pub fn contains(&self, device: EntityId) -> bool {
        self.0.iter().any(|listed| listed.id() == device)
    }
}

/// Why devices are no `DeviceList`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotADeviceList {
    /// It names no device.
    Empty,
    /// This device is named twice.
    Twice(EntityId),
}

impl fmt::Display for NotADeviceList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NotADeviceList::Empty => write!(f, "no device is listed"),
            NotADeviceList::Twice(device) => write!(f, "the device {} is listed twice", device.to_base64()),
        }
    }
}

impl std::error::Error for NotADeviceList {}

impl TryFrom<Vec<Ref<Device>>> for DeviceList {
    type Error = NotADeviceList;

    fn try_from(devices: Vec<Ref<Device>>) -> Result<Self, NotADeviceList> {
        DeviceList::new(devices)
    }
}

impl From<DeviceList> for Vec<Ref<Device>> {
    fn from(list: DeviceList) -> Self {
        list.0
    }
}

impl Property for DeviceList {
    const VALUE_TYPE: &'static str = "json";

    fn into_value(&self) -> Result<Option<Value>, PropertyError> {
        let ids: Vec<String> = self.0.iter().map(|device| device.id().to_base64()).collect();
        Value::json(&ids).map(Some).map_err(|error| PropertyError::SerializeError(Box::new(error)))
    }

    fn from_value(value: Option<Value>) -> Result<Self, PropertyError> {
        match value {
            Some(json @ Value::Json(_)) => {
                let texts: Vec<String> = json.parse_as_json().map_err(|error| PropertyError::DeserializeError(Box::new(error)))?;
                // A list of another shape, like one that names a device twice, is a value the list
                // refuses, not JSON that does not parse.
                let invalid = |refused: String| PropertyError::InvalidValue { value: refused, ty: "DeviceList".to_owned() };
                let devices = texts
                    .into_iter()
                    .map(|text| EntityId::from_base64(&text).map(Ref::new).map_err(|_| invalid(format!("{text:?} is no record's id"))))
                    .collect::<Result<_, _>>()?;
                DeviceList::new(devices).map_err(|refused| invalid(refused.to_string()))
            }
            Some(other) => Err(PropertyError::InvalidVariant { given: other, ty: "DeviceList".to_owned() }),
            None => Err(PropertyError::Missing),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(byte: u8) -> Ref<Device> {
        Ref::new(EntityId::from_bytes([byte; 32]))
    }

    #[test]
    fn a_list_is_stored_as_its_devices_ids_in_order_and_read_back() {
        let list = DeviceList::new(vec![device(2), device(1)]).unwrap();

        let value = list.into_value().unwrap();
        let ids: Vec<String> = value.clone().unwrap().parse_as_json().unwrap();

        assert_eq!(ids, [device(2).id().to_base64(), device(1).id().to_base64()]);
        assert_eq!(DeviceList::from_value(value).unwrap(), list);
        assert!(list.contains(device(1).id()) && !list.contains(device(3).id()));
    }

    #[test]
    fn a_list_of_no_device_or_of_one_twice_is_refused_however_it_comes() {
        assert_eq!(DeviceList::new(Vec::new()), Err(NotADeviceList::Empty));
        assert_eq!(DeviceList::new(vec![device(1), device(1)]), Err(NotADeviceList::Twice(device(1).id())));

        let twice = Value::json(&[device(1).id().to_base64(), device(1).id().to_base64()]).unwrap();
        let not_an_id = Value::json(&["printer"]).unwrap();
        for refused in [twice, not_an_id, Value::String("[]".to_owned())] {
            assert!(DeviceList::from_value(Some(refused.clone())).is_err(), "{refused:?}");
        }
    }
}
