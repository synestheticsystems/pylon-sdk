//! A scale's reading, as a station reports it.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{EnvelopeRefused, InEnvelope};

/// What a scale read: the answer to [`crate::RequestToStation::Weigh`], and to every weigh under
/// version 2 and on the direct path, as the Commons' `ScaleReading`, which a registry passes on to
/// the caller that asked. Its value is finite, because JSON has no number for
/// anything else: serde_json would write it as `null`, and the reader would then fail to read
/// the whole reply. So a station cannot make a weight of any other value, and one that does
/// not hold the rule does not read.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "WeightFields")]
pub struct Weight {
    status: WeightStatus,
    value: f64,
    unit: WeightUnit,
}

/// A scale's reading, read from the bytes of its frame.
impl InEnvelope for Weight {
    fn envelope_with_id(&self, id: ankurah_commons::property::Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        use koinon_commons::devices::{ScaleReading, WeightValue};
        crate::connection::envelope::answer(
            id,
            ScaleReading {
                status: self.status.into(),
                value: WeightValue::new(self.value).map_err(crate::connection::envelope::malformed)?,
                unit: self.unit.into(),
            },
        )
    }
    fn read(received: &[u8]) -> Result<Self, EnvelopeRefused> {
        let reading: koinon_commons::devices::ScaleReading = crate::connection::envelope::read_answer(received)?;
        Self::new(reading.status.into(), reading.value.get(), reading.unit.into()).map_err(crate::connection::envelope::malformed)
    }
}

impl Weight {
    /// A weight of `value` in `unit`, as the scale gave it.
    pub fn new(status: WeightStatus, value: f64, unit: WeightUnit) -> Result<Self, NotAWeight> {
        if value.is_finite() {
            Ok(Weight { status, value, unit })
        } else {
            Err(NotAWeight { value })
        }
    }

    pub fn status(&self) -> WeightStatus {
        self.status
    }

    /// The weight in [`Weight::unit`].
    pub fn value(&self) -> f64 {
        self.value
    }

    pub fn unit(&self) -> WeightUnit {
        self.unit
    }
}

/// A reading that is no [`Weight`], because its value is no finite number.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NotAWeight {
    pub value: f64,
}

impl fmt::Display for NotAWeight {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a scale's reading of {} is no finite number", self.value)
    }
}

impl std::error::Error for NotAWeight {}

/// A [`Weight`] as JSON carries it, before its rule is checked.
#[derive(Deserialize)]
struct WeightFields {
    status: WeightStatus,
    value: f64,
    unit: WeightUnit,
}

impl TryFrom<WeightFields> for Weight {
    type Error = NotAWeight;

    fn try_from(WeightFields { status, value, unit }: WeightFields) -> Result<Self, NotAWeight> {
        Weight::new(status, value, unit)
    }
}

/// Whether the scale's reading can be taken as the weight on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WeightStatus {
    /// The scale has settled, and the value is the weight on it.
    Stable,
    /// The scale has not settled: the value is still changing.
    InMotion,
    /// The scale has settled at zero, with nothing on it.
    AtZero,
    /// The scale reads below zero, as a scale that was tared does when its load is lifted.
    BelowZero,
    /// The load is more than the scale can weigh, so the value says nothing of it.
    OverCapacity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WeightUnit {
    Grams,
    Kilograms,
    Ounces,
    Pounds,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_weight_has_this_json_shape() {
        let weight = Weight::new(WeightStatus::Stable, 1.25, WeightUnit::Kilograms).unwrap();
        let value = json!({ "status": "stable", "value": 1.25, "unit": "kilograms" });
        assert_eq!(serde_json::to_value(&weight).unwrap(), value);
        assert_eq!(serde_json::from_value::<Weight>(value).unwrap(), weight);
    }

    #[test]
    fn no_weight_holds_a_value_that_is_not_finite() {
        for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(Weight::new(WeightStatus::Stable, value, WeightUnit::Grams).is_err(), "{value}");
        }
        assert!(Weight::new(WeightStatus::BelowZero, -0.5, WeightUnit::Pounds).is_ok(), "a weight below zero is still finite");
        let unwritable = json!({ "status": "stable", "value": null, "unit": "grams" });
        assert!(serde_json::from_value::<Weight>(unwritable).is_err());
    }

    #[test]
    fn every_status_has_this_json_name() {
        let statuses = [
            (WeightStatus::Stable, "stable"),
            (WeightStatus::InMotion, "in_motion"),
            (WeightStatus::AtZero, "at_zero"),
            (WeightStatus::BelowZero, "below_zero"),
            (WeightStatus::OverCapacity, "over_capacity"),
        ];
        for (status, name) in statuses {
            assert_eq!(serde_json::to_value(status).unwrap(), json!(name));
            assert_eq!(serde_json::from_value::<WeightStatus>(json!(name)).unwrap(), status);
        }
    }

    #[test]
    fn every_unit_has_this_json_name() {
        let units = [
            (WeightUnit::Grams, "grams"),
            (WeightUnit::Kilograms, "kilograms"),
            (WeightUnit::Ounces, "ounces"),
            (WeightUnit::Pounds, "pounds"),
        ];
        for (unit, name) in units {
            assert_eq!(serde_json::to_value(unit).unwrap(), json!(name));
            assert_eq!(serde_json::from_value::<WeightUnit>(json!(name)).unwrap(), unit);
        }
    }
}

macro_rules! same_enum {
    ($local:ident, $($variant:ident),+) => {
        impl From<$local> for koinon_commons::devices::$local { fn from(value: $local) -> Self { match value { $($local::$variant => Self::$variant),+ } } }
        impl From<koinon_commons::devices::$local> for $local { fn from(value: koinon_commons::devices::$local) -> Self { match value { $(koinon_commons::devices::$local::$variant => Self::$variant),+ } } }
    };
}
same_enum!(WeightStatus, Stable, InMotion, AtZero, BelowZero, OverCapacity);
same_enum!(WeightUnit, Grams, Kilograms, Ounces, Pounds);
