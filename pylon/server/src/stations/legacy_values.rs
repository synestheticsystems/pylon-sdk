//! Reject unconvertible historical values before storing any event in a batch.
use ankurah::{
    proto::{Attested, Event},
    Property,
};
use koinon_pylon_model::migration::{LegacyClosed, LegacyMedia};
use koinon_pylon_protocol::event_validation::{model_id, property_id, written};

pub(super) fn check(events: &[Attested<Event>]) -> anyhow::Result<()> {
    let name = property_id::<LegacyMedia>("name")?;
    let width = property_id::<LegacyMedia>("width")?;
    let height = property_id::<LegacyMedia>("height")?;
    let closed = property_id::<LegacyClosed>("closed")?;
    let by = property_id::<LegacyClosed>("by")?;
    let outcome = property_id::<LegacyClosed>("outcome")?;
    let reason = property_id::<LegacyClosed>("reason")?;
    for event in events {
        let writes = written(&event.payload)?;
        if event
            .payload
            .operations()
            .memberships()
            .any(|membership| matches!(membership,ankurah::proto::Membership::Add(id) if Some(*id)==model_id::<LegacyMedia>().ok()))
        {
            anyhow::ensure!(
                writes.iter().any(|(id, _)| *id == name) && writes.iter().any(|(id, _)| *id == width),
                "legacy media attachment requires a name and width"
            );
        }
        for (property, value) in writes {
            if property == name {
                String::from_value(value)?;
            } else if property == width {
                side(f64::from_value(value)?)?;
            } else if property == height {
                if let Some(value) = Option::<f64>::from_value(value)? {
                    side(value)?;
                }
            } else if property == closed {
                Option::<ankurah_commons::property::Timestamp>::from_value(value)?;
            } else if property == by {
                Option::<ankurah::property::Ref<ankurah_commons::identity::Principal>>::from_value(value)?;
            } else if property == outcome || property == reason {
                Option::<String>::from_value(value)?;
            }
        }
    }
    Ok(())
}
fn side(value: f64) -> anyhow::Result<()> {
    anyhow::ensure!(value.is_finite() && value > 0.0 && value / 1000.0 > 0.0, "historical media side must be positive finite millimetres");
    Ok(())
}
