//! Conversion at the legacy JSON boundary: JSON stock sizes are millimetres; shared Media is metres.
use super::envelope::{entity, malformed};
use crate::{
    rest::{DeviceKind, ListedDevice, LoadedStock},
    EnvelopeRefused, StockSide,
};
use ankurah::{property::Ref, EntityId};
use ankurah_commons::{
    envelope::{DecodedRows, EntityRows, Limits},
    property::measure::Distance,
};
use koinon_commons::devices::{Device, DeviceListing, Media, Printer, Scale};
pub(crate) fn media(name: &str, width: StockSide, height: Option<StockSide>) -> Result<Media, EnvelopeRefused> {
    Ok(Media {
        name: name.into(),
        width: Distance::from_meters(width.millimeters() / 1000.0).map_err(malformed)?,
        height: height.map(|height| Distance::from_meters(height.millimeters() / 1000.0).map_err(malformed)).transpose()?,
    })
}
pub(crate) fn stock(media: Media) -> Result<LoadedStock, EnvelopeRefused> {
    Ok(LoadedStock {
        name: media.name,
        width_mm: StockSide::from_millimeters(media.width.meters() * 1000.0).map_err(malformed)?,
        height_mm: media.height.map(|height| StockSide::from_millimeters(height.meters() * 1000.0).map_err(malformed)).transpose()?,
    })
}
pub(crate) fn devices(station: EntityId, devices: &[ListedDevice]) -> Result<DeviceListing, EnvelopeRefused> {
    let mut rows = EntityRows::builder();
    for listed in devices {
        let id = entity(&listed.id)?;
        let device = Device { station: Ref::new(station), system_name: String::new(), name: listed.name.clone() };
        match listed.kind {
            DeviceKind::Printer => {
                let printer = Printer {
                    driver: listed.driver.clone().ok_or_else(|| malformed("printer lacks driver"))?,
                    document_formats: listed.document_formats.clone().ok_or_else(|| malformed("printer lacks formats"))?,
                };
                let media = listed.media.as_ref().map(|stock| media(&stock.name, stock.width_mm, stock.height_mm)).transpose()?;
                rows.push(Some(id), (device, printer, media)).map_err(malformed)?;
            }
            DeviceKind::Scale => {
                if listed.driver.is_some() || listed.document_formats.is_some() || listed.media.is_some() {
                    return Err(malformed("scale carries printer data"));
                }
                rows.push(Some(id), (device, Scale {})).map_err(malformed)?;
            }
        }
    }
    let listing = DeviceListing { entries: rows.build() };
    listing.read(&Limits::default()).map_err(malformed)?;
    Ok(listing)
}
pub(crate) fn listed(station: EntityId, listing: DeviceListing) -> Result<Vec<ListedDevice>, EnvelopeRefused> {
    let rows: DecodedRows = listing.read(&Limits::default()).map_err(malformed)?;
    rows.iter()
        .map(|row| {
            let (device, printer, scale, media) = row.get::<(Device, Option<Printer>, Option<Scale>, Option<Media>)>()?;
            if device.station.id() != station {
                return Err(malformed("listed device belongs to another station"));
            }
            Ok(ListedDevice {
                id: row.entity_id().ok_or_else(|| malformed("device lacks id"))?.to_base64(),
                name: device.name,
                kind: if scale.is_some() { DeviceKind::Scale } else { DeviceKind::Printer },
                driver: printer.as_ref().map(|p| p.driver.clone()),
                document_formats: printer.map(|p| p.document_formats),
                media: media.map(stock).transpose()?,
            })
        })
        .collect()
}
