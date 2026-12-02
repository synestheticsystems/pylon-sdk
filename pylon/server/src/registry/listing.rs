//! What a person or a key reaches, as the scope listing gives it: each scope, the sub-scopes
//! reached in it, and the stations that serve them with the devices they offer.
//!
//! Under koinon/pylon/1 a station's key has one grant here, so each grant is one station. Under
//! koinon/pylon/2 a station holds a grant for each of the registry's applications it shares with,
//! and the listing first keeps the grants of the application the credential acts for
//! (`Credential::acting`), then lists each station once in each scope those grants serve, naming
//! in `shares_with` only the applications the credential may see: a caller acting for Acme never
//! learns of the station's grant for another application, and a station listed for two is not
//! listed twice.

use ankurah::{Context, EntityId, View};
use koinon_commons::devices::{DeviceView, MediaView, PrinterView, ScaleView};
use koinon_pylon_model::registry::ScopeMember;
use koinon_pylon_protocol::{
    rest::{DeviceKind, ListedDevice, ListedScope, ListedStation, ListedSubScope, LoadedStock, ScopeListing},
    StockSide,
};
use tracing::warn;

use super::{registrations, scopes};
use crate::{
    records::{component, is_closed, query, StoreError},
    stations::ConnectedStations,
};

/// What `placements`, a person's memberships or a key's placement, reach, in the order of the
/// scopes' names, each scope's stations in the order of theirs.
pub(crate) async fn listing(
    context: &Context,
    placements: &[ScopeMember],
    connected: &ConnectedStations,
    registry: &super::hosting::RegistryIdentity,
) -> Result<ScopeListing, StoreError> {
    let graph = crate::reach::ScopeGraph::load(context).await?;
    let mut scopes = Vec::new();
    for reached in scopes::reached(context, placements).await? {
        let mut stations = Vec::new();
        for registration in registrations::open_in_scope_for(context, reached.scope.id, registry.principal).await? {
            if !reached.is_served_by(&registration.placement, &graph) {
                continue;
            }
            // A station is listed once its record has arrived, which it pushes when it registers.
            let Some(station) = registrations::serving_station(context, &registration).await? else { continue };
            stations.push(ListedStation {
                id: station.id().to_base64(),
                key: Some(registration.key.clone()),
                name: station.name()?,
                connected: connected.is_connected(&registration.key),
                shares_with: registration.grant.map(|_| vec![koinon_pylon_protocol::authority::ApplicationKey::new(registry.key.public())]),
                devices: devices(context, station.id()).await?,
            });
        }
        stations.sort_by(|one, other| one.name.cmp(&other.name));
        let sub_scopes =
            reached.sub_scopes.into_iter().map(|sub_scope| ListedSubScope { id: sub_scope.id.to_base64(), name: sub_scope.name }).collect();
        scopes.push(ListedScope {
            id: reached.scope.id.to_base64(),
            name: reached.scope.name,
            whole_scope: reached.whole,
            sub_scopes,
            stations,
        });
    }
    Ok(ScopeListing { scopes })
}

/// The devices the station `station` offers and has not retired, in the order of their names.
/// A device the station has described as neither a printer nor a scale is not listed.
async fn devices(context: &Context, station: EntityId) -> Result<Vec<ListedDevice>, StoreError> {
    let found: Vec<DeviceView> = context.fetch(query("station = ?", [station.into()])?).await?;
    let mut devices = Vec::with_capacity(found.len());
    for device in found {
        if is_closed(device.entity())? {
            continue;
        }
        let (id, name) = (device.id().to_base64(), device.name()?);
        if let Some(printer) = component::<PrinterView>(device.entity())? {
            let media = component::<MediaView>(device.entity())?.map(|media| loaded_stock(&media)).transpose()?.flatten();
            let (driver, document_formats) = (Some(printer.driver()?), Some(printer.document_formats()?));
            devices.push(ListedDevice { id, name, kind: DeviceKind::Printer, driver, document_formats, media });
        } else if component::<ScaleView>(device.entity())?.is_some() {
            devices.push(ListedDevice { id, name, kind: DeviceKind::Scale, driver: None, document_formats: None, media: None });
        }
    }
    devices.sort_by(|one, other| one.name.cmp(&other.name));
    Ok(devices)
}

/// The stock a printer's `Media` says it is loaded with. The model asks for sides greater than
/// zero; a station that wrote a side of zero broke that rule, and its printer is listed as
/// loaded with nothing anyone has said, rather than failing the whole listing. The warning
/// names the printer.
fn loaded_stock(media: &MediaView) -> Result<Option<LoadedStock>, StoreError> {
    let width = media.width()?.meters() * 1000.0;
    let height = media.height()?.map(|height| height.meters() * 1000.0);
    match (StockSide::from_millimeters(width), height.map(StockSide::from_millimeters).transpose()) {
        (Ok(width_mm), Ok(height_mm)) => Ok(Some(LoadedStock { name: media.name()?, width_mm, height_mm })),
        _ => {
            warn!(printer = %media.id().to_base64(), width, ?height, "a printer's stock has a side of no length, so its stock is not listed");
            Ok(None)
        }
    }
}
