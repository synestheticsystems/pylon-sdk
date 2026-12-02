//! The operator supplies its own catalog; no private vendor catalog ships here.
use koinon_pylon_protocol::Catalog;
pub(crate) type CatalogError = anyhow::Error;
pub(crate) fn catalog() -> Result<Catalog, CatalogError> {
    match std::env::var("PYLON_CATALOG_FILE") {
        Ok(path) => Ok(serde_json::from_slice(&std::fs::read(path)?)?),
        Err(std::env::VarError::NotPresent) => Ok(Catalog { media: vec![], fingerprints: vec![] }),
        Err(error) => Err(error.into()),
    }
}
