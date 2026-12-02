use super::{ApplicationKey, EndpointKey};
use crate::rest::SignedStatement;
use iroh_base::SecretKey;
pub(crate) fn application_secret() -> SecretKey {
    SecretKey::from_bytes(&[1; 32])
}
pub(crate) fn application() -> ApplicationKey {
    ApplicationKey::new(application_secret().public())
}
pub(crate) fn endpoint(seed: u32) -> EndpointKey {
    let mut bytes = [2; 32];
    bytes[..4].copy_from_slice(&seed.to_be_bytes());
    EndpointKey::new(SecretKey::from_bytes(&bytes).public())
}
pub(crate) fn station() -> EndpointKey {
    endpoint(1_000_000)
}
pub(crate) fn statement(content: Vec<u8>) -> SignedStatement {
    SignedStatement { content }
}
