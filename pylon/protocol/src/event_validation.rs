//! Bounded inspection of the LWW writes in an Ankurah event.
//!
//! Receivers authorize each entity and its component membership against local state before
//! importing. The genesis attestation proves possession of an application's ownership key;
//! it grants no access by itself.
use ankurah::{
    proto::{Attestation, Attested, BackendOperation, Event, PropertyId},
    value::Value,
    EntityId, Model, ModelId,
};
use bincode::Options;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const MAX_OPERATION_BYTES: u64 = 1024 * 1024;
#[derive(Deserialize, Serialize)]
struct LwwOperation {
    version: u8,
    data: Vec<u8>,
}
#[derive(Debug, thiserror::Error)]
pub enum InvalidEvent {
    #[error("the event is structurally invalid: {0}")]
    Structure(String),
    #[error("the event uses an unsupported backend")]
    Backend,
    #[error("the event uses an unsupported LWW operation version")]
    Version,
    #[error("the LWW operation is malformed or exceeds its byte limit")]
    Encoding,
    #[error("the LWW operation repeats a property")]
    DuplicateProperty,
    #[error("the component does not declare the required minted definition")]
    Definition,
    #[error("the principal genesis has no valid proof from its declared owner")]
    PrincipalProof,
}

const PRINCIPAL_GENESIS_DOMAIN: &[u8] = b"org.koinon.pylon.principal-genesis.v1\0";

fn principal_proof_message(event: &Event) -> Result<Vec<u8>, InvalidEvent> {
    event.validate_structure().map_err(|e| InvalidEvent::Structure(e.to_string()))?;
    if !event.is_entity_create() {
        return Err(InvalidEvent::PrincipalProof);
    }
    Ok([PRINCIPAL_GENESIS_DOMAIN, event.id().as_bytes()].concat())
}

/// Prove ownership of this exact genesis without trusting its relay. The receiver must also
/// validate Principal/KeyOwnership and require a separately authorized grant to the principal.
pub fn attest_principal_genesis(event: &Event, key: &iroh_base::SecretKey) -> Result<Attestation, InvalidEvent> {
    let signature = key.sign(&principal_proof_message(event)?).to_bytes();
    Ok(Attestation([PRINCIPAL_GENESIS_DOMAIN, signature.as_slice()].concat()))
}

/// Check a versioned, domain-separated proof against the owner declared by the genesis.
/// The fixed signature shape and attestation-count bound keep verification work bounded.
pub fn verify_principal_genesis(event: &Attested<Event>, owner: &iroh_base::PublicKey) -> Result<(), InvalidEvent> {
    if event.attestations.len() > 8 {
        return Err(InvalidEvent::PrincipalProof);
    }
    let message = principal_proof_message(&event.payload)?;
    for attestation in event.attestations.iter() {
        let Some(bytes) = attestation.0.strip_prefix(PRINCIPAL_GENESIS_DOMAIN) else {
            continue;
        };
        let Ok(bytes) = <&[u8; 64]>::try_from(bytes) else {
            continue;
        };
        if owner.verify(&message, &iroh_base::Signature::from_bytes(bytes)).is_ok() {
            return Ok(());
        }
    }
    Err(InvalidEvent::PrincipalProof)
}
/// Reads every property write without silently accepting an unknown backend or encoding version.
pub fn written(event: &Event) -> Result<Vec<(PropertyId, Option<Value>)>, InvalidEvent> {
    event.validate_structure().map_err(|e| InvalidEvent::Structure(e.to_string()))?;
    let mut writes = Vec::new();
    for (backend, operations) in event.operations().backends() {
        if backend != "lww" {
            return Err(InvalidEvent::Backend);
        }
        for operation in operations {
            writes.extend(lww_values(operation)?);
        }
    }
    Ok(writes)
}
pub fn lww_values(operation: &BackendOperation) -> Result<Vec<(PropertyId, Option<Value>)>, InvalidEvent> {
    let options = || bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes().with_limit(MAX_OPERATION_BYTES);
    let LwwOperation { version, data } = options().deserialize(&operation.diff).map_err(|_| InvalidEvent::Encoding)?;
    if version != 2 {
        return Err(InvalidEvent::Version);
    }
    // A map and a sequence of pairs have the same bincode representation; retaining the pairs
    // lets us reject duplicate keys instead of silently keeping one of their values.
    let values: Vec<(PropertyId, Option<Value>)> = options().deserialize(&data).map_err(|_| InvalidEvent::Encoding)?;
    let mut seen = BTreeSet::new();
    if values.iter().any(|(property, _)| !seen.insert(*property)) {
        return Err(InvalidEvent::DuplicateProperty);
    }
    Ok(values)
}
pub fn model_id<M: Model>() -> Result<ModelId, InvalidEvent> {
    Ok(ModelId::EntityId(definition(M::descriptor().explicit_id)?))
}
pub fn property_id<M: Model>(field: &str) -> Result<PropertyId, InvalidEvent> {
    Ok(PropertyId::EntityId(definition(M::descriptor().field_by_name(field).and_then(|p| p.explicit_id))?))
}
pub fn properties<M: Model>() -> Result<BTreeSet<PropertyId>, InvalidEvent> {
    M::descriptor().properties.iter().map(|p| definition(p.explicit_id).map(PropertyId::EntityId)).collect()
}
fn definition(value: Option<&str>) -> Result<EntityId, InvalidEvent> {
    value.and_then(|v| EntityId::from_base64(v).ok()).ok_or(InvalidEvent::Definition)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn principal_proof_binds_the_owner_exact_genesis_and_domain() {
        let key = iroh_base::SecretKey::from_bytes(&[7; 32]);
        let event = Event::genesis_from_parts([1; 32], 42, Default::default());
        let proof = attest_principal_genesis(&event, &key).unwrap();
        let mut attested = Attested::opt(event.clone(), Some(proof));
        verify_principal_genesis(&attested, &key.public()).unwrap();
        assert!(verify_principal_genesis(&attested, &iroh_base::SecretKey::from_bytes(&[8; 32]).public()).is_err());
        attested.payload = Event::genesis_from_parts([2; 32], 42, Default::default());
        assert!(verify_principal_genesis(&attested, &key.public()).is_err());
        let raw_signature = key.sign(event.id().as_bytes()).to_bytes();
        attested = Attested::opt(event, Some(Attestation([PRINCIPAL_GENESIS_DOMAIN, raw_signature.as_slice()].concat())));
        assert!(verify_principal_genesis(&attested, &key.public()).is_err());
        let proof = attest_principal_genesis(&attested.payload, &key).unwrap();
        attested.attestations.0 = vec![proof; 9];
        assert!(verify_principal_genesis(&attested, &key.public()).is_err());
    }

    #[test]
    fn exact_encoding_rejects_trailing_duplicate_and_future_values() {
        let property = PropertyId::EntityId(EntityId::from_bytes([7; 32]));
        let pairs = vec![(property, Some(Value::String("hello".into())))];
        let encode = |version, pairs: &Vec<(PropertyId, Option<Value>)>| BackendOperation {
            diff: bincode::serialize(&LwwOperation { version, data: bincode::serialize(pairs).unwrap() }).unwrap(),
        };
        assert_eq!(lww_values(&encode(2, &pairs)).unwrap(), pairs);
        assert!(matches!(lww_values(&encode(3, &pairs)), Err(InvalidEvent::Version)));
        let mut duplicate = pairs.clone();
        duplicate.extend(pairs.clone());
        assert!(matches!(lww_values(&encode(2, &duplicate)), Err(InvalidEvent::DuplicateProperty)));
        let mut extra = encode(2, &pairs);
        extra.diff.push(0);
        assert!(matches!(lww_values(&extra), Err(InvalidEvent::Encoding)));
    }
}
