//! The nonces that tie a station's sign-in to the registry it signs in to, and under version 2 to
//! the station that asked for it, the rule by which a registry tells that a sign-in was made for
//! it, what a registry answers the sign-in with, and where a station asks to be registered.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use iroh_base::PublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    discovery::RegistryClaim,
    rest::{ListedSubScope, Person},
    EnvelopeRefused, InEnvelope, Name,
};

/// What the bytes of version 1's sign-in nonce begin with, so that no hash made of the same key
/// and seed for another purpose is ever such a nonce. Pylon 0.1.0's servers make it so, with no
/// zero byte after it and no number of a layout in it, and so it stays.
const STATION_NONCE_LABEL: &[u8] = b"koinon/pylon station sign-in nonce";

/// What the bytes of version 2's nonce, made from a registry's key and a station's, begin with: its
/// ASCII text, which ends with the number of the layout that follows, then a zero byte, so that no
/// label begins another and the nonce never begins as version 1's does.
const REGISTRY_NONCE_LABEL: &[u8] = b"koinon/pylon registry sign-in nonce 1\0";

/// What the bytes of the nonce of a sign-in whose registry the provider names begin with, laid out
/// as [`REGISTRY_NONCE_LABEL`] is, so that it never begins as either nonce made from a registry's
/// key does.
const PROVIDER_NAMED_NONCE_LABEL: &[u8] = b"koinon/pylon provider-named sign-in nonce 1\0";

/// The nonce a station's authorization request carries under version 1, when a person signs in to
/// the server whose key is `server`, which ties the ID token the provider issues to that server
/// alone. The provider writes the nonce into the token. A server that is handed the token makes the
/// nonce again from its own key and the `nonce_seed` handed over with it, so a token that a station
/// got while signing in to another server carries a nonce that does not match. Otherwise a server a
/// person signed in to could present their token to any server that trusts the same provider and
/// the same stations' client, and act as them there.
///
/// The nonce is the base64url text, without padding, of the SHA-256 of the bytes of
/// `koinon/pylon station sign-in nonce`, then the key's 32 bytes, then the seed's text. The seed
/// is a random value the station draws for each sign-in and hands to the server alone.
pub fn station_sign_in_nonce(server: &PublicKey, nonce_seed: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(STATION_NONCE_LABEL);
    hash.update(server.as_bytes());
    hash.update(nonce_seed.as_bytes());
    URL_SAFE_NO_PAD.encode(hash.finalize())
}

/// The nonce a station's authorization request carries under version 2 when it knows the registry
/// before it signs the person in: it ties the ID token to the registry whose key is `registry`,
/// as version 1's nonce does, and to the station whose key is `station`, which the registry knows
/// from the connection the token is handed over on. So a token that leaks with its seed, as into a
/// registry's request log, registers no other station there, and no other registry takes it.
///
/// It is the base64url text, without padding, of the SHA-256 of these bytes: the label
/// `koinon/pylon registry sign-in nonce 1` and a zero byte; the registry's key, its 32 bytes; the
/// station's key, likewise; then the seed: its length in bytes, as 4 bytes big-endian, then its
/// UTF-8 bytes.
pub fn registry_sign_in_nonce(registry: &PublicKey, station: &PublicKey, nonce_seed: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(REGISTRY_NONCE_LABEL);
    hash.update(registry.as_bytes());
    hash.update(station.as_bytes());
    hash.update((nonce_seed.len() as u32).to_be_bytes());
    hash.update(nonce_seed.as_bytes());
    URL_SAFE_NO_PAD.encode(hash.finalize())
}

/// The nonce a station's authorization request carries when the station does not yet know the
/// registry, because the identity provider names it in the ID token
/// ([`crate::discovery::REGISTRY_CLAIM`]): it ties the token to the station whose key is
/// `station`, and the claim ties it to the registry. It is the base64url text, without padding, of
/// the SHA-256 of these bytes, laid out as [`registry_sign_in_nonce`] lays its own out: the label
/// `koinon/pylon provider-named sign-in nonce 1` and a zero byte; the station's key; then the
/// seed.
pub fn provider_named_sign_in_nonce(station: &PublicKey, nonce_seed: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(PROVIDER_NAMED_NONCE_LABEL);
    hash.update(station.as_bytes());
    hash.update((nonce_seed.len() as u32).to_be_bytes());
    hash.update(nonce_seed.as_bytes());
    URL_SAFE_NO_PAD.encode(hash.finalize())
}

/// The rule by which the registry whose key is `registry` tells, under version 2, that an ID token
/// handed to it with `nonce_seed` on the connection of the station whose key is `station` was made
/// for that station's sign-in to it, and to no other registry, so that a registry a person signed
/// in to cannot act as them at another registry that trusts the same provider and the same
/// stations' client, and a leaked token registers no other station. `nonce` is the token's nonce,
/// and `claim` its [`crate::discovery::REGISTRY_CLAIM`], each None when the token carries none.
///
/// - A token whose claim names another registry's key is refused, whatever its nonce.
/// - A token whose claim names this registry's key is taken with the nonce made from the station's
///   key and the seed ([`provider_named_sign_in_nonce`]) or with the one made from this registry's
///   key as well ([`registry_sign_in_nonce`]).
/// - A token without the claim is taken with the nonce made from this registry's key, the
///   station's and the seed ([`registry_sign_in_nonce`]) alone.
///
/// Version 1 keeps its own rule: a token carries the nonce [`station_sign_in_nonce`] makes from
/// the server's key and the seed, as Pylon 0.1.0's servers take one.
pub fn check_sign_in_binding(
    registry: &PublicKey,
    station: &PublicKey,
    nonce: Option<&str>,
    claim: Option<&RegistryClaim>,
    nonce_seed: &str,
) -> Result<(), SignInBindingRefused> {
    if claim.is_some_and(|claim| claim.key.public_key() != registry) {
        return Err(SignInBindingRefused::OtherRegistry);
    }
    if nonce == Some(registry_sign_in_nonce(registry, station, nonce_seed).as_str())
        || (claim.is_some() && nonce == Some(provider_named_sign_in_nonce(station, nonce_seed).as_str()))
    {
        Ok(())
    } else {
        Err(SignInBindingRefused::OtherNonce)
    }
}

/// Why a registry refused an ID token as one not made for a sign-in to it. It answers the sign-in
/// as `credential_refused`, and the person signs in again.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignInBindingRefused {
    /// The token's claim names another registry.
    #[error("the sign-in was made for another registry, which the token names")]
    OtherRegistry,
    /// The token's nonce is none that this registry makes from the station's key and the seed it
    /// was handed.
    #[error("the token does not carry this sign-in's nonce")]
    OtherNonce,
}

/// The answer to a station's sign-in, [`crate::RequestToServer::SignIn`] under version 1 and
/// [`crate::RequestToRegistry::SignIn`] under version 2: who signed in, and where they may register
/// the station. Under version 1 the station shows the person the server's name and asks them
/// whether to register and update their devices there, in which scope and sub-scope. Under
/// version 2 it asks them whether to share the devices on the computer with the application they
/// chose, and lists the places to register the station in under its question. Under version 2 the
/// person is the Commons' `SignedInPerson`, and each place the Commons' `Scope` it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignInChecked {
    pub person: Person,
    /// Every scope the person is a member of, by name. Empty for a person who is a member of
    /// none, who may name a first scope instead.
    pub scopes: Vec<ScopeChoice>,
}

/// The answer to a sign-in under version 2, read from the bytes of its frame.
impl InEnvelope for SignInChecked {
    fn envelope_with_id(&self, id: ankurah_commons::property::Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        use crate::connection::envelope::{answer, entity, malformed};
        use ankurah::{property::Ref, EntityId};
        use ankurah_commons::{envelope::EntityRows, graph::DynEdge, scopes::Scope};
        use koinon_commons::registry::{Registrable, ScopeChoices, SignedInPerson};
        let mut rows = EntityRows::builder();
        let mut nodes = std::collections::BTreeMap::new();
        for scope in &self.scopes {
            let parent = entity(&scope.id)?;
            nodes.insert(parent, (scope.name.clone(), scope.whole_scope));
            for sub in &scope.sub_scopes {
                nodes.entry(entity(&sub.id)?).or_insert((sub.name.clone(), true));
            }
        }
        for (id, (title, registrable)) in nodes {
            rows.push(Some(id), (Scope { title }, registrable.then_some(Registrable {}))).map_err(malformed)?;
        }
        let kind = entity("r2kgy3aQrDNO1eu0dM2Y7lTJs8GeQ3kQkCuxar0rZmE")?;
        for scope in &self.scopes {
            for sub in &scope.sub_scopes {
                rows.push(Some(EntityId::random()), DynEdge { from: entity(&sub.id)?, to: entity(&scope.id)?, kind: Ref::new(kind) })
                    .map_err(malformed)?;
            }
        }
        answer(
            id,
            (SignedInPerson { name: self.person.name.clone(), email: self.person.email.clone() }, ScopeChoices { scopes: rows.build() }),
        )
    }
    fn read(received: &[u8]) -> Result<Self, EnvelopeRefused> {
        use crate::connection::envelope::{entity, malformed, read_answer};
        use ankurah_commons::{envelope::Limits, graph::DynEdge, scopes::Scope};
        use koinon_commons::registry::{Registrable, ScopeChoices, SignedInPerson};
        let (person, choices): (SignedInPerson, ScopeChoices) = read_answer(received)?;
        let rows = choices.scopes.decode(&Limits::default()).map_err(malformed)?;
        let mut scopes = std::collections::BTreeMap::new();
        let mut edges = Vec::new();
        let kind = entity("r2kgy3aQrDNO1eu0dM2Y7lTJs8GeQ3kQkCuxar0rZmE")?;
        for row in rows.iter() {
            let (scope, registrable, edge) = row.get::<(Option<Scope>, Option<Registrable>, Option<DynEdge>)>()?;
            match (scope, edge) {
                (Some(scope), None) => {
                    let id = row.entity_id().ok_or_else(|| malformed("scope row lacks an id"))?;
                    if scopes
                        .insert(
                            id,
                            ScopeChoice { id: id.to_base64(), name: scope.title, whole_scope: registrable.is_some(), sub_scopes: vec![] },
                        )
                        .is_some()
                    {
                        return Err(malformed("repeated scope"));
                    }
                }
                (None, Some(edge)) if edge.kind.id() == kind && registrable.is_none() => edges.push(edge),
                _ => return Err(malformed("invalid scope row")),
            }
        }
        for edge in &edges {
            let child = scopes.get(&edge.from).ok_or_else(|| malformed("scope edge has no child"))?;
            let listed = ListedSubScope { id: child.id.clone(), name: child.name.clone() };
            scopes.get_mut(&edge.to).ok_or_else(|| malformed("scope edge has no parent"))?.sub_scopes.push(listed);
        }
        // Scope graphs can have several parents, but never a cycle.
        fn visit(
            node: ankurah::EntityId,
            edges: &[DynEdge],
            visiting: &mut std::collections::HashSet<ankurah::EntityId>,
            done: &mut std::collections::HashSet<ankurah::EntityId>,
        ) -> bool {
            if done.contains(&node) {
                return true;
            }
            if !visiting.insert(node) {
                return false;
            }
            if edges.iter().filter(|e| e.from == node).any(|e| !visit(e.to, edges, visiting, done)) {
                return false;
            }
            visiting.remove(&node);
            done.insert(node);
            true
        }
        let mut done = std::collections::HashSet::new();
        for id in scopes.keys() {
            if !visit(*id, &edges, &mut std::collections::HashSet::new(), &mut done) {
                return Err(malformed("scope graph contains a cycle"));
            }
        }
        let mut scopes: Vec<_> = scopes.into_values().collect();
        scopes.sort_by(|a, b| (&a.name, &a.id).cmp(&(&b.name, &b.id)));
        for scope in &mut scopes {
            scope.sub_scopes.sort_by(|a, b| (&a.name, &a.id).cmp(&(&b.name, &b.id)));
        }
        Ok(Self { person: Person { name: person.name, email: person.email }, scopes })
    }
}

/// A scope the person who signed in is a member of, in which they may register the station.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeChoice {
    pub id: String,
    pub name: String,
    /// Whether the person is a member of the scope as a whole, and so may register the station
    /// in the whole scope as well as in any of its sub-scopes. A person who is a member of
    /// sub-scopes alone may register it only in one of those.
    pub whole_scope: bool,
    /// The sub-scopes the person may register the station in: all of the scope's when they are
    /// a member of the whole scope, and otherwise those they are a member of.
    pub sub_scopes: Vec<ListedSubScope>,
}

/// Where the person who signed in chose to register the station.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RegistrationScope {
    /// A scope of the sign-in's answer, by its id: as a whole when `sub_scope` is None, or
    /// else the sub-scope of it with that id.
    Listed { id: String, sub_scope: Option<String> },
    /// A first scope, which the server makes with this name and with the person as its
    /// member: how a person who is a member of no scope registers a station.
    First { name: Name },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::public_key_from_text;
    use iroh_base::SecretKey;
    use serde_json::json;

    /// A seed of the length a station draws: 32 random bytes as base64url text.
    const SEED: &str = "kV3pQ8sN1xR6tB0yW4zH7mC2fJ9dL5gA8eU3oI1nT6c";

    // The key is the public key of RFC 8032's first test vector, and the nonce was worked out
    // apart from this code, from the recipe the function's documentation gives.
    #[test]
    fn a_nonce_is_the_hash_of_the_label_the_servers_key_and_the_seed() {
        let server = public_key_from_text("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
        assert_eq!(station_sign_in_nonce(&server, SEED), "qQZekciCFxpnBHqaZN9vxftkuJM_ZbJkEbKXngFntCk");
    }

    #[test]
    fn a_nonce_made_for_one_server_or_seed_is_not_that_of_another() {
        let (server, other) = (SecretKey::from_bytes(&[7; 32]).public(), SecretKey::from_bytes(&[8; 32]).public());
        let nonce = station_sign_in_nonce(&server, SEED);
        assert_ne!(station_sign_in_nonce(&other, SEED), nonce);
        assert_ne!(station_sign_in_nonce(&server, "another seed"), nonce);
    }

    // A label that began with another, followed by 32 bytes that read as a key, would make one
    // nonce equal to the other for that key.
    #[test]
    fn no_label_of_a_nonce_begins_with_another() {
        let labels = [STATION_NONCE_LABEL, REGISTRY_NONCE_LABEL, PROVIDER_NAMED_NONCE_LABEL];
        for (index, label) in labels.iter().enumerate() {
            for (other_index, other) in labels.iter().enumerate() {
                assert!(
                    index == other_index || !other.starts_with(label),
                    "{:?} begins {:?}",
                    String::from_utf8_lossy(other),
                    String::from_utf8_lossy(label)
                );
            }
        }
    }

    #[test]
    fn the_answer_to_a_sign_in_has_this_json_shape() {
        let checked = SignInChecked {
            person: Person { name: Some("Ada Lovelace".into()), email: Some("ada@example.com".into()) },
            scopes: vec![ScopeChoice {
                id: "c2NvcGUtYWNtZS0wMDAwMDAwMDAwMDAwMDAwMDAwMDA".into(),
                name: "Acme".into(),
                whole_scope: false,
                sub_scopes: vec![ListedSubScope { id: "c3ViLXNjb3BlLWVhc3QtMDAwMDAwMDAwMDAwMDAwMDA".into(), name: "East".into() }],
            }],
        };
        let value = json!({
            "person": { "name": "Ada Lovelace", "email": "ada@example.com" },
            "scopes": [{
                "id": "c2NvcGUtYWNtZS0wMDAwMDAwMDAwMDAwMDAwMDAwMDA",
                "name": "Acme",
                "whole_scope": false,
                "sub_scopes": [{ "id": "c3ViLXNjb3BlLWVhc3QtMDAwMDAwMDAwMDAwMDAwMDA", "name": "East" }],
            }],
        });
        assert_eq!(serde_json::to_value(&checked).unwrap(), value);
        assert_eq!(serde_json::from_value::<SignInChecked>(value).unwrap(), checked);
    }

    #[test]
    fn a_registration_scope_is_a_listed_scope_or_a_first_scopes_name() {
        let listed = RegistrationScope::Listed { id: "c2NvcGU".into(), sub_scope: Some("c3ViLXNjb3Bl".into()) };
        assert_eq!(serde_json::to_value(&listed).unwrap(), json!({ "listed": { "id": "c2NvcGU", "sub_scope": "c3ViLXNjb3Bl" } }));

        let first = RegistrationScope::First { name: Name::new("Acme").unwrap() };
        assert_eq!(serde_json::to_value(&first).unwrap(), json!({ "first": { "name": "Acme" } }));
    }

    #[test]
    fn a_first_scope_without_a_name_or_a_scope_with_a_field_it_does_not_define_does_not_read() {
        for refused in [
            json!({ "first": { "name": " " } }),
            json!({ "first": { "name": "Acme", "extra": 1 } }),
            json!({ "listed": { "id": "c2NvcGU", "sub_scope": null, "extra": 1 } }),
        ] {
            assert!(serde_json::from_value::<RegistrationScope>(refused.clone()).is_err(), "{refused}");
        }
    }
}
