//! The rules under which the web app's node reads the server's records, which the server's node
//! stores so that the web app's node can sync them. They are kept in `policy.json` beside the
//! server and compiled into it, so that the file in the repository is what the server enforces.

use std::collections::{BTreeMap, BTreeSet};

use ankurah::{storage::StorageEngine, Context, Node};
use ankurah_jwt_auth::{AuthError, JwtAgent, JwtContext, JwtKeys, JwtVerificationKeyView, PolicyConfig, SigningKeys};

use crate::records::StoreError;

/// The policy file, as compiled into the server.
const POLICY: &str = include_str!("../../policy.json");

/// Why the server's policy was not stored.
#[derive(Debug, thiserror::Error)]
pub(crate) enum PolicyError {
    #[error("policy.json does not read as a policy: {0}")]
    Unreadable(#[from] serde_json::Error),
    #[error("the session key's public half could not be written: {0}")]
    Key(#[from] AuthError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("the node did not store the policy: {0}")]
    NotStored(#[source] anyhow::Error),
}

/// The rules of the policy file.
pub(super) fn rules() -> Result<PolicyConfig, PolicyError> {
    Ok(serde_json::from_str(POLICY)?)
}

/// Stores `rules` in `node`, with the public half of `session_keys` as the key that verifies
/// session tokens, unless the node holds those rules under that key already. Storing a policy
/// retires the rules before it and writes new ones, so a restart with the same policy file
/// writes nothing, and the store does not grow with each start.
pub(super) async fn install<SE>(
    agent: &JwtAgent,
    node: &Node<SE, JwtAgent>,
    session_keys: &SigningKeys,
    rules: &PolicyConfig,
) -> Result<(), PolicyError>
where
    SE: StorageEngine + Send + Sync + 'static,
{
    // The node waits for a stored policy before it takes any context's request, so this reads
    // through a context made before then, as the agent itself does.
    let context = Context::new_weak(node, JwtContext::system());
    let stored_keys: Vec<JwtVerificationKeyView> = context.fetch("true").await.map_err(StoreError::from)?;
    if !stored_keys.is_empty() {
        node.wait_ready().await.map_err(|error| PolicyError::NotStored(error.into()))?;
        let verifying_key = session_keys.public_key_pem()?;
        let same_key = stored_keys.iter().map(|stored| stored.public_key_pem()).all(|stored| stored.is_ok_and(|pem| pem == verifying_key));
        if same_key && Grants::of(&agent.config()) == Grants::of(rules) {
            return Ok(());
        }
        // A stored key other than this server's has left the agent able only to verify, and it
        // writes the key it holds into the policy it stores.
        agent.set_keys(JwtKeys::Signing(session_keys.clone()));
    }
    agent.set_policy(node, rules).await.map_err(PolicyError::NotStored)
}

/// What a policy grants, in a form that compares equal whenever two policies grant the same: a
/// node stores a role's privileges and a collection's scope rules without their order, and
/// keeps no role that grants nothing.
#[derive(Debug, PartialEq, Eq)]
struct Grants<'a> {
    roles: BTreeMap<&'a str, BTreeSet<&'a str>>,
    collections: BTreeMap<&'a str, CollectionGrants<'a>>,
}

#[derive(Debug, PartialEq, Eq)]
struct CollectionGrants<'a> {
    read: Option<&'a str>,
    retrieve: Option<&'a str>,
    write: Option<&'a str>,
    /// Each rule's filter, the privilege that lifts it, and whether it binds reads and writes.
    scopes: BTreeSet<(&'a str, Option<&'a str>, bool, bool)>,
}

impl<'a> Grants<'a> {
    fn of(config: &'a PolicyConfig) -> Self {
        let roles = config
            .roles
            .iter()
            .filter(|(_, privileges)| !privileges.is_empty())
            .map(|(role, privileges)| (role.as_str(), privileges.iter().map(String::as_str).collect()))
            .collect();
        let collections = config
            .collections
            .iter()
            .map(|(label, rules)| {
                let grants = CollectionGrants {
                    read: rules.read.as_deref(),
                    retrieve: rules.retrieve.as_deref(),
                    write: rules.write.as_deref(),
                    scopes: rules
                        .scope
                        .iter()
                        .map(|rule| {
                            (
                                rule.filter.as_str(),
                                rule.unless_privilege.as_deref(),
                                rule.applies_to.applies_to_reads(),
                                rule.applies_to.applies_to_writes(),
                            )
                        })
                        .collect(),
                };
                (label.as_str(), grants)
            })
            .collect();
        Grants { roles, collections }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{node::open, test_keys};
    use ankurah_jwt_auth::{ModelPolicyView, RuleStatus};
    use ankurah_storage_sqlite::SqliteStorageEngine;

    async fn active_rules(context: &Context) -> usize {
        let rules: Vec<ModelPolicyView> = context.fetch("true").await.unwrap();
        rules.iter().filter(|rule| rule.status().unwrap() == RuleStatus::Active).count()
    }

    // A collection whose label names no model the node holds would stay unbound, granting
    // nothing, so each must name one of the seeded models.
    #[tokio::test]
    async fn every_collection_of_the_policy_file_binds_to_a_model_of_the_seeded_node() {
        let (_node, context) = crate::node::tests::opened().await;
        let rules: Vec<ModelPolicyView> = context.fetch("true").await.unwrap();
        assert_eq!(rules.len(), super::rules().unwrap().collections.len());
        for rule in rules {
            assert!(rule.model().unwrap().id().is_some(), "{} names no model of the node", rule.label().unwrap());
        }
    }

    #[tokio::test]
    async fn a_restart_with_the_same_policy_stores_nothing_and_a_changed_policy_replaces_it() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("server.sqlite");
        let keys = test_keys::session_keys();
        let (node, context) = open(SqliteStorageEngine::open(&path).await.unwrap(), &keys).await.unwrap();
        let first = context.fetch::<ModelPolicyView>("true").await.unwrap().len();
        drop((context, node));

        let (node, context) = open(SqliteStorageEngine::open(&path).await.unwrap(), &keys).await.unwrap();
        assert_eq!(context.fetch::<ModelPolicyView>("true").await.unwrap().len(), first, "the same policy again writes no rule");
        drop((context, node));

        // The server's next start, with one collection gone from its policy file.
        let mut changed = rules().unwrap();
        changed.collections.remove("jobs.print_job");
        let agent = JwtAgent::new_ephemeral();
        agent.set_keys(JwtKeys::Signing(keys.clone()));
        let node = Node::new_durable(std::sync::Arc::new(SqliteStorageEngine::open(&path).await.unwrap()), agent.clone());
        node.system.wait_system_ready().await.unwrap();
        install(&agent, &node, &keys, &changed).await.unwrap();
        let context = node.context_async(JwtContext::system()).await.unwrap();
        assert_eq!(active_rules(&context).await, first - 1, "the changed rules replace the stored ones");
    }

    // What the web app's node reads through a person's session, as the policy confines it: their
    // own membership and principal and not another's, scopes, and no API key, whose record holds
    // the digest of its secret.
    #[tokio::test]
    async fn a_person_reads_their_own_membership_and_principal_every_scope_and_no_api_key() {
        use crate::registry::{keys, scopes};
        use ankurah::property::Ref;
        use ankurah_commons::identity::{Principal, PrincipalKind, PrincipalView};
        use ankurah_jwt_auth::JwtClaims;
        use koinon_pylon_model::{
            access::{ApiKeyView, MembershipView},
            registry::{ScopeMember, ScopeView},
        };
        use koinon_pylon_protocol::Name;

        let (node, context) = crate::node::tests::opened().await;
        let transaction = context.begin();
        let principal = |name: &str| Principal { kind: PrincipalKind::Human, handle: name.into(), display_name: name.into() };
        let person = transaction.create(&principal("Ada")).await.unwrap().id();
        let other = transaction.create(&principal("Grace")).await.unwrap().id();
        transaction.commit().await.unwrap();
        let acme = scopes::make_scope(&context, &Name::new("Acme").unwrap(), person).await.unwrap();
        scopes::make_scope(&context, &Name::new("Other").unwrap(), other).await.unwrap();
        let whole = ScopeMember { scope: Ref::new(acme.id) };
        keys::issue(&context, &Name::new("Warehouse").unwrap(), whole, person).await.unwrap();
        let claims = JwtClaims {
            sub: person.to_base64(),
            roles: vec!["person".into()],
            email: String::new(),
            name: None,
            custom: serde_json::Map::new(),
        };
        let token = test_keys::session_keys().sign(&claims, ankurah_jwt_auth::Duration::from_hours(1)).unwrap();
        let as_person = node.context_async(JwtContext::from_claims(claims, token)).await.unwrap();

        let memberships: Vec<MembershipView> = as_person.fetch("true").await.unwrap();
        assert_eq!(memberships.iter().map(|membership| membership.principal().unwrap().id()).collect::<Vec<_>>(), [person]);
        let principals: Vec<PrincipalView> = as_person.fetch("true").await.unwrap();
        assert_eq!(principals.iter().map(|principal| principal.id()).collect::<Vec<_>>(), [person]);
        assert_eq!(as_person.fetch::<ScopeView>("true").await.unwrap().len(), 2, "every scope is readable, as the README says");
        assert!(as_person.fetch::<ApiKeyView>("true").await.unwrap().is_empty());
    }

    #[test]
    fn grants_compare_without_the_order_of_privileges_or_scope_rules() {
        let config = |json: &str| -> PolicyConfig { serde_json::from_str(json).unwrap() };
        let one = config(
            r#"{ "roles": { "a": ["x", "y"], "b": [] }, "collections": { "c": { "read": "x", "scope": [
                { "filter": "f = 1" }, { "filter": "g = 2", "applies_to": "read" } ] } } }"#,
        );
        let other = config(
            r#"{ "roles": { "a": ["y", "x"] }, "collections": { "c": { "read": "x", "scope": [
                { "filter": "g = 2", "applies_to": "read" }, { "filter": "f = 1" } ] } } }"#,
        );
        assert_eq!(Grants::of(&one), Grants::of(&other));
        let narrower =
            config(r#"{ "roles": { "a": ["y", "x"] }, "collections": { "c": { "read": "x", "scope": [ { "filter": "f = 1" } ] } } }"#);
        assert_ne!(Grants::of(&one), Grants::of(&narrower));
    }
}
