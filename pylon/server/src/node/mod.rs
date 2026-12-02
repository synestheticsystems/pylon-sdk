//! The server node, with local compiled definitions, idempotent data migration and the
//! policy under which the web app reads it.

mod policy;

use koinon_pylon_model::migration::LegacyNodeGrant;
use std::sync::Arc;

use ankurah::{
    error::{NodeHaltReason, NodeReadinessError},
    storage::StorageEngine,
    Context, Node,
};
use ankurah_commons::{
    identity::{IdentityBinding, Principal},
    records::{Closed, Created},
};
use ankurah_jwt_auth::{JwtAgent, JwtContext, JwtKeys, SigningKeys};
use koinon_commons::devices::{Device, Media, Printer, Scale, Station};
use koinon_pylon_model::{
    access::{ApiKey, Membership},
    jobs::{DeviceTask, PrintJob},
    registry::{Scope, ScopeMember, StationAssignment},
};

pub(crate) use policy::PolicyError;

use crate::records::StoreError;

/// Why the server's node did not open.
#[derive(Debug, thiserror::Error)]
pub(crate) enum OpenError {
    #[error("the store's system did not load: {0}")]
    System(#[from] NodeHaltReason),
    #[error("the store's system could not be created: {0}")]
    SystemCreation(#[source] anyhow::Error),
    #[error("stored records could not be upgraded: {0:#}")]
    Migration(#[source] anyhow::Error),
    #[error("the access policy was not stored: {0}")]
    Policy(#[from] PolicyError),
    #[error("the node did not become ready: {0}")]
    Readiness(#[from] NodeReadinessError),
    #[error(transparent)]
    Binding(#[from] StoreError),
}

/// Opens the server's node on `engine`, creating its system when the store holds none, and
/// answers it with the context the server reads and writes its records through, which no
/// policy limits. The node's policy agent checks the requests the web app's node sends with
/// the session tokens `session_keys` signs.
pub(crate) async fn open<SE>(engine: SE, session_keys: &SigningKeys) -> Result<(Node<SE, JwtAgent>, Context), OpenError>
where
    SE: StorageEngine + Send + Sync + 'static,
{
    // The agent enforces the rules the node stores, which `policy::install` writes from the
    // repository's policy file; it holds no rules of its own until they have loaded.
    let agent = JwtAgent::new_ephemeral();
    agent.set_keys(JwtKeys::Signing(session_keys.clone()));
    let node = Node::new_durable(Arc::new(engine), agent.clone());
    node.system.wait_loaded().await?;
    if node.system.root().is_none() {
        node.system.create().await.map_err(OpenError::SystemCreation)?;
    }
    node.system.wait_system_ready().await?;
    let privileged = Context::new_weak(&node, JwtContext::system());
    let migrated = koinon_pylon_model::migration::upgrade_registry(&privileged).await.map_err(OpenError::Migration)?;
    for id in migrated.invalid_media {
        tracing::warn!(%id,"historical stock dimensions are invalid; retained original record without projecting stock");
    }
    bind_models(&privileged).await?;
    policy::install(&agent, &node, session_keys, &policy::rules()?).await?;
    let context = node.context_async(JwtContext::system()).await?;
    Ok((node, context))
}

/// Binds every model the server reads or writes to its minted definition, so that a record's
/// other components read without a query of their own, and so that a binding failure
/// stops the server at start rather than at the first request.
async fn bind_models(context: &Context) -> Result<(), StoreError> {
    context.resolve_model_id::<ankurah_commons::graph::DynEdge>().await?;
    context.resolve_model_id::<ankurah_commons::identity::KeyOwnership>().await?;
    context.resolve_model_id::<ankurah_commons::authority::Grant>().await?;
    context.resolve_model_id::<koinon_commons::registry::Registration>().await?;
    context.resolve_model_id::<koinon_commons::authority::ForApplication>().await?;
    context.resolve_model_id::<Principal>().await?;
    context.resolve_model_id::<IdentityBinding>().await?;
    context.resolve_model_id::<Created>().await?;
    context.resolve_model_id::<Closed>().await?;
    context.resolve_model_id::<ankurah_commons::records::Expiry>().await?;
    context.resolve_model_id::<Scope>().await?;
    context.resolve_model_id::<ScopeMember>().await?;
    context.resolve_model_id::<StationAssignment>().await?;
    context.resolve_model_id::<LegacyNodeGrant>().await?;
    context.resolve_model_id::<Membership>().await?;
    context.resolve_model_id::<ApiKey>().await?;
    context.resolve_model_id::<DeviceTask>().await?;
    context.resolve_model_id::<PrintJob>().await?;
    context.resolve_model_id::<Station>().await?;
    context.resolve_model_id::<Device>().await?;
    context.resolve_model_id::<Printer>().await?;
    context.resolve_model_id::<Scale>().await?;
    context.resolve_model_id::<Media>().await?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::test_keys;
    use ankurah::{
        core::connector::{PeerSender, SendError},
        proto::{AuthData, NodeMessage, NodeRequest, NodeRequestBody, NodeResponseBody, Presence, RequestId, PROTOCOL_VERSION},
        EntityId,
    };
    use ankurah_jwt_auth::{Duration, JwtClaims};
    use ankurah_storage_sqlite::SqliteStorageEngine;
    use koinon_pylon_protocol::rest::SESSION_REFUSED_ON_WEBSOCKET;
    use tokio::sync::mpsc;

    /// A server's node on an SQLite store in memory, opened as the server opens its own.
    pub(crate) async fn opened() -> (Node<SqliteStorageEngine, JwtAgent>, Context) {
        open(SqliteStorageEngine::open_in_memory().await.unwrap(), &test_keys::session_keys()).await.unwrap()
    }

    /// A node the server's node takes requests from, as it takes the web app's node's: the
    /// websocket server hands it each request that node sends, and carries its answer back
    /// unchanged. The peer keeps each answer to read.
    struct Peer {
        id: EntityId,
        answers: mpsc::UnboundedReceiver<NodeMessage>,
    }

    /// Where the server's node sends what it sends the peer.
    #[derive(Clone)]
    struct ToPeer {
        id: EntityId,
        messages: mpsc::UnboundedSender<NodeMessage>,
    }

    impl PeerSender for ToPeer {
        fn send_message(&self, message: NodeMessage) -> Result<(), SendError> {
            self.messages.send(message).map_err(|_| SendError::ConnectionClosed)
        }

        fn recipient_node_id(&self) -> EntityId {
            self.id
        }

        fn cloned(&self) -> Box<dyn PeerSender> {
            Box::new(self.clone())
        }
    }

    impl Peer {
        /// A peer of `node`, presented to it as the web app's node presents itself.
        async fn of(node: &Node<SqliteStorageEngine, JwtAgent>) -> Peer {
            let (messages, answers) = mpsc::unbounded_channel();
            let id = EntityId::random();
            let presence = Presence { node_id: id, durable: false, system_root: None, protocol_version: PROTOCOL_VERSION };
            node.register_peer(presence, Box::new(ToPeer { id, messages })).await.unwrap();
            Peer { id, answers }
        }

        /// Asks `node` for no record, under the session token `token`, and answers with what
        /// the node answered. The node checks the token of every request but a read of its
        /// catalog before it reads what the request asks for.
        async fn ask(&mut self, node: &Node<SqliteStorageEngine, JwtAgent>, token: &str) -> NodeResponseBody {
            let request = NodeRequest { id: RequestId::new(), to: node.id, from: self.id, body: NodeRequestBody::Get { ids: Vec::new() } };
            node.handle_message(NodeMessage::Request { auth: vec![AuthData(token.as_bytes().to_vec())], request }).await.unwrap();
            match self.answers.recv().await {
                Some(NodeMessage::Response(response)) => response.body,
                other => panic!("the node sent {other:?} in answer"),
            }
        }
    }

    /// A person's session token, as the server mints one, signed by `keys`.
    fn session_token(keys: &SigningKeys) -> String {
        let claims = JwtClaims {
            sub: EntityId::from_bytes([5; 32]).to_base64(),
            roles: vec!["person".into()],
            email: String::new(),
            name: None,
            custom: serde_json::Map::new(),
        };
        keys.sign(&claims, Duration::from_hours(1)).unwrap()
    }

    // The web app signs a person out when the node refuses their session token, which it tells
    // from any other failure of a read by these words alone. They are Ankurah's, so a revision of
    // Ankurah that words the refusal otherwise fails here.
    #[tokio::test]
    async fn the_node_refuses_a_session_token_another_key_signed_in_the_words_the_web_app_reads() {
        let (node, _context) = opened().await;
        let mut peer = Peer::of(&node).await;
        let another_key = SigningKeys::from_pem(&test_keys::provider_key().private_pem).unwrap();

        let refused = peer.ask(&node, &session_token(&another_key)).await;
        let taken = peer.ask(&node, &session_token(&test_keys::session_keys())).await;

        assert!(matches!(&refused, NodeResponseBody::Error(answer) if answer.starts_with(SESSION_REFUSED_ON_WEBSOCKET)), "{refused:?}");
        assert!(matches!(taken, NodeResponseBody::Get(_)), "a token the server signed is taken: {taken:?}");
    }

    #[tokio::test]
    async fn a_store_opened_again_keeps_its_system_and_its_records() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("server.sqlite");
        let keys = test_keys::session_keys();

        let (node, context) = open(SqliteStorageEngine::open(&path).await.unwrap(), &keys).await.unwrap();
        let root = node.system.root_id();
        let transaction = context.begin();
        let scope = transaction.create(&Scope { title: "Acme".into() }).await.unwrap().id();
        transaction.commit().await.unwrap();
        drop((context, node));

        let (node, context) = open(SqliteStorageEngine::open(&path).await.unwrap(), &keys).await.unwrap();
        assert_eq!(node.system.root_id(), root, "the system the store holds is loaded, not made anew");
        let held: koinon_pylon_model::registry::ScopeView = context.get(scope).await.unwrap();
        assert_eq!(held.title().unwrap(), "Acme");
    }
}
