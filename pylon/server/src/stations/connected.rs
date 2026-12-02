//! The stations connected to the server now, each by the key its connection proves, so that a
//! caller's print or weigh goes down the connection its station dialled.

use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
};

use iroh::{endpoint::Connection, PublicKey};
use koinon_pylon_protocol::{public_key_from_text, CloseCode};

#[derive(Debug, Default)]
pub(crate) struct ConnectedStations {
    /// The lock is never held across an await.
    connections: Mutex<HashMap<PublicKey, Connection>>,
}

impl ConnectedStations {
    /// Keeps `connection` as its station's. A station holds one connection, so an older one it
    /// held is closed: the station has left it.
    pub fn insert(&self, connection: Connection) {
        if let Some(older) = self.connections().insert(connection.remote_id(), connection) {
            older.close(CloseCode::Replaced.code().into(), b"replaced by a newer connection");
        }
    }

    /// Forgets `connection`, unless a newer one from its station has taken its place.
    pub fn remove(&self, connection: &Connection) {
        let mut connections = self.connections();
        let key = connection.remote_id();
        if connections.get(&key).is_some_and(|kept| kept.stable_id() == connection.stable_id()) {
            connections.remove(&key);
        }
    }

    /// The connection of the station whose key's text is `key`, when it is connected.
    pub fn connection(&self, key: &str) -> Option<Connection> {
        let key = public_key_from_text(key).ok()?;
        self.connections().get(&key).cloned()
    }

    pub fn is_connected(&self, key: &str) -> bool {
        self.connection(key).is_some()
    }

    fn connections(&self) -> MutexGuard<'_, HashMap<PublicKey, Connection>> {
        // Each change to the map is one call that leaves it whole, so a panic while the lock was
        // held left nothing to repair.
        self.connections.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use iroh::{
        endpoint::{ConnectionError, VarInt},
        SecretKey,
    };
    use koinon_pylon_protocol::{read_frame, write_frame, HelloReply, Reply, RequestToServer, MAX_REPLY_LEN, MAX_REQUEST_TO_SERVER_LEN};

    use super::*;
    use crate::test_server::TestServer;

    // A station whose network changed dials again: the server keeps the newer connection, down
    // which the station's jobs then go, and closes the older one, saying why.
    #[tokio::test]
    async fn a_stations_newer_connection_takes_the_place_of_its_older_one_which_is_closed_as_replaced() {
        let server = TestServer::start().await;
        let secret_key = SecretKey::generate();
        let (_older_endpoint, older) = server.dial(secret_key.clone()).await;
        // The server answers a request on a connection only once it has kept it.
        let (mut send, mut recv) = older.open_bi().await.unwrap();
        write_frame(&mut send, &RequestToServer::Hello {}, MAX_REQUEST_TO_SERVER_LEN).await.unwrap();
        send.finish().unwrap();
        let answered: Reply<HelloReply> = read_frame(&mut recv, MAX_REPLY_LEN).await.unwrap();
        assert!(matches!(answered, Reply::Answer(_)));

        let (_newer_endpoint, newer) = server.dial(secret_key).await;

        let closed = tokio::time::timeout(Duration::from_secs(10), older.closed()).await.expect("the server closes the older connection");
        let replaced = VarInt::from_u32(CloseCode::Replaced.code());
        assert!(matches!(&closed, ConnectionError::ApplicationClosed(close) if close.error_code == replaced), "{closed:?}");
        assert!(newer.close_reason().is_none(), "{:?}", newer.close_reason());
    }
}
