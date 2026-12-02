//! What the server's tests read of the run of Pylon 0.1.0 that made their frozen files: its two
//! stations, by the ids and keys the run gave them, and the store its server left, so that every
//! test names the stations alike and opens the same store. That run, at the tag
//! `pylon-v0.1.0` (commit 6996308), was a test added to a scratch checkout of that commit beside
//! its end-to-end harness (`pylon/server/tests/with_a_station`), which ran the server's own binary
//! with the harness's stand-in identity provider, print system and scale, the station's library as
//! the station Pack bench 3, and the test itself as a second station, Pack bench 4. It fixed each
//! station's secret key, and Ankurah gave each record its id.
//!
//! `pylon-0.1.0/server.sqlite` is the SQLite file of that server's records once it had stopped,
//! whole. It holds the person Ada; her scopes Acme, with its sub-scope East, and Globex; Acme's key
//! Warehouse system, and its key East packing, revoked; Pack bench 3, registered in Acme, with its
//! printer and scale; Pack bench 4, signed out of Acme and registered in Globex; and the prints a
//! caller sent through the key: order-1001-label, which Pack bench 3 reported sent,
//! order-1002-label, which it reported failed, and three on Pack bench 4's printer. A store written
//! by later code could not show that later code still serves what 0.1.0 recorded, so this one is
//! never made again.
//!
//! The file stands in for Koinon Cloud's records and their minted ids, not for the engine that
//! keeps them there: Koinon Cloud's registry keeps its records in Postgres, and no test here
//! reads the tables that Ankurah's Postgres engine lays them out in.

use tempfile::TempDir;

use crate::test_server::TestServer;

/// Pack bench 3, the station's library run as the app runs it and registered in Acme: its
/// record, its secret key, as which a test dials, and the text of its key, as its record holds it.
pub(crate) const PACK_BENCH_3: &str = "OsxNKn8F1oQO1ynaekL1XEYxJeom66NLmjRM-_rZ_SM";
pub(crate) const PACK_BENCH_3_SECRET: [u8; 32] = [1; 32];
pub(crate) const PACK_BENCH_3_KEY: &str = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
/// Pack bench 3's printer and scale.
pub(crate) const PRINTER: &str = "ITQbBVFf3a1BiNY2_HSpnhDcT2qdKYha1gf2Ho-Trao";
pub(crate) const SCALE: &str = "7zBvql9-w0MRH9UtXP6oixCsW292G-hcohiM7kRzslc";
/// Pack bench 4, a second station, which the run's test played itself: its record, its secret
/// key, as which a test dials, and the text of its key.
pub(crate) const PACK_BENCH_4: &str = "YMVpT_tFupmx58fmPMQikXgHm5HKBNor0SCQ1fzTPBI";
pub(crate) const PACK_BENCH_4_SECRET: [u8; 32] = [2; 32];
pub(crate) const PACK_BENCH_4_KEY: &str = "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394";

const STORE: &[u8] = include_bytes!("pylon-0.1.0/server.sqlite");

/// A server on a copy of the store, which it writes to as it opens it, with the directory that
/// holds the copy.
pub(crate) async fn on_the_store() -> (TestServer, TempDir) {
    let directory = tempfile::tempdir().unwrap();
    let store = directory.path().join("server.sqlite");
    std::fs::write(&store, STORE).unwrap();
    (TestServer::start_on(&store).await, directory)
}
