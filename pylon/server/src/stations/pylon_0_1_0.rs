//! Every installed station of Pylon 0.1.0 dials its server under the name of the protocol it was
//! released with and speaks in 0.1.0's frames, so today's server must still take it there. These
//! tests dial as such a station: under that name, spelled out here rather than read from today's
//! [`koinon_pylon_protocol::ALPN`], to the station service as the server's binary takes stations
//! (`StationService::accept_on`), with frames 0.1.0 wrote. A server that stopped taking the name,
//! even with today's name changed at both ends to match, would turn every installed station away
//! in the handshake, before its hello, and turns these tests away there too.
//!
//! Such a station reads each reply into the types of its protocol at the tag `pylon-v0.1.0`, so
//! these tests read the replies into those types, as `released` spells them out, and not into
//! today's.
//!
//! The server runs on the store that 0.1.0's server left (`crate::pylon_0_1_0_run`), which holds
//! the grants and the records of Pack bench 3 and Pack bench 4. The frames are those of the same
//! run: a station's hello, and the pushes whose check and import `pushed/pylon_0_1_0.rs` tests.

use ankurah::{proto::Clock, EntityId, View};
use iroh::{endpoint::Connection, SecretKey};
use koinon_commons::devices::DeviceView;
use serde::de::DeserializeOwned;

use super::pushed::pylon_0_1_0::{CHANGE_TO_ANOTHER_STATIONS_DEVICE, PUSH};
use crate::{
    pylon_0_1_0_run::{on_the_store, PACK_BENCH_3_SECRET, PACK_BENCH_4_SECRET, PRINTER},
    test_server::{TestServer, SERVER_NAME},
};

/// The name a station of 0.1.0 offers in the handshake for the protocol it speaks.
const RELEASED_NAME: &[u8] = b"koinon/pylon/1";

/// The JSON of a hello as a station of 0.1.0 wrote it in the run: its `op` alone, which is all a
/// hello carries. The protocol keeps the run's whole station conversation
/// (`pylon/protocol/src/connection/pylon_0_1_0.rs`), whose catalog stays private, so the server's
/// tests carry only this frame of it.
const HELLO: &[u8] = br#"{"op":"hello"}"#;

/// The types that a station of 0.1.0 reads these tests' replies into, as its protocol declared them
/// at the tag, and the limit it reads them under. Today's server writes its replies with today's
/// types, so a test that read them back with those would still pass once a change to them left out
/// what every installed station requires. Like the tag's types, these require each field they name
/// and pass over any other, so the server may add to an answer and may not take from it.
mod released {
    use serde::Deserialize;

    /// The longest reply a station of 0.1.0 reads, in bytes: 1 MiB, the tag's limit on a reply's
    /// frame. Such a station refuses a frame that declares more before it reads the body. It is
    /// spelled out here rather than read from today's limit, so that a change to that limit cannot
    /// move both sides of these tests together.
    pub(super) const MAX_REPLY_LEN: usize = 1024 * 1024;

    /// The answer that the request names, or a refusal.
    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub(super) enum Reply<A> {
        Answer(A),
        Refusal(Refusal),
    }

    /// The answer to a hello.
    #[derive(Debug, Deserialize)]
    pub(super) struct HelloReply {
        pub(super) signed_in: bool,
        pub(super) server_name: String,
    }

    /// The answer to a push.
    #[derive(Debug, Deserialize)]
    pub(super) struct Pushed {
        pub(super) count: u64,
    }

    /// Why the server did not answer. A station requires its code, one of the tag's eight, and its
    /// message, which a person reads, whatever its wording.
    #[derive(Debug, Deserialize)]
    pub(super) struct Refusal {
        pub(super) code: RefusalCode,
        pub(super) message: String,
    }

    /// The kinds of refusal the tag named. A station of 0.1.0 cannot read a refusal whose code is
    /// none of them.
    #[derive(Debug, PartialEq, Eq, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub(super) enum RefusalCode {
        NotSignedIn,
        CredentialRefused,
        NotAuthorized,
        NotFound,
        DeviceUnavailable,
        BadRequest,
        Unsupported,
        InternalFailure,
    }
}

/// Asks the server over `connection` with `request`, the JSON of a request as 0.1.0 wrote it, in
/// a frame as 0.1.0 wrote one: its length in four bytes, big-endian, then the JSON. Reads the
/// reply's frame the same way, rather than with today's `read_frame`, refusing one that declares
/// more than a station of 0.1.0 reads before setting memory aside for it, and its JSON into the
/// types of `released`, as such a station reads it: the answer `A` that the request names, or the
/// refusal.
async fn ask<A: DeserializeOwned>(connection: &Connection, request: &[u8]) -> Result<A, released::Refusal> {
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&u32::try_from(request.len()).unwrap().to_be_bytes()).await.unwrap();
    send.write_all(request).await.unwrap();
    send.finish().unwrap();
    let mut length = [0; 4];
    recv.read_exact(&mut length).await.unwrap();
    let length = usize::try_from(u32::from_be_bytes(length)).unwrap();
    assert!(
        length <= released::MAX_REPLY_LEN,
        "a station of 0.1.0 refuses a reply of {length} bytes, over its limit of {}",
        released::MAX_REPLY_LEN
    );
    let mut json = vec![0; length];
    recv.read_exact(&mut json).await.unwrap();
    let reply: released::Reply<A> = serde_json::from_slice(&json)
        .unwrap_or_else(|error| panic!("a station of 0.1.0 does not read {}: {error}", String::from_utf8_lossy(&json)));
    match reply {
        released::Reply::Answer(answer) => Ok(answer),
        released::Reply::Refusal(refusal) => Err(refusal),
    }
}

/// The name of Pack bench 3's printer and its head, as the server holds them.
async fn printer_held(server: &TestServer) -> (String, Clock) {
    let printer: DeviceView = server.context.get(EntityId::from_base64(PRINTER).unwrap()).await.unwrap();
    (printer.name().unwrap(), printer.entity().head())
}

#[tokio::test]
async fn a_0_1_0_station_dialling_under_the_released_name_is_told_it_is_signed_in_and_its_push_is_taken() {
    let (server, _store) = on_the_store().await;
    let (_endpoint, pack_bench_3) = server.dial_under(SecretKey::from_bytes(&PACK_BENCH_3_SECRET), RELEASED_NAME).await;

    let hello: released::HelloReply = ask(&pack_bench_3, HELLO).await.unwrap();
    let pushed: released::Pushed = ask(&pack_bench_3, PUSH.as_bytes()).await.unwrap();

    assert_eq!((hello.signed_in, hello.server_name.as_str()), (true, SERVER_NAME), "Pack bench 3 holds the grant 0.1.0 wrote for it");
    assert_eq!(pushed.count, 7);
}

// Pack bench 4 changes Pack bench 3's printer, as 0.1.0's server refused it to.
#[tokio::test]
async fn a_0_1_0_push_into_another_stations_device_sent_under_the_released_name_is_refused_and_imports_nothing() {
    let (server, _store) = on_the_store().await;
    let (_endpoint, pack_bench_4) = server.dial_under(SecretKey::from_bytes(&PACK_BENCH_4_SECRET), RELEASED_NAME).await;
    let held = printer_held(&server).await;

    let refusal = ask::<released::Pushed>(&pack_bench_4, CHANGE_TO_ANOTHER_STATIONS_DEVICE.as_bytes()).await.unwrap_err();

    assert_eq!(refusal.code, released::RefusalCode::NotAuthorized, "{}", refusal.message);
    assert_eq!(printer_held(&server).await, held, "the printer keeps its name and its head");
}
