use super::*;
use protocol::{authority::EndpointKey, pairing::InvitationSecret, Refusal, RefusalCode};
use tokio::io::AsyncReadExt;

async fn peer() -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![protocol::DIRECT_ALPN.to_vec()])
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .bind()
        .await
        .unwrap()
}
fn local_options(peer: &Endpoint) -> Options {
    Options { local_only: true, address: peer.bound_sockets().into_iter().find(|s| s.is_ipv4()), ..Options::default() }
}
async fn reply<A: InEnvelope>(send: &mut iroh::endpoint::SendStream, request: &[u8], answer: Reply<A>) {
    let bytes = answer.envelope_with_id(protocol::request_id(request).unwrap()).unwrap();
    protocol::write_frame_bytes(send, &bytes, protocol::MAX_REPLY_LEN).await.unwrap();
    send.finish().unwrap();
}

#[tokio::test]
async fn pairs_persists_and_sends_a_verified_signed_document() {
    let dir = tempfile::tempdir().unwrap();
    let server = peer().await;
    let options = local_options(&server);
    let invitation = Invitation { station: EndpointKey::new(server.id()), secret: InvitationSecret::from_bytes([17; 16]) };
    let text = invitation.text();
    let station_id = EntityId::from_bytes([1; 32]);
    let grant_id = EntityId::from_bytes([2; 32]);
    let device_id = EntityId::from_bytes([3; 32]);
    let mut sender = Sender::with_options(dir.path().join("sender"), "Test application", options.clone()).await.unwrap();
    let identity = sender.application;
    let public_key = sender.key.public();
    let serving = tokio::spawn(async move {
        let connection = server.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        let request = protocol::read_frame_bytes(&mut recv, protocol::MAX_ENVELOPE_TO_STATION_LEN).await.unwrap();
        let DirectRequest::PushEvents { events, secret } = DirectRequest::read(&request).unwrap() else { panic!("genesis import") };
        assert_eq!(secret, invitation.secret);
        assert!(!events.is_empty());
        assert!(events.iter().all(|e| e.payload.validate_structure().is_ok()));
        reply(&mut send, &request, Reply::Answer(Acknowledged {})).await;
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        let request = protocol::read_frame_bytes(&mut recv, protocol::MAX_ENVELOPE_TO_STATION_LEN).await.unwrap();
        let DirectRequest::ClaimInvitation { application, secret, name } = DirectRequest::read(&request).unwrap() else { panic!("claim") };
        assert_eq!(application, identity);
        assert_eq!(secret, invitation.secret);
        assert_eq!(name.as_str(), "Test application");
        reply(
            &mut send,
            &request,
            Reply::Answer(Paired {
                station: station_id,
                station_key: invitation.station,
                station_name: "Packing bench".into(),
                application,
                grant: grant_id,
                devices: vec![],
            }),
        )
        .await;
        connection.closed().await;

        // The second connection comes from a reopened sender using the same identity/grant.
        let connection = server.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        let request = protocol::read_frame_bytes(&mut recv, protocol::MAX_ENVELOPE_TO_STATION_LEN).await.unwrap();
        let DirectRequest::Job(JobRequest::Signed(signed)) = DirectRequest::read(&request).unwrap() else { panic!("signed print") };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
        let Asked::Print(print) = protocol::authority::check_signed_request(&signed, &public_key, station_id, now).unwrap() else {
            panic!("print")
        };
        assert_eq!(print.job, "order-1042");
        assert_eq!(print.device, device_id);
        let mut document = vec![0; print.document_len as usize];
        recv.read_exact(&mut document).await.unwrap();
        assert_eq!(document, b"synthetic PDF payload; no physical printer");
        assert_eq!(Sha256::digest(&document).as_slice(), print.document_sha256);
        assert_eq!(recv.read_u8().await.unwrap_err().kind(), std::io::ErrorKind::UnexpectedEof);
        reply(
            &mut send,
            &request,
            Reply::Answer(JobReport { state: TaskState::Accepted, failure: None, accepted_ms: now, finished_ms: None }),
        )
        .await;
        connection.closed().await;
        server.close().await;
    });
    let station = sender.pair(&text).await.unwrap();
    assert_eq!(station.name, "Packing bench");
    sender.close().await;
    let sender = Sender::with_options(dir.path().join("sender"), "Test application", options).await.unwrap();
    assert_eq!(sender.application, identity);
    assert_eq!(sender.stations().next(), Some(&station));
    assert_eq!(sender.endpoint.addr().relay_urls().count(), 0);
    let report = sender
        .print(
            &station,
            PrintJob {
                id: "order-1042".into(),
                device: device_id,
                name: "Test PDF".into(),
                format: MimeType::new("application/pdf").unwrap(),
                copies: 1.try_into().unwrap(),
            },
            b"synthetic PDF payload; no physical printer",
        )
        .await
        .unwrap();
    assert_eq!(report.state, TaskState::Accepted);
    sender.close().await;
    serving.await.unwrap();
}

#[tokio::test]
async fn refuses_unrelated_pairing_and_does_not_save_it() {
    let dir = tempfile::tempdir().unwrap();
    let server = peer().await;
    let invitation = Invitation { station: EndpointKey::new(server.id()), secret: InvitationSecret::from_bytes([1; 16]) };
    let mut sender = Sender::with_options(dir.path().join("sender"), "Example", local_options(&server)).await.unwrap();
    let serving = tokio::spawn(async move {
        let connection = server.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        let request = protocol::read_frame_bytes(&mut recv, protocol::MAX_ENVELOPE_TO_STATION_LEN).await.unwrap();
        reply(&mut send, &request, Reply::Answer(Acknowledged {})).await;
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        let request = protocol::read_frame_bytes(&mut recv, protocol::MAX_ENVELOPE_TO_STATION_LEN).await.unwrap();
        reply(
            &mut send,
            &request,
            Reply::Answer(Paired {
                station: EntityId::from_bytes([1; 32]),
                station_key: EndpointKey::new(server.id()),
                station_name: "Wrong application".into(),
                application: EntityId::from_bytes([99; 32]),
                grant: EntityId::from_bytes([2; 32]),
                devices: vec![],
            }),
        )
        .await;
        connection.closed().await;
        server.close().await;
    });
    assert!(matches!(sender.pair(&invitation.text()).await, Err(Error::OutcomeUnknown(_))));
    assert_eq!(sender.stations().count(), 0);
    assert!(!dir.path().join("sender/stations.json").exists());
    sender.close().await;
    serving.await.unwrap();
}

#[tokio::test]
async fn refusal_is_distinct_from_a_lost_or_uncorrelated_reply() {
    for corrupt in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let server = peer().await;
        let sender = Sender::with_options(dir.path().join("sender"), "Example", local_options(&server)).await.unwrap();
        let station = Station {
            endpoint: protocol::public_key_text(&server.id()),
            name: "Test station".into(),
            station: EntityId::from_bytes([1; 32]),
            application: sender.application,
            grant: EntityId::from_bytes([2; 32]),
        };
        let serving = tokio::spawn(async move {
            let connection = server.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            let request = protocol::read_frame_bytes(&mut recv, protocol::MAX_ENVELOPE_TO_STATION_LEN).await.unwrap();
            let refusal: Reply<DeviceListing> =
                Reply::Refusal(Refusal { code: RefusalCode::NotAuthorized, message: "grant closed".into() });
            if corrupt {
                let bytes = refusal.envelope().unwrap();
                protocol::write_frame_bytes(&mut send, &bytes, protocol::MAX_REPLY_LEN).await.unwrap();
                send.finish().unwrap();
            } else {
                reply(&mut send, &request, refusal).await;
            }
            connection.closed().await;
            server.close().await;
        });
        let result = sender.devices(&station).await;
        if corrupt {
            assert!(matches!(result, Err(Error::OutcomeUnknown(_))));
        } else {
            assert!(matches!(result, Err(Error::Refused(Refusal { code: RefusalCode::NotAuthorized, .. }))));
        }
        sender.close().await;
        serving.await.unwrap();
    }
}

#[test]
fn malformed_saved_state_never_gets_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.key");
    let key = state::load_key(&path).unwrap();
    assert_eq!(state::load_key(&path).unwrap().public(), key.public());
    std::fs::write(&path, b"corrupt").unwrap();
    assert!(state::load_key(&path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"corrupt");
    let stations = dir.path().join("stations.json");
    std::fs::write(&stations, b"corrupt").unwrap();
    assert!(state::load_stations(&stations).is_err());
}

#[tokio::test]
async fn lost_reply_or_connection_close_is_uncertain_and_does_not_trigger_a_retry() {
    for closes in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let server = peer().await;
        let mut options = local_options(&server);
        options.request_timeout = Duration::from_millis(100);
        let sender = Sender::with_options(dir.path().join("sender"), "Example", options).await.unwrap();
        let station = Station {
            endpoint: protocol::public_key_text(&server.id()),
            name: "Test station".into(),
            station: EntityId::from_bytes([1; 32]),
            application: sender.application,
            grant: EntityId::from_bytes([2; 32]),
        };
        let serving = tokio::spawn(async move {
            let connection = server.accept().await.unwrap().await.unwrap();
            let (_send, mut recv) = connection.accept_bi().await.unwrap();
            protocol::read_frame_bytes(&mut recv, protocol::MAX_ENVELOPE_TO_STATION_LEN).await.unwrap();
            if closes {
                // An authenticated close is connection-wide, not a correlated job refusal.
                connection.close(0u32.into(), b"not authorized");
            } else {
                // Leave the response pending. A second request would be an unsafe implicit retry.
                assert!(connection.accept_bi().await.is_err());
            }
            server.close().await;
        });
        assert!(matches!(sender.devices(&station).await, Err(Error::OutcomeUnknown(_))));
        sender.close().await;
        serving.await.unwrap();
    }
}

#[tokio::test]
async fn early_refusal_survives_a_stopped_document_upload() {
    for correlated in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let server = peer().await;
        let mut options = local_options(&server);
        options.request_timeout = Duration::from_secs(5);
        let sender = Sender::with_options(dir.path().join("sender"), "Example", options).await.unwrap();
        let station = Station {
            endpoint: protocol::public_key_text(&server.id()),
            name: "Test station".into(),
            station: EntityId::from_bytes([1; 32]),
            application: sender.application,
            grant: EntityId::from_bytes([2; 32]),
        };
        let serving = tokio::spawn(async move {
            let connection = server.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            let request = protocol::read_frame_bytes(&mut recv, protocol::MAX_ENVELOPE_TO_STATION_LEN).await.unwrap();
            // Reject the authority before reading a document, as the station does. The upload
            // exceeds the stream's receive window, so a sender that only reads after uploading
            // cannot recover the refusal from the resulting STOP_SENDING.
            recv.stop(0u32.into()).unwrap();
            let refusal: Reply<JobReport> = Reply::Refusal(Refusal { code: RefusalCode::NotAuthorized, message: "grant closed".into() });
            let bytes = if correlated {
                refusal.envelope_with_id(protocol::request_id(&request).unwrap()).unwrap()
            } else {
                refusal.envelope().unwrap()
            };
            protocol::write_frame_bytes(&mut send, &bytes, protocol::MAX_REPLY_LEN).await.unwrap();
            send.finish().unwrap();
            // The receiver of the final reply closes after reading it. No second request is
            // allowed: transport recovery must never silently retry a print.
            assert!(tokio::time::timeout(Duration::from_secs(10), connection.accept_bi()).await.unwrap().is_err());
            server.close().await;
        });
        let result = sender
            .print(
                &station,
                PrintJob {
                    id: "rejected-before-document".into(),
                    device: EntityId::from_bytes([3; 32]),
                    name: "Synthetic document".into(),
                    format: MimeType::new("application/pdf").unwrap(),
                    copies: NonZeroU32::MIN,
                },
                &vec![0; 8 * 1024 * 1024],
            )
            .await;
        if correlated {
            assert!(matches!(result, Err(Error::Refused(Refusal { code: RefusalCode::NotAuthorized, .. }))), "{result:?}");
        } else {
            assert!(matches!(result, Err(Error::OutcomeUnknown(_))), "{result:?}");
        }
        sender.close().await;
        serving.await.unwrap();
    }
}

#[cfg(unix)]
#[test]
fn shared_directories_are_refused_and_new_state_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("sender");
    state::private_directory(&state_dir).unwrap();
    state::load_key(&state_dir.join("identity.key")).unwrap();
    assert_eq!(std::fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(std::fs::metadata(state_dir.join("identity.key")).unwrap().permissions().mode() & 0o777, 0o600);
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(state::private_directory(&state_dir).is_err());
}
