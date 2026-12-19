mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use common::{UdpProxyConfig, UdpProxyHandle};
use modorid_protocol::{
    decode_control_message, decode_input_packet, decode_video_frame, encode_control_handshake,
    encode_input_packet, encode_video_frame, CapabilityFlags, Channel, CodecId, ControlPayload,
    DeviceCaps, DisconnectReason, FrameHeader, InputEvent, InputEventType, InputModifier,
    VideoFlags, VideoFrameInput, PROTOCOL_VERSION,
};
use modorid_transport::{
    build_quic_client_config, read_frame_async, ControlChannel, DeviceIdentity, EphemeralKeyPair,
    InputSender, PeerPinSet, QuicServer, QuicSession, TransportError, TransportSecurityMode,
    TransportSession, VideoReceiver, MODORID_SNI,
};
use quinn::Endpoint;

const LOOPBACK: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
const HANDSHAKE_CHECK_TIMEOUT: Duration = Duration::from_secs(3);

fn clone_identity(id: &DeviceIdentity) -> DeviceIdentity {
    DeviceIdentity::from_pkcs8_der(&id.export_pkcs8_der()).expect("clone DeviceIdentity")
}

fn contains_subsequence(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

async fn write_control_frame(send: &mut quinn::SendStream, payload: &[u8]) {
    let header = FrameHeader::new(Channel::Control, payload.len()).expect("control frame header");
    send.write_all(&header.encode())
        .await
        .expect("write control header");
    send.write_all(payload)
        .await
        .expect("write control payload");
}

#[tokio::test]
async fn untrusted_client_key_rejected_immediately() {
    let server_id = DeviceIdentity::generate().expect("server id");
    let trusted_client_id = DeviceIdentity::generate().expect("trusted client id");
    let rogue_client_id = DeviceIdentity::generate().expect("rogue client id");

    let server_pins = PeerPinSet::new([trusted_client_id.public_key_bytes()]);
    let rogue_pins = PeerPinSet::new([server_id.public_key_bytes()]);

    let server = QuicServer::bind(LOOPBACK, server_id, server_pins).expect("bind server");
    let server_addr = server.local_addr().expect("server addr");

    let start = Instant::now();
    let client_task = tokio::spawn(QuicSession::connect(
        LOOPBACK,
        server_addr,
        rogue_client_id,
        rogue_pins,
    ));

    let accept_res = tokio::time::timeout(HANDSHAKE_CHECK_TIMEOUT, server.accept_session())
        .await
        .expect("server must reject untrusted client within 3 s");
    let connect_res = tokio::time::timeout(HANDSHAKE_CHECK_TIMEOUT, client_task)
        .await
        .expect("client must fail within 3 s")
        .expect("join rogue client");
    let elapsed = start.elapsed();

    assert!(
        accept_res.is_err(),
        "server must reject untrusted client certificate"
    );
    assert!(
        connect_res.is_err(),
        "rogue client connect must fail TLS 1.3 handshake"
    );
    assert!(
        matches!(accept_res, Err(TransportError::HandshakeFailed(_))),
        "expected TLS handshake rejection on server"
    );
    println!(
        "untrusted_client_key_rejected_immediately: rejected in {} ms",
        elapsed.as_millis()
    );
    server.close();
}

#[tokio::test]
async fn untrusted_server_key_rejected_immediately() {
    let trusted_server_id = DeviceIdentity::generate().expect("trusted server id");
    let rogue_server_id = DeviceIdentity::generate().expect("rogue server id");
    let client_id = DeviceIdentity::generate().expect("client id");

    let rogue_server_pins = PeerPinSet::new([client_id.public_key_bytes()]);
    let client_pins = PeerPinSet::new([trusted_server_id.public_key_bytes()]);

    let rogue_server = QuicServer::bind(LOOPBACK, rogue_server_id, rogue_server_pins)
        .expect("bind rogue server");
    let rogue_addr = rogue_server.local_addr().expect("rogue addr");

    let start = Instant::now();
    let accept_task = tokio::spawn(async move {
        let res = tokio::time::timeout(HANDSHAKE_CHECK_TIMEOUT, rogue_server.accept_session())
            .await
            .expect("rogue server accept must finish within 3 s");
        rogue_server.close();
        res
    });

    let connect_res = tokio::time::timeout(
        HANDSHAKE_CHECK_TIMEOUT,
        QuicSession::connect(LOOPBACK, rogue_addr, client_id, client_pins),
    )
    .await
    .expect("client must reject untrusted server within 3 s");
    let elapsed = start.elapsed();

    let err = match connect_res {
        Ok(_) => panic!("client must reject untrusted server certificate"),
        Err(e) => e,
    };
    assert!(
        matches!(err, TransportError::HandshakeFailed(_)),
        "expected TLS handshake error, got {err:?}"
    );
    let accept_res = accept_task.await.expect("join rogue server");
    assert!(
        accept_res.is_err(),
        "rogue server must not establish session"
    );
    println!(
        "untrusted_server_key_rejected_immediately: rejected in {} ms ({err})",
        elapsed.as_millis()
    );
}

#[tokio::test]
async fn revoked_pinned_key_rejected_immediately() {
    let server_id = DeviceIdentity::generate().expect("server id");
    let client_id = DeviceIdentity::generate().expect("client id");

    let mut server_pins = PeerPinSet::new([client_id.public_key_bytes()]);
    server_pins.revoke(client_id.public_key_bytes());
    assert!(server_pins.is_revoked(&client_id.public_key_bytes()));
    assert!(!server_pins.is_trusted(&client_id.public_key_bytes()));

    let client_pins = PeerPinSet::new([server_id.public_key_bytes()]);
    let server = QuicServer::bind(LOOPBACK, server_id, server_pins).expect("bind server");
    let server_addr = server.local_addr().expect("server addr");

    let start = Instant::now();
    let client_task = tokio::spawn(QuicSession::connect(
        LOOPBACK,
        server_addr,
        client_id,
        client_pins,
    ));

    let accept_res = tokio::time::timeout(HANDSHAKE_CHECK_TIMEOUT, server.accept_session())
        .await
        .expect("server must reject revoked key within 3 s");
    let connect_res = tokio::time::timeout(HANDSHAKE_CHECK_TIMEOUT, client_task)
        .await
        .expect("client must fail within 3 s")
        .expect("join client");
    let elapsed = start.elapsed();

    assert!(accept_res.is_err(), "revoked client key must be rejected");
    assert!(
        connect_res.is_err(),
        "client holding revoked key must not connect"
    );
    println!(
        "revoked_pinned_key_rejected_immediately: rejected in {} ms",
        elapsed.as_millis()
    );
    server.close();
}

#[tokio::test]
async fn wire_capture_has_zero_plaintext_headers_magic_or_payloads() {
    let video_marker: &[u8] = b"MODORID_SECRET_FRAME_PAYLOAD_MARKER_9876543210";
    let ble_hash_marker: &[u8] = b"BLEHASH!";
    let nonce_marker: &[u8] = b"NONCE_SECRET_123";
    let input_header_marker: [u8; 5] = [0x02, 0x00, 0x00, 0x00, 0x30];
    assert_eq!(
        FrameHeader::new(Channel::Input, 48).expect("48B header").encode(),
        input_header_marker
    );

    let server_id = DeviceIdentity::generate().expect("server id");
    let client_id = DeviceIdentity::generate().expect("client id");
    let server = QuicServer::bind(
        LOOPBACK,
        clone_identity(&server_id),
        PeerPinSet::new([client_id.public_key_bytes()]),
    )
    .expect("bind server");
    let server_addr = server.local_addr().expect("server addr");

    // Capture 1: Real QuicSession <-> QuicServer exchanging multi-fragment video + all 5 inputs.
    let proxy_main = UdpProxyHandle::spawn(UdpProxyConfig {
        upstream: server_addr,
        capture_bytes: true,
        drop_percent: 0,
        skip_initial_packets: 0,
        seed: 0x0001_0002_0003_0004,
    })
    .await
    .expect("spawn main capture proxy");

    let accept_task = tokio::spawn(async move { (server.accept_session().await, server) });
    let client = QuicSession::connect(
        LOOPBACK,
        proxy_main.listen_addr(),
        clone_identity(&client_id),
        PeerPinSet::new([server_id.public_key_bytes()]),
    )
    .await
    .expect("connect client via capture proxy");
    let (server_res, server) = accept_task.await.expect("join accept");
    let server_session = server_res.expect("server accept via capture proxy");
    assert_eq!(client.security_mode(), TransportSecurityMode::Tls13Pinned);

    // Multi-fragment ~2.5 KiB video frame containing distinctive marker payload.
    let mut video_payload = vec![0xA5u8; 2_560];
    video_payload[120..120 + video_marker.len()].copy_from_slice(video_marker);
    video_payload[1_800..1_800 + video_marker.len()].copy_from_slice(video_marker);

    let full_video = encode_video_frame(VideoFrameInput {
        frame_id: 1,
        timestamp_us: 16_666,
        is_keyframe: true,
        codec_id: CodecId::H264,
        flags: VideoFlags::CONFIG,
        width: 1920,
        height: 1080,
        fragment_index: 0,
        fragment_count: 1,
        payload: &video_payload,
    })
    .expect("encode video frame");
    assert!(contains_subsequence(&full_video, b"MVID"));
    assert!(contains_subsequence(&full_video, video_marker));

    let mut video_rx = client.video_receiver();
    server_session
        .send_video(full_video)
        .await
        .expect("send fragmented encrypted video");

    let reassembled = tokio::time::timeout(Duration::from_secs(2), video_rx.recv_video())
        .await
        .expect("video recv timeout")
        .expect("video recv ok")
        .expect("video frame present");
    let decoded_video = decode_video_frame(&reassembled).expect("decode reassembled video");
    assert_eq!(decoded_video.payload().bytes(), video_payload.as_slice());

    // All 5 InputEventType packets (48 B each; plaintext header = [0x02, 0x00, 0x00, 0x00, 0x30]).
    let inputs = [
        InputEvent::new(InputEventType::TOUCH_DOWN, 1, InputModifier::empty(), 0.1, 0.2, 0, 10),
        InputEvent::new(InputEventType::TOUCH_MOVE, 1, InputModifier::SHIFT, 0.3, 0.4, 0, 20),
        InputEvent::new(InputEventType::TOUCH_UP, 1, InputModifier::empty(), 0.5, 0.6, 0, 30),
        InputEvent::new(InputEventType::SCROLL, 0, InputModifier::CTRL, -3.0, 7.5, 0, 40),
        InputEvent::new(InputEventType::KEY, 2, InputModifier::ALT, 0.0, 0.0, 66, 50),
    ];
    for ev in inputs {
        let pkt = encode_input_packet(&ev).expect("encode input");
        assert_eq!(pkt.len(), 48);
        assert!(contains_subsequence(&pkt, b"MINP"));
        client.send_input(pkt).await.expect("send input");
    }

    for expected in inputs {
        let raw = tokio::time::timeout(Duration::from_secs(2), server_session.recv_input())
            .await
            .expect("input timeout")
            .expect("input present");
        let decoded = decode_input_packet(&raw).expect("decode input");
        assert_eq!(decoded.event().type_(), expected.type_());
        assert_eq!(decoded.event().timestamp_us(), expected.timestamp_us());
    }

    client
        .disconnect(DisconnectReason::USER_CLOSED)
        .await
        .expect("clean disconnect");
    tokio::time::timeout(Duration::from_secs(2), async {
        while !server_session.ephemeral_secrets_wiped() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("server wipe after disconnect");
    proxy_main.shutdown();

    // Capture 2: Real TLS 1.3 Handshake carrying literal `BLEHASH!` and `NONCE_SECRET_123`.
    let proxy_hs = UdpProxyHandle::spawn(UdpProxyConfig {
        upstream: server_addr,
        capture_bytes: true,
        drop_percent: 0,
        skip_initial_packets: 0,
        seed: 0x0005_0006_0007_0008,
    })
    .await
    .expect("spawn handshake capture proxy");

    let hs_accept = tokio::spawn(async move {
        let res = server.accept_session().await;
        (res, server)
    });

    let client_cfg = build_quic_client_config(
        &client_id,
        PeerPinSet::new([server_id.public_key_bytes()]),
    )
    .expect("build client config");
    let mut raw_ep = Endpoint::client(LOOPBACK).expect("raw endpoint");
    raw_ep.set_default_client_config(client_cfg);
    let conn = raw_ep
        .connect(proxy_hs.listen_addr(), MODORID_SNI)
        .expect("raw connect")
        .await
        .expect("raw TLS 1.3 handshake");
    let (mut send, mut recv) = conn.open_bi().await.expect("open bidi");

    let eph = EphemeralKeyPair::generate().expect("ephemeral");
    let client_fp = client_id.fingerprint();
    let hs_payload = encode_control_handshake(
        PROTOCOL_VERSION,
        ble_hash_marker,
        eph.public_key(),
        Some(&client_fp),
        Some(DeviceCaps {
            max_width: 1920,
            max_height: 1080,
            max_fps: 60,
            capabilities: CapabilityFlags::H264,
        }),
        Some(nonce_marker),
    )
    .expect("encode marker handshake");
    assert!(contains_subsequence(&hs_payload, b"MCTL"));
    assert!(contains_subsequence(&hs_payload, ble_hash_marker));
    assert!(contains_subsequence(&hs_payload, nonce_marker));

    write_control_frame(&mut send, &hs_payload).await;
    let (ch, server_hs_bytes) = tokio::time::timeout(Duration::from_secs(2), read_frame_async(&mut recv))
        .await
        .expect("read server handshake timeout")
        .expect("read server handshake ok")
        .expect("server handshake present");
    assert_eq!(ch, Channel::Control);
    let server_hs = decode_control_message(&server_hs_bytes).expect("decode server handshake");
    assert_eq!(server_hs.payload_type(), ControlPayload::Handshake);

    let (hs_server_res, server) = hs_accept.await.expect("join hs accept");
    let hs_server_session = hs_server_res.expect("server accepted marker handshake");
    hs_server_session
        .disconnect(DisconnectReason::USER_CLOSED)
        .await
        .expect("close marker session");
    raw_ep.wait_idle().await;
    proxy_hs.shutdown();
    server.close();

    let mut captured = proxy_main.captured_packets();
    captured.extend(proxy_hs.captured_packets());
    let main_stats = proxy_main.stats();
    let hs_stats = proxy_hs.stats();
    let total_packets = captured.len();
    let total_bytes: usize = captured.iter().map(Vec::len).sum();

    println!(
        "wire_capture_has_zero_plaintext_headers_magic_or_payloads: main_pkts={} ({} B c2s, {} B s2c), hs_pkts={} ({} B c2s, {} B s2c), total_pkts={}, total_bytes={}",
        main_stats.client_to_server_packets + main_stats.server_to_client_packets,
        main_stats.client_to_server_bytes,
        main_stats.server_to_client_bytes,
        hs_stats.client_to_server_packets + hs_stats.server_to_client_packets,
        hs_stats.client_to_server_bytes,
        hs_stats.server_to_client_bytes,
        total_packets,
        total_bytes
    );

    assert!(total_packets >= 6, "expected >= 6 captured UDP datagrams");
    assert!(total_bytes > 2_500, "expected > 2,500 captured UDP bytes");

    let forbidden: &[(&str, &[u8])] = &[
        ("MVID", b"MVID"),
        ("MINP", b"MINP"),
        ("MCTL", b"MCTL"),
        ("INPUT_5B_HEADER", &input_header_marker),
        ("VIDEO_MARKER", video_marker),
        ("BLEHASH", ble_hash_marker),
        ("NONCE_SECRET", nonce_marker),
    ];

    for (pkt_idx, datagram) in captured.iter().enumerate() {
        for &(label, needle) in forbidden {
            assert!(
                !contains_subsequence(datagram, needle),
                "plaintext leak detected for {label} in captured UDP datagram #{pkt_idx} ({} B)",
                datagram.len()
            );
        }
    }
}

#[tokio::test]
async fn clean_disconnect_wipes_ephemeral_keys() {
    let server_id = DeviceIdentity::generate().expect("server id");
    let client_id = DeviceIdentity::generate().expect("client id");

    let server = QuicServer::bind(
        LOOPBACK,
        clone_identity(&server_id),
        PeerPinSet::new([client_id.public_key_bytes()]),
    )
    .expect("bind server");
    let server_addr = server.local_addr().expect("server addr");

    let accept_task = tokio::spawn(async move { server.accept_session().await });
    let client = QuicSession::connect(
        LOOPBACK,
        server_addr,
        client_id,
        PeerPinSet::new([server_id.public_key_bytes()]),
    )
    .await
    .expect("connect client");
    let server_session = accept_task
        .await
        .expect("join accept")
        .expect("server accept");

    assert!(!client.ephemeral_secrets_wiped());
    assert!(!server_session.ephemeral_secrets_wiped());

    let start = Instant::now();
    client
        .disconnect(DisconnectReason::USER_CLOSED)
        .await
        .expect("client disconnect");
    assert!(client.ephemeral_secrets_wiped());
    assert!(client.is_closed());
    assert!(start.elapsed() < Duration::from_millis(500));

    tokio::time::timeout(Duration::from_millis(500), async {
        while !server_session.ephemeral_secrets_wiped() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("server ephemeral secrets must be wiped within 500 ms");
    println!(
        "clean_disconnect_wipes_ephemeral_keys: client+server wiped in {} ms",
        start.elapsed().as_millis()
    );
}

#[tokio::test]
async fn handshake_version_mismatch_and_empty_pin_rejected() {
    let server_id = DeviceIdentity::generate().expect("server id");
    let client_id = DeviceIdentity::generate().expect("client id");

    // Empty PeerPinSet fails closed on both server and client.
    assert!(matches!(
        QuicServer::bind(LOOPBACK, clone_identity(&server_id), PeerPinSet::default()),
        Err(TransportError::EmptyPinSet)
    ));
    let dummy_addr: SocketAddr = "127.0.0.1:4433".parse().expect("dummy addr");
    assert!(matches!(
        QuicSession::connect(
            LOOPBACK,
            dummy_addr,
            clone_identity(&client_id),
            PeerPinSet::default()
        )
        .await,
        Err(TransportError::EmptyPinSet)
    ));

    // Protocol version 99 rejected with ProtocolMismatch + DisconnectNotice(PROTOCOL_MISMATCH).
    let server = QuicServer::bind(
        LOOPBACK,
        clone_identity(&server_id),
        PeerPinSet::new([client_id.public_key_bytes()]),
    )
    .expect("bind server");
    let server_addr = server.local_addr().expect("server addr");

    let accept_task = tokio::spawn(async move {
        let res = server.accept_session().await;
        server.close();
        res
    });

    let client_cfg = build_quic_client_config(
        &client_id,
        PeerPinSet::new([server_id.public_key_bytes()]),
    )
    .expect("build client config");
    let mut raw_ep = Endpoint::client(LOOPBACK).expect("raw endpoint");
    raw_ep.set_default_client_config(client_cfg);
    let conn = raw_ep
        .connect(server_addr, MODORID_SNI)
        .expect("raw connect")
        .await
        .expect("raw TLS handshake");
    let (mut send, mut recv) = conn.open_bi().await.expect("open bidi");

    let eph = EphemeralKeyPair::generate().expect("ephemeral");
    let bad_hs = encode_control_handshake(
        99,
        b"BLEHASH1",
        eph.public_key(),
        Some(&client_id.fingerprint()),
        None,
        Some(eph.nonce()),
    )
    .expect("encode bad version handshake");
    write_control_frame(&mut send, &bad_hs).await;

    let (ch, reply_bytes) = tokio::time::timeout(Duration::from_secs(2), read_frame_async(&mut recv))
        .await
        .expect("read DisconnectNotice timeout")
        .expect("read DisconnectNotice ok")
        .expect("DisconnectNotice present");
    assert_eq!(ch, Channel::Control);
    let ctrl = decode_control_message(&reply_bytes).expect("decode DisconnectNotice");
    assert_eq!(ctrl.payload_type(), ControlPayload::DisconnectNotice);
    assert_eq!(
        ctrl.payload_as_disconnect_notice()
            .expect("notice payload")
            .reason(),
        DisconnectReason::PROTOCOL_MISMATCH
    );

    let accept_res = accept_task.await.expect("join accept");
    assert!(matches!(
        accept_res,
        Err(TransportError::ProtocolMismatch {
            expected: 1,
            actual: 99
        })
    ));
    raw_ep.wait_idle().await;
    println!(
        "handshake_version_mismatch_and_empty_pin_rejected: empty pin failed closed and v99 returned PROTOCOL_MISMATCH"
    );
}
