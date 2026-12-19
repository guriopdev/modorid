use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use modorid_protocol::{
    decode_control_message, decode_input_packet, decode_video_frame, encode_control_handshake,
    encode_control_heartbeat, encode_input_packet, encode_video_frame, CapabilityFlags, Channel,
    CodecId, ControlPayload, DeviceCaps, DisconnectReason, FramingError, InputEvent,
    InputEventType, InputModifier, ScreenState, VideoFlags, VideoFrameInput, PROTOCOL_VERSION,
};
use modorid_transport::{
    ControlChannel, InboundMessage, InputSender, TcpSession, TcpTransportConfig, TransportError,
    TransportSecurityMode, TransportSession,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

#[tokio::test]
async fn full_session_round_trip_and_clean_disconnect() {
    let bind_cfg = TcpTransportConfig::usb_loopback(0);
    let (listener, server_mode) = TcpSession::bind_listener(&bind_cfg)
        .await
        .expect("bind loopback listener");
    assert_eq!(server_mode, TransportSecurityMode::LoopbackOnly);
    let addr = listener.local_addr().expect("listener local addr");

    let expected_hash = [0x11u8; 8];
    let expected_eph = [0x22u8; 32];
    let expected_fp = [0x33u8; 8];
    let expected_nonce = [0x44u8; 16];
    let expected_nal = [
        0x00u8, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1F, // fake SPS
        0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C, 0x80, // fake PPS
        0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, // fake IDR
    ];
    let expected_events = [
        InputEvent::new(
            InputEventType::TOUCH_DOWN,
            1,
            InputModifier::empty(),
            0.125,
            0.25,
            0,
            100,
        ),
        InputEvent::new(
            InputEventType::TOUCH_MOVE,
            1,
            InputModifier::SHIFT,
            0.5,
            0.5,
            0,
            200,
        ),
        InputEvent::new(
            InputEventType::TOUCH_UP,
            1,
            InputModifier::empty(),
            0.875,
            0.75,
            0,
            300,
        ),
        InputEvent::new(
            InputEventType::SCROLL,
            0,
            InputModifier::CTRL,
            -2.0,
            4.5,
            0,
            400,
        ),
        InputEvent::new(
            InputEventType::KEY,
            0,
            InputModifier::ALT | InputModifier::META,
            0.0,
            0.0,
            66,
            500,
        ),
    ];

    let server_task = tokio::spawn(async move {
        let server = TcpSession::accept_one(&listener, server_mode)
            .await
            .expect("accept client");
        assert_eq!(server.security_mode(), TransportSecurityMode::LoopbackOnly);

        // Server sends Handshake, VideoFrame (CONFIG + IDR payload), Heartbeat.
        let hs = encode_control_handshake(
            PROTOCOL_VERSION,
            &expected_hash,
            &expected_eph,
            Some(&expected_fp),
            Some(DeviceCaps {
                max_width: 1920,
                max_height: 1080,
                max_fps: 60,
                capabilities: CapabilityFlags::H264 | CapabilityFlags::DARK_SCREEN,
            }),
            Some(&expected_nonce),
        )
        .expect("encode handshake");
        server.send_control(hs).await.expect("send handshake");

        let vf = encode_video_frame(VideoFrameInput {
            frame_id: 7,
            timestamp_us: 16_666,
            is_keyframe: true,
            codec_id: CodecId::H264,
            flags: VideoFlags::CONFIG,
            width: 1920,
            height: 1080,
            fragment_index: 0,
            fragment_count: 1,
            payload: &expected_nal,
        })
        .expect("encode video frame");
        server.send_video(vf).await.expect("send video frame");

        let hb = encode_control_heartbeat(1, 50_000, 92, true, ScreenState::DARK_MIRROR)
            .expect("encode heartbeat");
        server.send_control(hb).await.expect("send heartbeat");

        // Receive all 5 InputPackets.
        for expected in expected_events {
            let msg = tokio::time::timeout(Duration::from_secs(1), server.recv_message())
                .await
                .expect("input timeout")
                .expect("input recv error")
                .expect("unexpected EOF before input");
            let InboundMessage::Input(bytes) = msg else {
                panic!("expected Input message");
            };
            assert!(bytes.len() < 64, "InputPacket wire payload must be < 64 B");
            let decoded = decode_input_packet(&bytes).expect("decode input");
            let actual = decoded.event();
            assert_eq!(actual.type_(), expected.type_());
            assert_eq!(actual.pointer_id(), expected.pointer_id());
            assert_eq!(actual.modifiers(), expected.modifiers());
            assert_eq!(actual.x().to_bits(), expected.x().to_bits());
            assert_eq!(actual.y().to_bits(), expected.y().to_bits());
            assert_eq!(actual.keycode(), expected.keycode());
            assert_eq!(actual.timestamp_us(), expected.timestamp_us());
        }

        // Expect DisconnectNotice(USER_CLOSED) followed by clean EOF within 1 second.
        tokio::time::timeout(Duration::from_secs(1), async {
            let msg = server
                .recv_message()
                .await
                .expect("disconnect notice recv error")
                .expect("expected DisconnectNotice before EOF");
            let InboundMessage::Control(bytes) = msg else {
                panic!("expected Control message for DisconnectNotice");
            };
            let ctrl = decode_control_message(&bytes).expect("decode disconnect notice");
            assert_eq!(ctrl.payload_type(), ControlPayload::DisconnectNotice);
            let notice = ctrl
                .payload_as_disconnect_notice()
                .expect("disconnect notice variant");
            assert_eq!(notice.reason(), DisconnectReason::USER_CLOSED);

            let eof = server.recv_message().await.expect("clean EOF read");
            assert!(eof.is_none(), "expected clean EOF after DisconnectNotice");
        })
        .await
        .expect("disconnect + EOF must complete within 1 second");
    });

    let client = TcpSession::connect(&TcpTransportConfig::usb_loopback(addr.port()))
        .await
        .expect("connect loopback");
    assert_eq!(client.security_mode(), TransportSecurityMode::LoopbackOnly);

    // Client receives Handshake.
    let InboundMessage::Control(hs_bytes) =
        tokio::time::timeout(Duration::from_secs(1), client.recv_message())
            .await
            .expect("handshake timeout")
            .expect("handshake recv")
            .expect("handshake present")
    else {
        panic!("expected Handshake control message");
    };
    let hs_msg = decode_control_message(&hs_bytes).expect("decode handshake");
    assert_eq!(hs_msg.payload_type(), ControlPayload::Handshake);
    let hs = hs_msg.payload_as_handshake().expect("handshake variant");
    assert_eq!(hs.protocol_version(), PROTOCOL_VERSION);
    assert_eq!(hs.rotating_ble_hash().bytes(), &expected_hash);
    assert_eq!(hs.ephemeral_public_key().bytes(), &expected_eph);
    assert_eq!(hs.key_id_fingerprint().expect("fp").bytes(), &expected_fp);
    assert_eq!(hs.nonce().expect("nonce").bytes(), &expected_nonce);

    // Client receives VideoFrame.
    let InboundMessage::Video(vf_bytes) =
        tokio::time::timeout(Duration::from_secs(1), client.recv_message())
            .await
            .expect("video timeout")
            .expect("video recv")
            .expect("video present")
    else {
        panic!("expected Video message");
    };
    let vf = decode_video_frame(&vf_bytes).expect("decode video frame");
    assert_eq!(vf.frame_id(), 7);
    assert_eq!(vf.timestamp_us(), 16_666);
    assert!(vf.is_keyframe());
    assert_eq!(vf.codec_id(), CodecId::H264);
    assert_eq!(vf.flags(), VideoFlags::CONFIG);
    assert_eq!(vf.width(), 1920);
    assert_eq!(vf.height(), 1080);
    assert_eq!(vf.payload().bytes(), &expected_nal);

    // Client receives Heartbeat.
    let InboundMessage::Control(hb_bytes) =
        tokio::time::timeout(Duration::from_secs(1), client.recv_message())
            .await
            .expect("heartbeat timeout")
            .expect("heartbeat recv")
            .expect("heartbeat present")
    else {
        panic!("expected Heartbeat control message");
    };
    let hb_msg = decode_control_message(&hb_bytes).expect("decode heartbeat");
    assert_eq!(hb_msg.payload_type(), ControlPayload::Heartbeat);
    let hb = hb_msg.payload_as_heartbeat().expect("heartbeat variant");
    assert_eq!(hb.sequence(), 1);
    assert_eq!(hb.battery_percent(), 92);
    assert!(hb.is_charging());
    assert_eq!(hb.screen_state(), ScreenState::DARK_MIRROR);

    // Client sends all 5 InputPacket variants, verifying each is strictly < 64 B.
    for event in expected_events {
        let pkt = encode_input_packet(&event).expect("encode input");
        assert!(pkt.len() < 64, "InputPacket must be strictly < 64 B");
        client.send_input(pkt).await.expect("send input");
    }

    client
        .disconnect(DisconnectReason::USER_CLOSED)
        .await
        .expect("clean disconnect");
    assert!(client.is_closed());

    server_task.await.expect("server task completed cleanly");
}

#[tokio::test]
async fn rejects_non_loopback_without_opt_in() {
    let cfg = TcpTransportConfig {
        addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)), 27183),
        allow_insecure_lan_dev: false,
        connect_timeout: TcpTransportConfig::DEFAULT_CONNECT_TIMEOUT,
    };

    assert!(matches!(
        TcpSession::connect(&cfg).await,
        Err(TransportError::InsecureAddressRefused(_))
    ));
    assert!(matches!(
        TcpSession::listen_once(&cfg).await,
        Err(TransportError::InsecureAddressRefused(_))
    ));
}

#[tokio::test]
async fn rejects_oversized_input_and_unknown_channel() {
    let (listener, mode) = TcpSession::bind_listener(&TcpTransportConfig::usb_loopback(0))
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("listener addr");

    // 1. Oversized INPUT frame header (64 bytes, limit is 63 bytes) — rejected prior to allocation.
    let server_oversized = tokio::spawn(async move {
        let server = TcpSession::accept_one(&listener, mode)
            .await
            .expect("accept oversized sender");
        let err = tokio::time::timeout(Duration::from_secs(1), server.recv_message())
            .await
            .expect("must reject header immediately without waiting for body")
            .expect_err("expected PayloadTooLarge");
        assert!(matches!(
            err,
            TransportError::Framing(FramingError::PayloadTooLarge {
                channel: Channel::Input,
                len: 64,
                max: 63
            })
        ));
        listener
    });

    let mut raw = TcpStream::connect(addr).await.expect("raw connect");
    raw.write_all(&[0x02, 0x00, 0x00, 0x00, 0x40])
        .await
        .expect("write oversized header");
    raw.flush().await.expect("flush oversized header");
    drop(raw);

    let listener = server_oversized.await.expect("oversized server task");

    // 2. Unknown channel header (0x99) — rejected immediately.
    let server_unknown = tokio::spawn(async move {
        let server = TcpSession::accept_one(&listener, mode)
            .await
            .expect("accept unknown channel sender");
        let err = tokio::time::timeout(Duration::from_secs(1), server.recv_message())
            .await
            .expect("must reject unknown channel immediately")
            .expect_err("expected UnknownChannel");
        assert!(matches!(
            err,
            TransportError::Framing(FramingError::UnknownChannel(0x99))
        ));
        // Also verify outbound send_input rejects >= 64 B before writing to wire.
        let send_err = server
            .send_input(vec![0u8; 64])
            .await
            .expect_err("send_input must reject 64 B payload");
        assert!(matches!(
            send_err,
            TransportError::Framing(FramingError::PayloadTooLarge {
                channel: Channel::Input,
                len: 64,
                max: 63
            })
        ));
    });

    let mut raw_unknown = TcpStream::connect(addr).await.expect("raw connect 2");
    raw_unknown
        .write_all(&[0x99, 0x00, 0x00, 0x00, 0x04])
        .await
        .expect("write unknown channel header");
    raw_unknown
        .flush()
        .await
        .expect("flush unknown channel header");
    drop(raw_unknown);

    server_unknown.await.expect("unknown channel server task");
}

#[tokio::test]
async fn disconnect_is_idempotent() {
    let (listener, mode) = TcpSession::bind_listener(&TcpTransportConfig::usb_loopback(0))
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("listener addr");

    let server_task = tokio::spawn(async move {
        let server = TcpSession::accept_one(&listener, mode)
            .await
            .expect("accept client");
        tokio::time::timeout(Duration::from_secs(1), async {
            let InboundMessage::Control(bytes) = server
                .recv_message()
                .await
                .expect("recv disconnect")
                .expect("disconnect present")
            else {
                panic!("expected Control DisconnectNotice");
            };
            let msg = decode_control_message(&bytes).expect("decode control");
            assert_eq!(msg.payload_type(), ControlPayload::DisconnectNotice);
            assert_eq!(
                msg.payload_as_disconnect_notice()
                    .expect("notice variant")
                    .reason(),
                DisconnectReason::USER_CLOSED
            );
            // Second disconnect() must NOT emit a second wire frame.
            assert!(server.recv_message().await.expect("eof read").is_none());
        })
        .await
        .expect("server disconnect verification timeout");
    });

    let client = TcpSession::connect(&TcpTransportConfig::usb_loopback(addr.port()))
        .await
        .expect("connect client");
    client
        .disconnect(DisconnectReason::USER_CLOSED)
        .await
        .expect("first disconnect");
    client
        .disconnect(DisconnectReason::USER_CLOSED)
        .await
        .expect("second disconnect must be idempotent");
    assert!(client.is_closed());

    let dummy_event = InputEvent::new(
        InputEventType::TOUCH_UP,
        0,
        InputModifier::empty(),
        0.0,
        0.0,
        0,
        1,
    );
    let pkt = encode_input_packet(&dummy_event).expect("encode input");
    assert!(matches!(
        client.send_input(pkt).await,
        Err(TransportError::Closed)
    ));

    server_task.await.expect("server task");
}
