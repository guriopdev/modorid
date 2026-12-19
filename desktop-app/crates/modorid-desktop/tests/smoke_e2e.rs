use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use modorid_core::queue::LatestFrameQueue;
use modorid_desktop::{
    build_transport_config, parse_args, run_smoke_loopback, DesktopError, EncodedFrame, RunMode,
};
use modorid_protocol::{
    decode_video_frame, encode_video_frame, CodecId, VideoFlags, VideoFrameInput,
};
use modorid_transport::{validate_security, TransportError, TransportSecurityMode};

#[tokio::test]
async fn smoke_loopback_end_to_end() {
    let stats = run_smoke_loopback().await.expect("smoke loopback passes");
    assert!(
        stats.frames_received >= 3,
        "expected >= 3 frames received, got {}",
        stats.frames_received
    );
    assert!(
        stats.frames_decoded >= 1,
        "expected >= 1 frame decoded, got {}",
        stats.frames_decoded
    );
    assert!(
        stats.input_sent >= 5,
        "expected >= 5 input packets sent, got {}",
        stats.input_sent
    );
    assert!(stats.clean_disconnect, "expected clean DisconnectNotice(USER_CLOSED)");
    assert!(stats.bytes_received > 0);
}

#[tokio::test]
async fn session_decoder_survives_idle_gap_between_frames() {
    use std::sync::Arc;
    use modorid_core::decoder::NullTestDecoder;
    use modorid_desktop::run_session;
    use modorid_protocol::DisconnectReason;
    use modorid_transport::{TcpSession, TcpTransportConfig, TransportSession};
    use tokio::sync::watch;

    let (listener, sec_mode) = TcpSession::bind_listener(&TcpTransportConfig::usb_loopback(0))
        .await
        .expect("bind");
    let port = listener.local_addr().expect("local_addr").port();

    let server = tokio::spawn(async move {
        let srv = TcpSession::accept_one(&listener, sec_mode).await.expect("accept");
        let idr = [0u8, 0, 0, 1, 0x67, 0x42, 0x00, 0x1F, 0, 0, 0, 1, 0x68, 0xCE, 0x3C, 0x80, 0, 0, 0, 1, 0x65, 0x88, 0x84];
        let p = [0u8, 0, 0, 1, 0x41, 0x9A, 0x22, 0x33];

        // Idle longer than CONSUMER_POLL_TIMEOUT (25 ms) before first frame and between frames.
        tokio::time::sleep(Duration::from_millis(60)).await;
        srv.send_video(
            encode_video_frame(VideoFrameInput {
                frame_id: 1,
                timestamp_us: 1_000,
                is_keyframe: true,
                codec_id: CodecId::H264,
                flags: VideoFlags::empty(),
                width: 320,
                height: 240,
                fragment_index: 0,
                fragment_count: 1,
                payload: &idr,
            })
            .expect("encode idr"),
        )
        .await
        .expect("send idr");

        tokio::time::sleep(Duration::from_millis(60)).await;
        srv.send_video(
            encode_video_frame(VideoFrameInput {
                frame_id: 2,
                timestamp_us: 61_000,
                is_keyframe: false,
                codec_id: CodecId::H264,
                flags: VideoFlags::empty(),
                width: 320,
                height: 240,
                fragment_index: 0,
                fragment_count: 1,
                payload: &p,
            })
            .expect("encode p"),
        )
        .await
        .expect("send p");

        tokio::time::sleep(Duration::from_millis(40)).await;
        use modorid_transport::ControlChannel;
        srv.disconnect(DisconnectReason::USER_CLOSED)
            .await
            .expect("server disconnect");
    });

    let client = Arc::new(
        TcpSession::connect(&TcpTransportConfig::usb_loopback(port))
            .await
            .expect("connect"),
    );
    let queue = Arc::new(LatestFrameQueue::new());
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let stats = run_session(client, Box::new(NullTestDecoder::new()), queue, shutdown_rx)
        .await
        .expect("run_session");
    server.await.expect("server join");

    assert_eq!(stats.frames_received, 2);
    assert_eq!(stats.frames_decoded, 2);
    assert!(stats.clean_disconnect);
}

#[test]
fn synthetic_6000_frame_queue_soak_bounded() {
    const TOTAL_FRAMES: u64 = 6_000;
    const FRAME_INTERVAL_US: u64 = 16_666; // ~60 fps

    let idr_payload = [0u8, 0, 0, 1, 0x67, 0x42, 0x00, 0x1F, 0, 0, 0, 1, 0x65, 0x88, 0x84];
    let p_payload = [0u8, 0, 0, 1, 0x41, 0x9A, 0x22, 0x33];

    let queue = Arc::new(LatestFrameQueue::<EncodedFrame>::new());
    let consumer_queue = Arc::clone(&queue);
    let max_seen_slot_depth = Arc::new(AtomicUsize::new(0));
    let consumer_max_depth = Arc::clone(&max_seen_slot_depth);
    let consumer_count = Arc::new(AtomicU64::new(0));
    let consumer_count_clone = Arc::clone(&consumer_count);

    let consumer = thread::spawn(move || {
        let mut last_frame_id: Option<u64> = None;
        while let Some(frame) = consumer_queue.pop_timeout(Duration::from_secs(2)) {
            assert_eq!(frame.width, 1920);
            assert_eq!(frame.height, 1080);
            assert_eq!(frame.codec, CodecId::H264);
            if let Some(prev) = last_frame_id {
                assert!(
                    frame.frame_id > prev,
                    "frames must remain strictly monotonic: prev={prev}, got={}",
                    frame.frame_id
                );
            }
            last_frame_id = Some(frame.frame_id);

            // Consumer holds at most 1 item out of the 1-slot queue; verify invariant snapshot.
            let snap = consumer_queue.stats();
            let depth = snap.enqueued.saturating_sub(snap.delivered + snap.dropped) as usize;
            consumer_max_depth.fetch_max(depth.max(1), Ordering::Relaxed);
            assert!(depth <= 1, "LatestFrameQueue depth exceeded 1: {depth}");

            let c = consumer_count_clone.fetch_add(1, Ordering::Relaxed) + 1;
            if c.is_multiple_of(25) {
                thread::sleep(Duration::from_micros(250));
            }
        }
    });

    for i in 0..TOTAL_FRAMES {
        let is_keyframe = i.is_multiple_of(60);
        let raw_payload = if is_keyframe {
            &idr_payload[..]
        } else {
            &p_payload[..]
        };
        let wire = encode_video_frame(VideoFrameInput {
            frame_id: i,
            timestamp_us: i * FRAME_INTERVAL_US,
            is_keyframe,
            codec_id: CodecId::H264,
            flags: VideoFlags::empty(),
            width: 1920,
            height: 1080,
            fragment_index: 0,
            fragment_count: 1,
            payload: raw_payload,
        })
        .expect("encode synthetic 1080p60 frame");

        let decoded = decode_video_frame(&wire).expect("decode synthetic 1080p60 frame");
        queue.push(EncodedFrame {
            frame_id: decoded.frame_id(),
            timestamp_us: decoded.timestamp_us(),
            is_keyframe: decoded.is_keyframe(),
            codec: decoded.codec_id(),
            width: u32::from(decoded.width()),
            height: u32::from(decoded.height()),
            sps_pps_config: None,
            payload: decoded.payload().bytes().to_vec(),
        });
    }

    // Give the consumer a brief window to wake for the final buffered slot before close().
    thread::sleep(Duration::from_millis(25));
    queue.close();
    consumer.join().expect("consumer thread exits cleanly");

    let stats = queue.stats();
    assert!(stats.closed);
    assert_eq!(stats.enqueued, TOTAL_FRAMES);
    assert_eq!(stats.delivered, consumer_count.load(Ordering::Relaxed));
    assert_eq!(stats.delivered + stats.dropped, TOTAL_FRAMES);
    assert!(stats.delivered >= 1);
    assert!(max_seen_slot_depth.load(Ordering::Relaxed) <= 1);

    // Deterministic burst check: pushing all 6,000 frames with no consumer retains strictly 1.
    let burst = LatestFrameQueue::<u64>::new();
    for i in 0..TOTAL_FRAMES {
        let evicted = burst.push(i);
        assert_eq!(evicted, i > 0);
    }
    assert_eq!(burst.try_pop(), Some(TOTAL_FRAMES - 1));
    assert_eq!(burst.try_pop(), None);
    let burst_stats = burst.stats();
    assert_eq!(burst_stats.enqueued, TOTAL_FRAMES);
    assert_eq!(burst_stats.delivered, 1);
    assert_eq!(burst_stats.dropped, TOTAL_FRAMES - 1);
    assert_eq!(burst_stats.delivered + burst_stats.dropped, TOTAL_FRAMES);
}

#[test]
fn cli_refuses_insecure_lan_by_default() {
    let default_cli = parse_args(Vec::<String>::new()).expect("default cli");
    assert_eq!(default_cli.mode, RunMode::Usb);
    assert_eq!(default_cli.host, "127.0.0.1");
    assert_eq!(default_cli.port, 27183);
    assert!(!default_cli.insecure_lan_dev_only);
    let default_cfg = build_transport_config(&default_cli).expect("loopback config allowed");
    assert_eq!(
        validate_security(&default_cfg).expect("loopback mode"),
        TransportSecurityMode::LoopbackOnly
    );

    let refused_cli =
        parse_args(["--mode", "lan-dev", "--host", "192.168.1.25"]).expect("parse lan-dev");
    assert!(matches!(
        build_transport_config(&refused_cli),
        Err(DesktopError::Transport(TransportError::InsecureAddressRefused(_)))
    ));

    let usb_refused = parse_args([
        "--mode",
        "usb",
        "--host",
        "192.168.1.25",
        "--insecure-lan-dev-only",
    ])
    .expect("parse usb non-loopback");
    assert!(matches!(
        build_transport_config(&usb_refused),
        Err(DesktopError::Transport(TransportError::InsecureAddressRefused(_)))
    ));

    let allowed_cli = parse_args([
        "--mode",
        "lan-dev",
        "--host",
        "192.168.1.25",
        "--port",
        "27185",
        "--insecure-lan-dev-only",
    ])
    .expect("parse explicit lan-dev opt-in");
    let allowed_cfg = build_transport_config(&allowed_cli).expect("explicit lan-dev allowed");
    assert_eq!(allowed_cfg.addr.port(), 27185);
    assert_eq!(
        validate_security(&allowed_cfg).expect("insecure lan dev mode"),
        TransportSecurityMode::InsecureLanDevOnly
    );

    assert!(parse_args(["--port", "0"]).is_err());
    assert!(parse_args(["--adb-serial", "bad;serial"]).is_err());
    assert!(parse_args(["--mode", "wifi"]).is_err());
    assert!(parse_args(["--unknown"]).is_err());
}
