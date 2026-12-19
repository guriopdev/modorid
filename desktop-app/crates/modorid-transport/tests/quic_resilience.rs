mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{UdpProxyConfig, UdpProxyHandle};
use modorid_protocol::{
    decode_control_message, decode_input_packet, decode_video_frame, encode_control_heartbeat,
    encode_input_packet, CodecId, ControlPayload, DisconnectReason, InputEvent, InputEventType,
    InputModifier, ScreenState, VideoFlags,
};
use modorid_transport::{
    ControlChannel, DeviceIdentity, InputSender, PeerPinSet, QuicServer, QuicSession,
    VideoFrameMeta, VideoReceiver,
};

const LOOPBACK: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
const IDR_SENTINEL: &[u8] = &[0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1F, 0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C, 0x80, 0x00, 0x00, 0x00, 0x01, 0x65];

fn clone_identity(id: &DeviceIdentity) -> DeviceIdentity {
    DeviceIdentity::from_pkcs8_der(&id.export_pkcs8_der()).expect("clone DeviceIdentity")
}

fn make_frame_payload(len: usize, frame_id: u64, is_keyframe: bool) -> Vec<u8> {
    let mut payload = vec![(frame_id & 0xFF) as u8; len];
    if is_keyframe && payload.len() >= IDR_SENTINEL.len() {
        payload[..IDR_SENTINEL.len()].copy_from_slice(IDR_SENTINEL);
    }
    payload
}

async fn connect_via_proxy(
    drop_percent: u8,
    skip_initial_packets: u64,
    seed: u64,
) -> (Arc<QuicSession>, Arc<QuicSession>, UdpProxyHandle, QuicServer) {
    let server_id = DeviceIdentity::generate().expect("server id");
    let client_id = DeviceIdentity::generate().expect("client id");
    let server = QuicServer::bind(
        LOOPBACK,
        clone_identity(&server_id),
        PeerPinSet::new([client_id.public_key_bytes()]),
    )
    .expect("bind server");
    let server_addr = server.local_addr().expect("server addr");

    let proxy = UdpProxyHandle::spawn(UdpProxyConfig {
        upstream: server_addr,
        capture_bytes: false,
        drop_percent,
        skip_initial_packets,
        seed,
    })
    .await
    .expect("spawn UDP proxy");

    let client_fut = QuicSession::connect(
        LOOPBACK,
        proxy.listen_addr(),
        client_id,
        PeerPinSet::new([server_id.public_key_bytes()]),
    );
    let accept_fut = server.accept_session();
    let (client_res, server_res) = tokio::join!(client_fut, accept_fut);
    let client = client_res.expect("client connect via proxy");
    let server_session = server_res.expect("server accept via proxy");
    (client, server_session, proxy, server)
}

#[tokio::test]
async fn five_percent_packet_loss_degrades_video_without_freezing_input() {
    let (client, server_session, proxy, server) =
        connect_via_proxy(0, 0, 0x5EED_CAFE_2026_0005).await;

    let max_frag_payload = server_session
        .max_datagram_payload()
        .expect("negotiated datagram payload");
    let frame_payload_len = 2_500usize.max(max_frag_payload.saturating_mul(2).saturating_add(100));

    // Warm up 1 video frame + 2 input packets so QUIC RTT converges before enabling 5% loss.
    let mut video_rx = client.video_receiver();
    let warmup_meta = VideoFrameMeta {
        frame_id: 1,
        timestamp_us: 16_666,
        is_keyframe: true,
        codec_id: CodecId::H264,
        flags: VideoFlags::CONFIG,
        width: 1920,
        height: 1080,
    };
    server_session
        .send_video_frame(warmup_meta, &make_frame_payload(frame_payload_len, 1, true))
        .await
        .expect("send warmup frame");
    let warmup_recv = tokio::time::timeout(Duration::from_secs(2), video_rx.recv_video())
        .await
        .expect("warmup frame timeout")
        .expect("warmup frame ok")
        .expect("warmup frame present");
    assert_eq!(
        decode_video_frame(&warmup_recv)
            .expect("decode warmup")
            .frame_id(),
        1
    );

    for i in 0..2u64 {
        let ev = InputEvent::new(
            InputEventType::TOUCH_MOVE,
            1,
            InputModifier::empty(),
            0.5,
            0.5,
            0,
            i + 1,
        );
        client
            .send_input(encode_input_packet(&ev).expect("encode warmup input"))
            .await
            .expect("send warmup input");
        let raw = tokio::time::timeout(Duration::from_secs(2), server_session.recv_input())
            .await
            .expect("warmup input timeout")
            .expect("warmup input present");
        assert_eq!(
            decode_input_packet(&raw)
                .expect("decode warmup input")
                .event()
                .timestamp_us(),
            i + 1
        );
    }

    // Flip deterministic 5% bidirectional packet loss mid-session.
    proxy.set_drop_percent(5);

    const BURST_FRAMES: u64 = 120;
    const BURST_INPUTS: usize = 30;

    let force_keyframe = Arc::new(AtomicBool::new(false));
    let done_sending = Arc::new(AtomicBool::new(false));
    let sent_times: Arc<Mutex<Vec<Option<Instant>>>> =
        Arc::new(Mutex::new(vec![None; BURST_INPUTS]));

    // Server control task: flag next frame as IDR whenever KeyframeRequest arrives on Lane B.
    let srv_ctrl_session = Arc::clone(&server_session);
    let srv_ctrl_flag = Arc::clone(&force_keyframe);
    let srv_ctrl_task = tokio::spawn(async move {
        while let Some(raw) = srv_ctrl_session.recv_control_event().await {
            if let Ok(msg) = decode_control_message(&raw) {
                if msg.payload_type() == ControlPayload::KeyframeRequest {
                    srv_ctrl_flag.store(true, Ordering::Release);
                }
            }
        }
    });

    // Server input task: collect all 30 burst InputPackets and measure delivery latency.
    let srv_in_session = Arc::clone(&server_session);
    let srv_sent_times = Arc::clone(&sent_times);
    let srv_input_task = tokio::spawn(async move {
        let mut received_seq = Vec::with_capacity(BURST_INPUTS);
        let mut max_latency = Duration::ZERO;
        while received_seq.len() < BURST_INPUTS {
            let raw = tokio::time::timeout(Duration::from_secs(3), srv_in_session.recv_input())
                .await
                .expect("timed out waiting for burst InputPacket")
                .expect("Lane B input closed early");
            let decoded = decode_input_packet(&raw).expect("decode burst InputPacket");
            let ts = decoded.event().timestamp_us();
            let idx = (ts - 100) as usize;
            let sent_at = srv_sent_times
                .lock()
                .unwrap_or_else(|e| e.into_inner())[idx]
                .expect("timestamp recorded before send");
            let latency = Instant::now().saturating_duration_since(sent_at);
            if latency > max_latency {
                max_latency = latency;
            }
            received_seq.push(ts);
        }
        (received_seq, max_latency)
    });

    // Client video consumer task: drive Lane A reassembly and emit KeyframeRequest on loss.
    let cli_done = Arc::clone(&done_sending);
    let cli_video_task = tokio::spawn(async move {
        let mut burst_completed = 0u64;
        let mut idr_received = 0u64;
        loop {
            let wait = if cli_done.load(Ordering::Acquire) {
                Duration::from_millis(250)
            } else {
                Duration::from_secs(2)
            };
            match tokio::time::timeout(wait, video_rx.recv_video()).await {
                Ok(Ok(Some(frame_bytes))) => {
                    if let Ok(frame) = decode_video_frame(&frame_bytes) {
                        if frame.frame_id() >= 2 {
                            burst_completed += 1;
                            if frame.is_keyframe() {
                                idr_received += 1;
                            }
                        }
                    }
                }
                Ok(Ok(None)) => break,
                Ok(Err(_)) => break,
                Err(_) if cli_done.load(Ordering::Acquire) => break,
                Err(_) => break,
            }
        }
        (burst_completed, idr_received)
    });

    // Server video producer: 120 frames (~2.5 KiB each -> 3 datagrams/frame) at 16 ms cadence.
    let srv_vid_session = Arc::clone(&server_session);
    let srv_vid_flag = Arc::clone(&force_keyframe);
    let srv_vid_done = Arc::clone(&done_sending);
    let srv_video_task = tokio::spawn(async move {
        let mut idr_sent = 0u64;
        for i in 0..BURST_FRAMES {
            let frame_id = i + 2;
            let is_idr = srv_vid_flag.swap(false, Ordering::AcqRel);
            if is_idr {
                idr_sent += 1;
            }
            let meta = VideoFrameMeta {
                frame_id,
                timestamp_us: frame_id * 16_666,
                is_keyframe: is_idr,
                codec_id: CodecId::H264,
                flags: if is_idr {
                    VideoFlags::CONFIG
                } else {
                    VideoFlags::empty()
                },
                width: 1920,
                height: 1080,
            };
            let payload = make_frame_payload(frame_payload_len, frame_id, is_idr);
            srv_vid_session
                .send_video_frame(meta, &payload)
                .await
                .expect("send burst video frame");
            tokio::time::sleep(Duration::from_millis(16)).await;
        }
        srv_vid_done.store(true, Ordering::Release);
        idr_sent
    });

    // Client input producer: 30 InputPackets spaced 60 ms apart across the entire 5% loss burst.
    let cli_in_session = Arc::clone(&client);
    let cli_sent_times = Arc::clone(&sent_times);
    let cli_input_task = tokio::spawn(async move {
        for idx in 0..BURST_INPUTS {
            let ev = InputEvent::new(
                InputEventType::TOUCH_MOVE,
                1,
                InputModifier::empty(),
                (idx as f32) / (BURST_INPUTS as f32),
                0.5,
                0,
                100 + idx as u64,
            );
            let pkt = encode_input_packet(&ev).expect("encode burst input");
            cli_sent_times.lock().unwrap_or_else(|e| e.into_inner())[idx] = Some(Instant::now());
            cli_in_session
                .send_input(pkt)
                .await
                .expect("send burst input");
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    });

    let idr_sent = srv_video_task.await.expect("join server video producer");
    cli_input_task.await.expect("join client input producer");
    let (received_seq, max_input_latency) = srv_input_task.await.expect("join server input task");
    let (burst_completed, idr_received) = cli_video_task.await.expect("join client video task");

    let proxy_stats = proxy.stats();
    let client_stats = client.stats();
    let server_stats = server_session.stats();

    println!(
        "five_percent_packet_loss: frame_len={} B, dgrams_sent={}, dgrams_recv={}, dropped_c2s={}, dropped_s2c={}, frames_completed={} (burst={}), frames_dropped={}, kf_req_sent={}, kf_req_recv={}, idr_sent={}, idr_recv={}, inputs={}/{}, max_input_latency_ms={}, client_closed={}, server_closed={}",
        frame_payload_len,
        server_stats.datagrams_sent,
        client_stats.datagrams_received,
        proxy_stats.dropped_c2s,
        proxy_stats.dropped_s2c,
        client_stats.frames_completed,
        burst_completed,
        client_stats.frames_dropped,
        client_stats.keyframe_requests_sent,
        server_stats.keyframe_requests_received,
        idr_sent,
        idr_received,
        received_seq.len(),
        BURST_INPUTS,
        max_input_latency.as_millis(),
        client.is_closed(),
        server_session.is_closed()
    );

    assert!(
        proxy_stats.dropped_s2c + proxy_stats.dropped_c2s > 0,
        "deterministic 5% loss must drop at least one UDP datagram"
    );
    assert!(
        client_stats.keyframe_requests_sent >= 1 && server_stats.keyframe_requests_received >= 1,
        "loss must trigger KeyframeRequest on Lane B"
    );
    assert!(
        client_stats.frames_completed >= 20,
        "video must recover on IDR and deliver >= 20 frames (got {})",
        client_stats.frames_completed
    );
    let expected_seq: Vec<u64> = (100..100 + BURST_INPUTS as u64).collect();
    assert_eq!(
        received_seq, expected_seq,
        "all 30 Lane B InputPackets must arrive intact and in order"
    );
    assert!(
        max_input_latency < Duration::from_millis(1_000),
        "Lane B input latency must remain < 1000 ms (got {} ms)",
        max_input_latency.as_millis()
    );
    assert!(
        !client.is_closed() && !server_session.is_closed(),
        "session must stay alive throughout 5% loss burst"
    );

    client
        .disconnect(DisconnectReason::USER_CLOSED)
        .await
        .expect("clean disconnect");
    srv_ctrl_task.abort();
    proxy.shutdown();
    server.close();
}

#[tokio::test]
async fn cable_pull_triggers_disconnect_and_zeroize_within_3s() {
    let (client, server_session, proxy, server) =
        connect_via_proxy(0, 0, 0xCAB1_E901_0000_0001).await;

    // Wait for >= 1 successful heartbeat exchange on both sides so cut starts right after liveness.
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.stats().heartbeats_received < 1
            || server_session.stats().heartbeats_received < 1
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("initial heartbeat exchange");

    assert!(!client.ephemeral_secrets_wiped());
    assert!(!server_session.ephemeral_secrets_wiped());
    assert!(!client.is_closed());
    assert!(!server_session.is_closed());

    let cut_at = Instant::now();
    proxy.cut_link();

    let client_elapsed = tokio::time::timeout(Duration::from_secs(4), async {
        while !(client.is_closed() && client.ephemeral_secrets_wiped()) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        cut_at.elapsed()
    })
    .await
    .expect("client must disconnect and zeroize after cable pull");

    let server_elapsed = tokio::time::timeout(Duration::from_secs(4), async {
        while !(server_session.is_closed() && server_session.ephemeral_secrets_wiped()) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        cut_at.elapsed()
    })
    .await
    .expect("server must disconnect and zeroize after cable pull");

    let client_reason = client.stats().disconnect_reason;
    let server_reason = server_session.stats().disconnect_reason;

    println!(
        "cable_pull_triggers_disconnect_and_zeroize_within_3s: client_elapsed_ms={}, server_elapsed_ms={}, client_reason={client_reason:?}, server_reason={server_reason:?}",
        client_elapsed.as_millis(),
        server_elapsed.as_millis()
    );

    assert!(
        client_elapsed >= Duration::from_millis(1_800),
        "client disconnected too early ({} ms); expected ~2 s heartbeat watchdog",
        client_elapsed.as_millis()
    );
    assert!(
        client_elapsed <= Duration::from_secs(3),
        "client exceeded strict <= 3.0 s NFR-06 deadline ({} ms)",
        client_elapsed.as_millis()
    );
    assert!(
        server_elapsed >= Duration::from_millis(1_800),
        "server disconnected too early ({} ms); expected ~2 s heartbeat watchdog",
        server_elapsed.as_millis()
    );
    assert!(
        server_elapsed <= Duration::from_secs(3),
        "server exceeded strict <= 3.0 s NFR-06 deadline ({} ms)",
        server_elapsed.as_millis()
    );
    assert_eq!(client_reason, Some(DisconnectReason::HEARTBEAT_TIMEOUT));
    assert_eq!(server_reason, Some(DisconnectReason::HEARTBEAT_TIMEOUT));

    proxy.shutdown();
    server.close();
}

#[tokio::test]
async fn heartbeat_replay_terminates_session_and_wipes_keys() {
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

    // Let client's initial watchdog heartbeat (seq=1) land before jumping to seq=500 so the
    // duplicate seq=500 arrives unambiguously before the next 500 ms watchdog tick.
    tokio::time::timeout(Duration::from_secs(1), async {
        while server_session.stats().heartbeats_received < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("initial heartbeat received by server");
    let baseline_hb = server_session.stats().heartbeats_received;

    let hb_500 = encode_control_heartbeat(500, 123_456, 80, true, ScreenState::ON)
        .expect("encode heartbeat 500");
    client
        .send_control(hb_500.clone())
        .await
        .expect("send valid heartbeat 500");

    tokio::time::timeout(Duration::from_secs(1), async {
        while server_session.stats().heartbeats_received <= baseline_hb {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("server accepted heartbeat 500");
    assert!(!server_session.ephemeral_secrets_wiped());

    let replay_at = Instant::now();
    client
        .send_control(hb_500)
        .await
        .expect("send replayed heartbeat 500");

    let elapsed = tokio::time::timeout(Duration::from_secs(1), async {
        while !(server_session.is_closed() && server_session.ephemeral_secrets_wiped()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        replay_at.elapsed()
    })
    .await
    .expect("server must terminate and wipe ephemeral keys within 1 s on replay");

    let reason = server_session.stats().disconnect_reason;
    println!(
        "heartbeat_replay_terminates_session_and_wipes_keys: elapsed_ms={}, reason={reason:?}",
        elapsed.as_millis()
    );
    assert_eq!(reason, Some(DisconnectReason::AUTH_FAILED));
    assert!(server_session.ephemeral_secrets_wiped());

    let _ = client.disconnect(DisconnectReason::USER_CLOSED).await;
}
