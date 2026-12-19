//! `modorid-desktop` receiver library wiring `modorid-protocol`, `modorid-transport`, and `modorid-core`.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use modorid_core::decoder::{DecoderConfig, DecoderError, NullTestDecoder, VideoDecoder};
use modorid_core::h264::SpsPpsCache;
use modorid_core::input::{InputMapper, KeyCode, ViewportMapper};
use modorid_core::queue::LatestFrameQueue;
use modorid_protocol::{
    decode_control_message, decode_input_packet, decode_video_frame, encode_control_handshake,
    encode_video_frame, CapabilityFlags, CodecId, ControlPayload, DeviceCaps, DisconnectReason,
    InputModifier, ProtocolError, VideoFlags, VideoFrameInput, PROTOCOL_VERSION,
};
use modorid_transport::{
    decode_ed25519_hex, validate_security, validate_serial, ControlChannel, DeviceIdentity,
    InboundMessage, InputSender, PeerPinSet, QuicServer, QuicSession, TcpSession, TcpTransportConfig,
    TransportError, TransportSession, VideoReceiver,
};
use thiserror::Error;
use tokio::sync::watch;

/// Default Level 1 loopback host (`CON-04`).
pub const DEFAULT_HOST: &str = "127.0.0.1";
/// Default Level 1 TCP port (matches `mirror-helper` and `adb forward`).
pub const DEFAULT_PORT: u16 = 27183;

const SMOKE_WIDTH: u16 = 1920;
const SMOKE_HEIGHT: u16 = 1080;
const SMOKE_QUIC_LARGE_FRAME_LEN: usize = 2_560;
const SMOKE_TIMEOUT: Duration = Duration::from_secs(5);
const CONSUMER_POLL_TIMEOUT: Duration = Duration::from_millis(25);
const WIPE_POLL_ATTEMPTS: usize = 50;

/// Receiver operating mode selected via `--mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    Usb,
    LanDev,
    Quic,
}

/// Parsed command-line configuration for `modorid-desktop`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliConfig {
    pub mode: RunMode,
    pub host: String,
    pub port: u16,
    pub adb_serial: Option<String>,
    pub pinned_key_hex: Option<String>,
    pub insecure_lan_dev_only: bool,
    pub smoke_loopback: bool,
    pub smoke_quic_loopback: bool,
    pub help: bool,
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            mode: RunMode::Usb,
            host: DEFAULT_HOST.to_string(),
            port: DEFAULT_PORT,
            adb_serial: None,
            pinned_key_hex: None,
            insecure_lan_dev_only: false,
            smoke_loopback: false,
            smoke_quic_loopback: false,
            help: false,
        }
    }
}

/// Errors produced by CLI parsing, session orchestration, or the loopback smoke test.
///
/// Diagnostic text intentionally omits raw video payloads, keycodes, and coordinates (`T-08`).
#[derive(Debug, Error)]
pub enum DesktopError {
    #[error("invalid arguments: {0}")]
    InvalidArgs(String),
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[error(transparent)]
    Decoder(#[from] DecoderError),
    #[error("smoke test check failed: {0}")]
    SmokeFailed(String),
    #[error("internal task failed: {0}")]
    TaskJoin(String),
}

/// Summary counters returned at the end of a receiver session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReceiverStats {
    pub frames_received: u64,
    pub frames_decoded: u64,
    pub frames_dropped: u64,
    pub input_sent: u64,
    pub bytes_received: u64,
    pub clean_disconnect: bool,
    pub ephemeral_secrets_wiped: bool,
}

/// Encoded video frame placed into [`LatestFrameQueue`].
#[derive(Debug, Clone)]
pub struct EncodedFrame {
    pub frame_id: u64,
    pub timestamp_us: u64,
    pub is_keyframe: bool,
    pub codec: CodecId,
    pub width: u32,
    pub height: u32,
    pub sps_pps_config: Option<Vec<u8>>,
    pub payload: Vec<u8>,
}

/// Usage help text for the `modorid-desktop` CLI.
pub fn usage_text() -> &'static str {
    concat!(
        "Usage: modorid-desktop [OPTIONS]\n",
        "\n",
        "Options:\n",
        "  --mode usb|lan-dev|quic   Transport mode (default: usb)\n",
        "  --host <ip>               Target host IP (default: 127.0.0.1)\n",
        "  --port <port>             Target TCP/UDP port 1..=65535 (default: 27183)\n",
        "  --adb-serial <serial>     Establish and clean up adb forward in usb mode\n",
        "  --pinned-key-hex <hex>    64-hex-char peer Ed25519 public key (required for quic)\n",
        "  --insecure-lan-dev-only   Allow plaintext LAN dev mode (CON-04 opt-in)\n",
        "  --smoke-loopback          Run end-to-end TCP loopback self-test and exit\n",
        "  --smoke-quic-loopback     Run end-to-end QUIC/TLS 1.3 loopback self-test and exit\n",
        "  -h, --help                Show this help message\n"
    )
}

fn next_value(
    flag: &str,
    iter: &mut impl Iterator<Item = String>,
) -> Result<String, DesktopError> {
    iter.next()
        .ok_or_else(|| DesktopError::InvalidArgs(format!("missing value for {flag}")))
}

/// Hand-parsed CLI argument parser with zero extra derive dependencies.
pub fn parse_args<I, S>(args: I) -> Result<CliConfig, DesktopError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut cfg = CliConfig::default();
    let mut iter = args.into_iter().map(Into::into);

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                cfg.help = true;
            }
            "--mode" => {
                let raw = next_value("--mode", &mut iter)?;
                cfg.mode = match raw.as_str() {
                    "usb" => RunMode::Usb,
                    "lan-dev" => RunMode::LanDev,
                    "quic" => RunMode::Quic,
                    other => {
                        return Err(DesktopError::InvalidArgs(format!(
                            "unsupported --mode '{other}' (expected 'usb', 'lan-dev', or 'quic')"
                        )));
                    }
                };
            }
            "--host" => {
                let raw = next_value("--host", &mut iter)?;
                if raw.is_empty() {
                    return Err(DesktopError::InvalidArgs("--host must not be empty".into()));
                }
                cfg.host = raw;
            }
            "--port" => {
                let raw = next_value("--port", &mut iter)?;
                let port: u16 = raw
                    .parse()
                    .map_err(|_| DesktopError::InvalidArgs(format!("invalid --port '{raw}'")))?;
                if port == 0 {
                    return Err(DesktopError::InvalidArgs(
                        "--port must be in 1..=65535".into(),
                    ));
                }
                cfg.port = port;
            }
            "--adb-serial" => {
                let raw = next_value("--adb-serial", &mut iter)?;
                validate_serial(&raw)?;
                cfg.adb_serial = Some(raw);
            }
            "--pinned-key-hex" => {
                let raw = next_value("--pinned-key-hex", &mut iter)?;
                if raw.is_empty() {
                    return Err(DesktopError::InvalidArgs(
                        "--pinned-key-hex must not be empty".into(),
                    ));
                }
                cfg.pinned_key_hex = Some(raw);
            }
            "--insecure-lan-dev-only" => {
                cfg.insecure_lan_dev_only = true;
            }
            "--smoke-loopback" => {
                cfg.smoke_loopback = true;
            }
            "--smoke-quic-loopback" => {
                cfg.smoke_quic_loopback = true;
            }
            other => {
                return Err(DesktopError::InvalidArgs(format!(
                    "unknown argument '{other}'"
                )));
            }
        }
    }

    Ok(cfg)
}

/// Parses and validates the target [`SocketAddr`] from CLI flags.
pub fn build_quic_target_addr(cli: &CliConfig) -> Result<SocketAddr, DesktopError> {
    if cli.port == 0 {
        return Err(DesktopError::InvalidArgs(
            "--port must be in 1..=65535".into(),
        ));
    }
    let ip: IpAddr = cli
        .host
        .parse()
        .map_err(|_| DesktopError::InvalidArgs(format!("invalid --host IP '{}'", cli.host)))?;
    Ok(SocketAddr::new(ip, cli.port))
}

/// Builds a fail-closed [`PeerPinSet`] from `--pinned-key-hex` (`CON-04`, `T-02`).
///
/// Rejects missing, truncated, oversized, or non-hex Ed25519 keys with zero plaintext fallback.
pub fn build_quic_pin_set(cli: &CliConfig) -> Result<PeerPinSet, DesktopError> {
    let hex = cli.pinned_key_hex.as_deref().ok_or_else(|| {
        DesktopError::InvalidArgs(
            "--mode quic requires --pinned-key-hex <64-hex-char Ed25519 public key> (CON-04, T-02)"
                .into(),
        )
    })?;
    let key = decode_ed25519_hex(hex)?;
    let pins = PeerPinSet::new([key]);
    if pins.is_empty() {
        return Err(DesktopError::InvalidArgs(
            "pinned Ed25519 key set must not be empty".into(),
        ));
    }
    Ok(pins)
}

/// Converts parsed CLI flags into a validated [`TcpTransportConfig`].
///
/// Enforces fail-closed `CON-04` policy: non-loopback targets are refused unless
/// `--mode lan-dev --insecure-lan-dev-only` is explicitly specified.
/// `RunMode::Quic` is always refused here so QUIC never falls back to TCP.
pub fn build_transport_config(cli: &CliConfig) -> Result<TcpTransportConfig, DesktopError> {
    if cli.mode == RunMode::Quic {
        return Err(DesktopError::InvalidArgs(
            "--mode quic requires QUIC/TLS 1.3 transport; plaintext TCP config is refused (CON-04)"
                .into(),
        ));
    }
    if cli.port == 0 {
        return Err(DesktopError::InvalidArgs(
            "--port must be in 1..=65535".into(),
        ));
    }
    if let Some(serial) = cli.adb_serial.as_deref() {
        validate_serial(serial)?;
    }

    let ip: IpAddr = cli
        .host
        .parse()
        .map_err(|_| DesktopError::InvalidArgs(format!("invalid --host IP '{}'", cli.host)))?;

    let cfg = TcpTransportConfig {
        addr: SocketAddr::new(ip, cli.port),
        allow_insecure_lan_dev: cli.mode == RunMode::LanDev && cli.insecure_lan_dev_only,
        connect_timeout: TcpTransportConfig::DEFAULT_CONNECT_TIMEOUT,
    };

    let _mode = validate_security(&cfg)?;
    Ok(cfg)
}

fn spawn_decoder_worker(
    mut decoder: Box<dyn VideoDecoder>,
    consumer_queue: Arc<LatestFrameQueue<EncodedFrame>>,
) -> tokio::task::JoinHandle<u64> {
    tokio::task::spawn_blocking(move || -> u64 {
        let mut frames_decoded = 0u64;
        let mut configured: Option<(CodecId, u32, u32)> = None;
        let mut local_params = SpsPpsCache::new();

        loop {
            let frame = match consumer_queue.pop_timeout(CONSUMER_POLL_TIMEOUT) {
                Some(frame) => frame,
                None if consumer_queue.is_closed() => break,
                None => continue,
            };
            local_params.update_from_annex_b(&frame.payload);
            if let Some(cfg_bytes) = frame.sps_pps_config.as_deref() {
                local_params.update_from_annex_b(cfg_bytes);
            }

            if frame.width > 0 && frame.height > 0 {
                let target = (frame.codec, frame.width, frame.height);
                if configured != Some(target) {
                    let sps_pps = frame
                        .sps_pps_config
                        .clone()
                        .or_else(|| local_params.build_config_annex_b());
                    let dec_cfg = DecoderConfig {
                        codec: frame.codec,
                        width: frame.width,
                        height: frame.height,
                        prefer_hardware: true,
                    };
                    if let Err(err) = decoder.configure(&dec_cfg, sps_pps.as_deref()) {
                        tracing::warn!(error = %err, "video decoder configure failed");
                        continue;
                    }
                    configured = Some(target);
                }
            }

            match decoder.decode(&frame.payload, frame.timestamp_us, frame.is_keyframe) {
                Ok(Some(_decoded)) => frames_decoded += 1,
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(
                        frame_id = frame.frame_id,
                        error = %err,
                        "video decode failed"
                    );
                }
            }
        }

        if let Err(err) = decoder.flush() {
            tracing::debug!(error = %err, "video decoder flush returned error");
        }
        frames_decoded
    })
}

fn enqueue_video_frame(
    payload: &[u8],
    sps_pps_cache: &mut SpsPpsCache,
    last_dims: &mut (u32, u32),
    queue: &LatestFrameQueue<EncodedFrame>,
) -> Result<(), DesktopError> {
    let video = decode_video_frame(payload)?;
    let annex_b = video.payload().bytes().to_vec();
    let sps_changed = sps_pps_cache.update_from_annex_b(&annex_b);
    let sps_pps_config = if sps_pps_cache.is_ready() && (sps_changed || video.is_keyframe()) {
        sps_pps_cache.build_config_annex_b()
    } else {
        None
    };

    let w = u32::from(video.width());
    let h = u32::from(video.height());
    let (width, height) = if w > 0 && h > 0 {
        *last_dims = (w, h);
        (w, h)
    } else {
        *last_dims
    };

    queue.push(EncodedFrame {
        frame_id: video.frame_id(),
        timestamp_us: video.timestamp_us(),
        is_keyframe: video.is_keyframe(),
        codec: video.codec_id(),
        width,
        height,
        sps_pps_config,
        payload: annex_b,
    });
    Ok(())
}

/// Runs the receiver loop over an established [`TcpSession`].
///
/// Incoming `CHANNEL_VIDEO` payloads are decoded with `modorid_protocol::decode_video_frame`,
/// tracked through [`SpsPpsCache`], pushed into the 1-frame [`LatestFrameQueue`], and decoded on a
/// dedicated blocking worker thread. When `shutdown_rx` turns `true`, sends
/// `DisconnectNotice(USER_CLOSED)` cleanly before draining and closing the queue.
pub async fn run_session(
    session: Arc<TcpSession>,
    decoder: Box<dyn VideoDecoder>,
    queue: Arc<LatestFrameQueue<EncodedFrame>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<ReceiverStats, DesktopError> {
    let decoder_task = spawn_decoder_worker(decoder, Arc::clone(&queue));

    let mut frames_received = 0u64;
    let mut bytes_received = 0u64;
    let mut clean_disconnect = false;
    let mut sps_pps_cache = SpsPpsCache::new();
    let mut last_dims = (0u32, 0u32);

    if *shutdown_rx.borrow() {
        clean_disconnect = session
            .disconnect(DisconnectReason::USER_CLOSED)
            .await
            .is_ok();
    } else {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        match session.disconnect(DisconnectReason::USER_CLOSED).await {
                            Ok(()) => clean_disconnect = true,
                            Err(err) => {
                                tracing::debug!(error = %err, "failed to send DisconnectNotice");
                            }
                        }
                        break;
                    }
                }
                msg_res = session.recv_message() => {
                    match msg_res {
                        Ok(Some(InboundMessage::Video(payload))) => {
                            if let Err(err) = enqueue_video_frame(
                                &payload,
                                &mut sps_pps_cache,
                                &mut last_dims,
                                &queue,
                            ) {
                                queue.close();
                                let _ = decoder_task.await;
                                return Err(err);
                            }
                            bytes_received += payload.len() as u64;
                            frames_received += 1;
                        }
                        Ok(Some(InboundMessage::Control(payload))) => {
                            let ctrl = match decode_control_message(&payload) {
                                Ok(c) => c,
                                Err(err) => {
                                    queue.close();
                                    let _ = decoder_task.await;
                                    return Err(DesktopError::Protocol(err));
                                }
                            };
                            bytes_received += payload.len() as u64;
                            if ctrl.payload_type() == ControlPayload::DisconnectNotice {
                                clean_disconnect = true;
                                break;
                            }
                        }
                        Ok(Some(InboundMessage::Input(payload))) => {
                            bytes_received += payload.len() as u64;
                        }
                        Ok(None) => {
                            break;
                        }
                        Err(err) => {
                            queue.close();
                            let _ = decoder_task.await;
                            return Err(DesktopError::Transport(err));
                        }
                    }
                }
            }
        }
    }

    queue.close();
    let frames_decoded = decoder_task
        .await
        .map_err(|err| DesktopError::TaskJoin(err.to_string()))?;
    let q_stats = queue.stats();

    Ok(ReceiverStats {
        frames_received,
        frames_decoded,
        frames_dropped: q_stats.dropped,
        input_sent: 0,
        bytes_received,
        clean_disconnect,
        ephemeral_secrets_wiped: false,
    })
}

/// Runs the receiver loop over an encrypted split-lane [`QuicSession`].
///
/// Consumes reassembled Lane A unreliable video datagrams via `session.video_receiver()`,
/// feeds them into the shared [`LatestFrameQueue`] + [`SpsPpsCache`] + [`VideoDecoder`] worker,
/// sends `DisconnectNotice(USER_CLOSED)` on shutdown, and reports `ephemeral_secrets_wiped`.
pub async fn run_quic_session(
    session: Arc<QuicSession>,
    decoder: Box<dyn VideoDecoder>,
    queue: Arc<LatestFrameQueue<EncodedFrame>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<ReceiverStats, DesktopError> {
    let decoder_task = spawn_decoder_worker(decoder, Arc::clone(&queue));
    let mut video_rx = session.video_receiver();

    let mut frames_received = 0u64;
    let mut bytes_received = 0u64;
    let mut clean_disconnect = false;
    let mut sps_pps_cache = SpsPpsCache::new();
    let mut last_dims = (0u32, 0u32);

    if *shutdown_rx.borrow() {
        clean_disconnect = session
            .disconnect(DisconnectReason::USER_CLOSED)
            .await
            .is_ok();
    } else {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        match session.disconnect(DisconnectReason::USER_CLOSED).await {
                            Ok(()) => clean_disconnect = true,
                            Err(err) => {
                                tracing::debug!(error = %err, "failed to send QUIC DisconnectNotice");
                            }
                        }
                        break;
                    }
                }
                msg_res = video_rx.recv_video() => {
                    match msg_res {
                        Ok(Some(payload)) => {
                            if let Err(err) = enqueue_video_frame(
                                &payload,
                                &mut sps_pps_cache,
                                &mut last_dims,
                                &queue,
                            ) {
                                queue.close();
                                let _ = decoder_task.await;
                                return Err(err);
                            }
                            bytes_received += payload.len() as u64;
                            frames_received += 1;
                        }
                        Ok(None) => {
                            clean_disconnect = session.stats().disconnect_reason
                                == Some(DisconnectReason::USER_CLOSED);
                            break;
                        }
                        Err(err) => {
                            queue.close();
                            let _ = decoder_task.await;
                            return Err(DesktopError::Transport(err));
                        }
                    }
                }
            }
        }
    }

    queue.close();
    let frames_decoded = decoder_task
        .await
        .map_err(|err| DesktopError::TaskJoin(err.to_string()))?;
    let q_stats = queue.stats();

    if session.is_closed() && !session.ephemeral_secrets_wiped() {
        for _ in 0..WIPE_POLL_ATTEMPTS {
            if session.ephemeral_secrets_wiped() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    Ok(ReceiverStats {
        frames_received,
        frames_decoded,
        frames_dropped: q_stats.dropped,
        input_sent: 0,
        bytes_received,
        clean_disconnect,
        ephemeral_secrets_wiped: session.ephemeral_secrets_wiped(),
    })
}

fn default_handshake_bytes() -> Result<Vec<u8>, DesktopError> {
    let caps = DeviceCaps {
        max_width: SMOKE_WIDTH,
        max_height: SMOKE_HEIGHT,
        max_fps: 60,
        capabilities: CapabilityFlags::H264,
    };
    Ok(encode_control_handshake(
        PROTOCOL_VERSION,
        &[0x11u8; 8],
        &[0x22u8; 32],
        None,
        Some(caps),
        Some(&[0x33u8; 16]),
    )?)
}

fn build_smoke_video_packets() -> Result<Vec<Vec<u8>>, DesktopError> {
    let config = [
        0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1F, // SPS
        0, 0, 0, 1, 0x68, 0xCE, 0x3C, 0x80, // PPS
    ];
    let idr = [
        0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1F, // SPS
        0, 0, 0, 1, 0x68, 0xCE, 0x3C, 0x80, // PPS
        0, 0, 0, 1, 0x65, 0x88, 0x84, 0x21, // IDR
    ];
    let p_frame_1 = [0, 0, 0, 1, 0x41, 0x9A, 0x22, 0x33];
    let p_frame_2 = [0, 0, 1, 0x41, 0x9A, 0x44, 0x55];

    let specs = [
        (1u64, 0u64, false, VideoFlags::CONFIG, &config[..]),
        (2, 16_666, true, VideoFlags::empty(), &idr[..]),
        (3, 33_333, false, VideoFlags::empty(), &p_frame_1[..]),
        (4, 50_000, false, VideoFlags::empty(), &p_frame_2[..]),
    ];

    specs
        .into_iter()
        .map(|(frame_id, timestamp_us, is_keyframe, flags, payload)| {
            Ok(encode_video_frame(VideoFrameInput {
                frame_id,
                timestamp_us,
                is_keyframe,
                codec_id: CodecId::H264,
                flags,
                width: SMOKE_WIDTH,
                height: SMOKE_HEIGHT,
                fragment_index: 0,
                fragment_count: 1,
                payload,
            })?)
        })
        .collect()
}

fn build_smoke_input_packets() -> Result<Vec<Vec<u8>>, DesktopError> {
    let mut mapper =
        InputMapper::new(ViewportMapper::from_dimensions(1920.0, 1080.0, 1080.0, 1920.0));
    let rect = mapper.viewport_rect();
    let right = rect.x + rect.width - 1.0;
    let bottom = rect.y + rect.height - 1.0;
    let none = InputModifier::empty();

    let events = [
        mapper
            .map_pointer_down(rect.x, rect.y, 0, none, 1_000)
            .ok_or_else(|| DesktopError::SmokeFailed("top-left down returned None".into()))?,
        mapper
            .map_pointer_up(rect.x, rect.y, 0, none, 2_000)
            .ok_or_else(|| DesktopError::SmokeFailed("top-left up returned None".into()))?,
        mapper
            .map_pointer_down(right, bottom, 0, none, 3_000)
            .ok_or_else(|| DesktopError::SmokeFailed("bottom-right down returned None".into()))?,
        mapper
            .map_pointer_up(right, bottom, 0, none, 4_000)
            .ok_or_else(|| DesktopError::SmokeFailed("bottom-right up returned None".into()))?,
        mapper
            .map_pointer_down(rect.x + 20.0, rect.y + 20.0, 0, none, 5_000)
            .ok_or_else(|| DesktopError::SmokeFailed("drag start returned None".into()))?,
        mapper
            .map_pointer_move(-50.0, 5_000.0, 0, none, 6_000)
            .ok_or_else(|| DesktopError::SmokeFailed("drag clamp move returned None".into()))?,
        mapper
            .map_pointer_up(5_000.0, -50.0, 0, none, 7_000)
            .ok_or_else(|| DesktopError::SmokeFailed("drag clamp up returned None".into()))?,
        mapper
            .map_scroll(0.0, -12.0, none, 8_000)
            .ok_or_else(|| DesktopError::SmokeFailed("scroll returned None".into()))?,
        mapper
            .map_key(KeyCode::Enter, none, 9_000)
            .ok_or_else(|| DesktopError::SmokeFailed("Enter key returned None".into()))?,
    ];

    events
        .iter()
        .map(|ev| Ok(mapper.to_flatbuffers_bytes(ev)?))
        .collect()
}

/// Runs a full in-process TCP loopback smoke test verifying:
/// 1. `Handshake` version exchange on `127.0.0.1:0`
/// 2. Synthetic H.264 Annex-B SPS/PPS + IDR + P-frame decoding via [`LatestFrameQueue`] + [`NullTestDecoder`]
/// 3. Edge-to-edge `InputPacket` events (`(0,0)`, `(1,1)`, drag clamp, scroll, Enter)
/// 4. Clean `DisconnectNotice(USER_CLOSED)` teardown verified on the mock helper server
pub async fn run_smoke_loopback() -> Result<ReceiverStats, DesktopError> {
    let listen_cfg = TcpTransportConfig::usb_loopback(0);
    let (listener, security_mode) = TcpSession::bind_listener(&listen_cfg).await?;
    let server_addr = listener.local_addr().map_err(TransportError::Io)?;

    let server_task = tokio::spawn(async move {
        let server = TcpSession::accept_one(&listener, security_mode).await?;

        let client_hs = match server.recv_message().await? {
            Some(InboundMessage::Control(bytes)) => {
                let msg = decode_control_message(&bytes)?;
                let hs = msg
                    .payload_as_handshake()
                    .ok_or_else(|| DesktopError::SmokeFailed("expected client Handshake".into()))?;
                hs.protocol_version() == PROTOCOL_VERSION
            }
            _ => false,
        };
        if !client_hs {
            return Err(DesktopError::SmokeFailed(
                "missing or mismatched client Handshake".into(),
            ));
        }

        server.send_control(default_handshake_bytes()?).await?;

        for frame_bytes in build_smoke_video_packets()? {
            server.send_video(frame_bytes).await?;
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        let mut inputs_received = 0u64;
        let mut disconnect_reason = None;
        while let Some(msg) = server.recv_message().await? {
            match msg {
                InboundMessage::Input(bytes) => {
                    let _ = decode_input_packet(&bytes)?;
                    inputs_received += 1;
                }
                InboundMessage::Control(bytes) => {
                    let ctrl = decode_control_message(&bytes)?;
                    if let Some(notice) = ctrl.payload_as_disconnect_notice() {
                        disconnect_reason = Some(notice.reason());
                        break;
                    }
                }
                InboundMessage::Video(_) => {}
            }
        }

        Ok::<(u64, Option<DisconnectReason>), DesktopError>((inputs_received, disconnect_reason))
    });

    let client_cfg = TcpTransportConfig::usb_loopback(server_addr.port());
    let session = Arc::new(TcpSession::connect(&client_cfg).await?);

    session.send_control(default_handshake_bytes()?).await?;
    let server_hs_ok = match tokio::time::timeout(SMOKE_TIMEOUT, session.recv_message())
        .await
        .map_err(|_| DesktopError::SmokeFailed("timed out waiting for server Handshake".into()))??
    {
        Some(InboundMessage::Control(bytes)) => {
            let msg = decode_control_message(&bytes)?;
            msg.payload_as_handshake()
                .is_some_and(|hs| hs.protocol_version() == PROTOCOL_VERSION)
        }
        _ => false,
    };
    if !server_hs_ok {
        return Err(DesktopError::SmokeFailed(
            "missing or mismatched server Handshake".into(),
        ));
    }

    let queue = Arc::new(LatestFrameQueue::new());
    let decoder: Box<dyn VideoDecoder> = Box::new(NullTestDecoder::new());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let session_task = tokio::spawn(run_session(
        Arc::clone(&session),
        decoder,
        Arc::clone(&queue),
        shutdown_rx,
    ));

    let input_packets = build_smoke_input_packets()?;
    let mut input_sent = 0u64;
    for packet in input_packets {
        session.send_input(packet).await?;
        input_sent += 1;
    }

    let wait_start = tokio::time::Instant::now();
    while wait_start.elapsed() < SMOKE_TIMEOUT {
        let q_stats = queue.stats();
        if q_stats.enqueued >= 4
            && q_stats.delivered >= 1
            && q_stats.delivered + q_stats.dropped >= q_stats.enqueued
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;

    let _ = shutdown_tx.send(true);

    let mut stats = tokio::time::timeout(SMOKE_TIMEOUT, session_task)
        .await
        .map_err(|_| DesktopError::SmokeFailed("timed out waiting for session task".into()))?
        .map_err(|err| DesktopError::TaskJoin(err.to_string()))??;

    let (inputs_received, disconnect_reason) = tokio::time::timeout(SMOKE_TIMEOUT, server_task)
        .await
        .map_err(|_| DesktopError::SmokeFailed("timed out waiting for mock server".into()))?
        .map_err(|err| DesktopError::TaskJoin(err.to_string()))??;

    if inputs_received != input_sent {
        return Err(DesktopError::SmokeFailed(format!(
            "server received {inputs_received} input packets, expected {input_sent}"
        )));
    }
    if disconnect_reason != Some(DisconnectReason::USER_CLOSED) {
        return Err(DesktopError::SmokeFailed(format!(
            "expected DisconnectReason::USER_CLOSED, got {disconnect_reason:?}"
        )));
    }

    stats.input_sent = input_sent;
    stats.clean_disconnect = stats.clean_disconnect && disconnect_reason == Some(DisconnectReason::USER_CLOSED);
    Ok(stats)
}

fn build_smoke_quic_video_packets() -> Result<Vec<Vec<u8>>, DesktopError> {
    let mut packets = build_smoke_video_packets()?;
    let mut large_p_frame = vec![0xA5u8; SMOKE_QUIC_LARGE_FRAME_LEN];
    large_p_frame[..6].copy_from_slice(&[0, 0, 0, 1, 0x41, 0x9A]);
    packets.push(encode_video_frame(VideoFrameInput {
        frame_id: 5,
        timestamp_us: 66_666,
        is_keyframe: false,
        codec_id: CodecId::H264,
        flags: VideoFlags::empty(),
        width: SMOKE_WIDTH,
        height: SMOKE_HEIGHT,
        fragment_index: 0,
        fragment_count: 1,
        payload: &large_p_frame,
    })?);
    Ok(packets)
}

/// Runs a full in-process encrypted split-lane QUIC/TLS 1.3 loopback smoke test verifying:
/// 1. Mutual pinned-Ed25519 TLS 1.3 (`ALPN = modorid/1`) and post-TLS X25519 handshake on `127.0.0.1:0`
/// 2. Synthetic H.264 Annex-B SPS/PPS + IDR + P-frame + multi-fragment (`2,560 B`) Lane A datagram streaming
/// 3. Edge-to-edge `InputPacket` events over Lane B reliable stream
/// 4. Clean `DisconnectNotice(USER_CLOSED)` teardown and `ephemeral_secrets_wiped == true` on both peers
pub async fn run_smoke_quic_loopback() -> Result<ReceiverStats, DesktopError> {
    let server_identity = DeviceIdentity::generate()?;
    let client_identity = DeviceIdentity::generate()?;
    let server_pins = PeerPinSet::new([client_identity.public_key_bytes()]);
    let client_pins = PeerPinSet::new([server_identity.public_key_bytes()]);

    let loopback_any = SocketAddr::from(([127, 0, 0, 1], 0));
    let server = QuicServer::bind(loopback_any, server_identity, server_pins)?;
    let server_addr = server.local_addr()?;

    let video_packets = build_smoke_quic_video_packets()?;
    let expected_frames = video_packets.len() as u64;

    let server_task = tokio::spawn(async move {
        let srv_session = tokio::time::timeout(SMOKE_TIMEOUT, server.accept_session())
            .await
            .map_err(|_| DesktopError::SmokeFailed("timed out accepting QUIC client".into()))??;

        for frame_bytes in video_packets {
            srv_session.send_video(frame_bytes).await?;
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        let mut inputs_received = 0u64;
        while let Some(bytes) = srv_session.recv_input().await {
            let _ = decode_input_packet(&bytes)?;
            inputs_received += 1;
        }

        let wait_start = tokio::time::Instant::now();
        while wait_start.elapsed() < SMOKE_TIMEOUT
            && (!srv_session.is_closed() || !srv_session.ephemeral_secrets_wiped())
        {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }

        let srv_stats = srv_session.stats();
        let wiped = srv_session.ephemeral_secrets_wiped();
        server.close();
        Ok::<(u64, u64, Option<DisconnectReason>, bool), DesktopError>((
            inputs_received,
            srv_stats.datagrams_sent,
            srv_stats.disconnect_reason,
            wiped,
        ))
    });

    let session = QuicSession::connect(loopback_any, server_addr, client_identity, client_pins)
        .await?;

    let queue = Arc::new(LatestFrameQueue::new());
    let decoder: Box<dyn VideoDecoder> = Box::new(NullTestDecoder::new());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let session_task = tokio::spawn(run_quic_session(
        Arc::clone(&session),
        decoder,
        Arc::clone(&queue),
        shutdown_rx,
    ));

    let input_packets = build_smoke_input_packets()?;
    let mut input_sent = 0u64;
    for packet in input_packets {
        session.send_input(packet).await?;
        input_sent += 1;
    }

    let wait_start = tokio::time::Instant::now();
    while wait_start.elapsed() < SMOKE_TIMEOUT {
        let q_stats = queue.stats();
        if q_stats.enqueued >= expected_frames
            && q_stats.delivered >= 1
            && q_stats.delivered + q_stats.dropped >= q_stats.enqueued
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;

    let _ = shutdown_tx.send(true);

    let mut stats = tokio::time::timeout(SMOKE_TIMEOUT, session_task)
        .await
        .map_err(|_| DesktopError::SmokeFailed("timed out waiting for QUIC session task".into()))?
        .map_err(|err| DesktopError::TaskJoin(err.to_string()))??;

    let (inputs_received, datagrams_sent, server_reason, server_wiped) =
        tokio::time::timeout(SMOKE_TIMEOUT, server_task)
            .await
            .map_err(|_| DesktopError::SmokeFailed("timed out waiting for QUIC mock server".into()))?
            .map_err(|err| DesktopError::TaskJoin(err.to_string()))??;

    if datagrams_sent <= expected_frames {
        return Err(DesktopError::SmokeFailed(format!(
            "expected multi-fragment Lane A datagrams (> {expected_frames}), got {datagrams_sent}"
        )));
    }
    if inputs_received != input_sent {
        return Err(DesktopError::SmokeFailed(format!(
            "QUIC server received {inputs_received} input packets, expected {input_sent}"
        )));
    }
    if server_reason != Some(DisconnectReason::USER_CLOSED) {
        return Err(DesktopError::SmokeFailed(format!(
            "expected server DisconnectReason::USER_CLOSED, got {server_reason:?}"
        )));
    }
    if !server_wiped {
        return Err(DesktopError::SmokeFailed(
            "QUIC server ephemeral secrets were not wiped".into(),
        ));
    }
    if !session.ephemeral_secrets_wiped() || !stats.ephemeral_secrets_wiped {
        return Err(DesktopError::SmokeFailed(
            "QUIC client ephemeral secrets were not wiped".into(),
        ));
    }

    stats.input_sent = input_sent;
    stats.clean_disconnect =
        stats.clean_disconnect && server_reason == Some(DisconnectReason::USER_CLOSED);
    Ok(stats)
}
