use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};

use modorid_protocol::{
    decode_control_message, decode_input_packet, decode_video_frame, encode_control_disconnect,
    encode_control_handshake, encode_control_heartbeat, encode_control_keyframe_request,
    CapabilityFlags, Channel, ControlPayload, DeviceCaps, DisconnectReason, FrameHeader,
    PROTOCOL_VERSION,
};
use quinn::{Connection, Endpoint, RecvStream, SendStream, VarInt};
use rustls::pki_types::CertificateDer;
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, watch, Mutex};

use crate::crypto::{
    build_quic_client_config, build_quic_server_config, extract_ed25519_public_key_from_cert_der,
    key_id_fingerprint, random_bytes, DeviceIdentity, EphemeralKeyPair, EphemeralSessionSecrets,
    PeerPinSet, ED25519_PUBLIC_KEY_LEN, KEY_ID_FINGERPRINT_LEN, MODORID_ALPN, MODORID_SNI,
};
use crate::datagram::{
    fragment_video_frame, max_fragment_payload_len, ReassemblyEvent, VideoFrameMeta,
    VideoReassembler,
};
use crate::heartbeat::HeartbeatWatchdog;
use crate::tcp::read_frame_async;
use crate::traits::{
    BoxFuture, ControlChannel, InputSender, TransportSecurityMode, TransportSession, VideoReceiver,
};
use crate::TransportError;

const LANE_B_CHANNEL_CAPACITY: usize = 128;
const DISCONNECT_SEND_TIMEOUT: Duration = Duration::from_millis(250);
const DISCONNECT_FLUSH_WAIT: Duration = Duration::from_millis(25);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
const WATCHDOG_TICK: Duration = Duration::from_millis(100);
const MIN_HANDSHAKE_NONCE_LEN: usize = 16;
const X25519_PUBLIC_KEY_LEN: usize = 32;
const HANDSHAKE_NONCE_SLICE_LEN: usize = 16;

fn monotonic_epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

fn now_us() -> u64 {
    let elapsed = Instant::now().saturating_duration_since(monotonic_epoch());
    u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX)
}

/// Snapshot of bounded per-session QUIC split-lane counters and disconnect status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuicSessionStats {
    pub datagrams_sent: u64,
    pub datagrams_received: u64,
    pub frames_completed: u64,
    pub frames_dropped: u64,
    pub keyframe_requests_sent: u64,
    pub keyframe_requests_received: u64,
    pub heartbeats_sent: u64,
    pub heartbeats_received: u64,
    pub inputs_sent: u64,
    pub inputs_received: u64,
    pub disconnect_reason: Option<DisconnectReason>,
    pub peer_key_fingerprint: [u8; KEY_ID_FINGERPRINT_LEN],
}

struct QuicStatsCounters {
    datagrams_sent: AtomicU64,
    datagrams_received: AtomicU64,
    frames_completed: AtomicU64,
    frames_dropped: AtomicU64,
    keyframe_requests_sent: AtomicU64,
    keyframe_requests_received: AtomicU64,
    heartbeats_sent: AtomicU64,
    heartbeats_received: AtomicU64,
    inputs_sent: AtomicU64,
    inputs_received: AtomicU64,
    disconnect_reason: StdMutex<Option<DisconnectReason>>,
    peer_key_fingerprint: [u8; KEY_ID_FINGERPRINT_LEN],
}

impl QuicStatsCounters {
    fn new(peer_key_fingerprint: [u8; KEY_ID_FINGERPRINT_LEN]) -> Self {
        Self {
            datagrams_sent: AtomicU64::new(0),
            datagrams_received: AtomicU64::new(0),
            frames_completed: AtomicU64::new(0),
            frames_dropped: AtomicU64::new(0),
            keyframe_requests_sent: AtomicU64::new(0),
            keyframe_requests_received: AtomicU64::new(0),
            heartbeats_sent: AtomicU64::new(0),
            heartbeats_received: AtomicU64::new(0),
            inputs_sent: AtomicU64::new(0),
            inputs_received: AtomicU64::new(0),
            disconnect_reason: StdMutex::new(None),
            peer_key_fingerprint,
        }
    }

    fn set_disconnect_reason_if_unset(&self, reason: DisconnectReason) {
        let mut slot = self
            .disconnect_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if slot.is_none() {
            *slot = Some(reason);
        }
    }

    fn snapshot(&self) -> QuicSessionStats {
        let disconnect_reason = *self
            .disconnect_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        QuicSessionStats {
            datagrams_sent: self.datagrams_sent.load(Ordering::Relaxed),
            datagrams_received: self.datagrams_received.load(Ordering::Relaxed),
            frames_completed: self.frames_completed.load(Ordering::Relaxed),
            frames_dropped: self.frames_dropped.load(Ordering::Relaxed),
            keyframe_requests_sent: self.keyframe_requests_sent.load(Ordering::Relaxed),
            keyframe_requests_received: self.keyframe_requests_received.load(Ordering::Relaxed),
            heartbeats_sent: self.heartbeats_sent.load(Ordering::Relaxed),
            heartbeats_received: self.heartbeats_received.load(Ordering::Relaxed),
            inputs_sent: self.inputs_sent.load(Ordering::Relaxed),
            inputs_received: self.inputs_received.load(Ordering::Relaxed),
            disconnect_reason,
            peer_key_fingerprint: self.peer_key_fingerprint,
        }
    }
}

struct ValidatedPeerHandshake {
    ephemeral_public_key: [u8; X25519_PUBLIC_KEY_LEN],
    nonce: [u8; HANDSHAKE_NONCE_SLICE_LEN],
}

fn verify_negotiated_alpn(conn: &Connection) -> Result<(), TransportError> {
    let data = conn
        .handshake_data()
        .ok_or_else(|| TransportError::HandshakeFailed("missing TLS handshake data".to_owned()))?;
    let tls = data
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .map_err(|_| {
            TransportError::HandshakeFailed("unexpected TLS handshake data type".to_owned())
        })?;
    if tls.protocol.as_deref() != Some(MODORID_ALPN) {
        return Err(TransportError::HandshakeFailed(
            "ALPN mismatch; expected modorid/1".to_owned(),
        ));
    }
    Ok(())
}

fn extract_verified_peer_key(
    conn: &Connection,
) -> Result<[u8; ED25519_PUBLIC_KEY_LEN], TransportError> {
    let identity = conn.peer_identity().ok_or_else(|| {
        TransportError::UntrustedPeer("missing peer TLS certificate chain".to_owned())
    })?;
    let certs = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| {
            TransportError::InvalidCertificate("unexpected peer identity type".to_owned())
        })?;
    let leaf = certs.first().ok_or_else(|| {
        TransportError::UntrustedPeer("empty peer TLS certificate chain".to_owned())
    })?;
    extract_ed25519_public_key_from_cert_der(leaf.as_ref())
}

fn build_local_handshake(
    identity: &DeviceIdentity,
    ephemeral: &EphemeralKeyPair,
) -> Result<Vec<u8>, TransportError> {
    let ble_hash = random_bytes::<8>()?;
    let fp = identity.fingerprint();
    let caps = DeviceCaps {
        max_width: 1920,
        max_height: 1080,
        max_fps: 60,
        capabilities: CapabilityFlags::H264,
    };
    Ok(encode_control_handshake(
        PROTOCOL_VERSION,
        &ble_hash,
        ephemeral.public_key(),
        Some(&fp),
        Some(caps),
        Some(ephemeral.nonce()),
    )?)
}

fn validate_peer_handshake(
    payload: &[u8],
    expected_peer_fp: &[u8; KEY_ID_FINGERPRINT_LEN],
) -> Result<ValidatedPeerHandshake, TransportError> {
    let msg = decode_control_message(payload)?;
    if msg.payload_type() != ControlPayload::Handshake {
        if let Some(notice) = msg.payload_as_disconnect_notice() {
            if notice.reason() == DisconnectReason::PROTOCOL_MISMATCH {
                return Err(TransportError::HandshakeFailed(
                    "peer rejected session with PROTOCOL_MISMATCH".to_owned(),
                ));
            }
            return Err(TransportError::HandshakeFailed(
                "peer sent DisconnectNotice during handshake".to_owned(),
            ));
        }
        return Err(TransportError::HandshakeFailed(
            "expected Handshake control message".to_owned(),
        ));
    }

    let hs = msg
        .payload_as_handshake()
        .ok_or_else(|| TransportError::HandshakeFailed("missing Handshake payload".to_owned()))?;

    let actual_version = hs.protocol_version();
    if actual_version != PROTOCOL_VERSION {
        return Err(TransportError::ProtocolMismatch {
            expected: PROTOCOL_VERSION,
            actual: actual_version,
        });
    }

    if hs.rotating_ble_hash().bytes().is_empty() {
        return Err(TransportError::HandshakeFailed(
            "handshake rotating_ble_hash must not be empty".to_owned(),
        ));
    }

    let eph_bytes = hs.ephemeral_public_key().bytes();
    let ephemeral_public_key: [u8; X25519_PUBLIC_KEY_LEN] = eph_bytes.try_into().map_err(|_| {
        TransportError::HandshakeFailed(
            "handshake ephemeral_public_key must be exactly 32 bytes".to_owned(),
        )
    })?;

    let nonce_bytes = hs
        .nonce()
        .ok_or_else(|| TransportError::HandshakeFailed("handshake missing nonce".to_owned()))?
        .bytes();
    if nonce_bytes.len() < MIN_HANDSHAKE_NONCE_LEN {
        return Err(TransportError::HandshakeFailed(
            "handshake nonce must be at least 16 bytes".to_owned(),
        ));
    }
    let mut nonce = [0u8; HANDSHAKE_NONCE_SLICE_LEN];
    nonce.copy_from_slice(&nonce_bytes[..HANDSHAKE_NONCE_SLICE_LEN]);

    if let Some(fp_vec) = hs.key_id_fingerprint() {
        let fp_bytes = fp_vec.bytes();
        if fp_bytes.len() != KEY_ID_FINGERPRINT_LEN
            || !bool::from(fp_bytes.ct_eq(expected_peer_fp.as_slice()))
        {
            return Err(TransportError::UntrustedPeer(
                "handshake key_id_fingerprint does not match verified TLS identity".to_owned(),
            ));
        }
    }

    Ok(ValidatedPeerHandshake {
        ephemeral_public_key,
        nonce,
    })
}

async fn write_lane_b_frame(
    send: &mut SendStream,
    channel: Channel,
    payload: &[u8],
) -> Result<(), TransportError> {
    let header = FrameHeader::new(channel, payload.len())?;
    let header_bytes = header.encode();
    send.write_all(&header_bytes).await.map_err(|err| {
        TransportError::Io(io::Error::new(
            io::ErrorKind::BrokenPipe,
            format!("QUIC Lane B header write failed: {err}"),
        ))
    })?;
    send.write_all(payload).await.map_err(|err| {
        TransportError::Io(io::Error::new(
            io::ErrorKind::BrokenPipe,
            format!("QUIC Lane B payload write failed: {err}"),
        ))
    })?;
    Ok(())
}

async fn send_best_effort_disconnect_and_close(
    send: &mut SendStream,
    conn: &Connection,
    owned_endpoint: Option<&Endpoint>,
    reason: DisconnectReason,
) {
    if let Ok(payload) = encode_control_disconnect(reason) {
        let _ = tokio::time::timeout(DISCONNECT_SEND_TIMEOUT, async {
            let _ = write_lane_b_frame(send, Channel::Control, &payload).await;
            let _ = send.finish();
            let _ = tokio::time::timeout(DISCONNECT_FLUSH_WAIT, send.stopped()).await;
        })
        .await;
    }
    let code = VarInt::from_u32(u32::from(reason.0));
    conn.close(code, b"disconnect");
    if let Some(ep) = owned_endpoint {
        ep.close(code, b"disconnect");
    }
}

async fn read_peer_handshake_frame(recv: &mut RecvStream) -> Result<Vec<u8>, TransportError> {
    let result = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame_async(recv))
        .await
        .map_err(|_| TransportError::HandshakeFailed("post-TLS handshake timed out".to_owned()))??;
    let (channel, payload) = result.ok_or_else(|| {
        TransportError::HandshakeFailed("peer closed stream before sending Handshake".to_owned())
    })?;
    if channel != Channel::Control {
        return Err(TransportError::HandshakeFailed(
            "expected CONTROL channel for initial Handshake".to_owned(),
        ));
    }
    Ok(payload)
}

/// Encrypted mutual-TLS 1.3 QUIC listener enforcing pinned Ed25519 peer identities (`CON-04`).
pub struct QuicServer {
    endpoint: Endpoint,
    identity: DeviceIdentity,
}

impl QuicServer {
    /// Binds a TLS 1.3-only QUIC endpoint; fails closed if `pins` is empty.
    pub fn bind(
        bind_addr: SocketAddr,
        identity: DeviceIdentity,
        pins: PeerPinSet,
    ) -> Result<Self, TransportError> {
        let server_config = build_quic_server_config(&identity, pins)?;
        let endpoint = Endpoint::server(server_config, bind_addr)?;
        Ok(Self { endpoint, identity })
    }

    /// Returns the local UDP socket address bound by this listener.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Accepts one mutually authenticated QUIC peer and completes the post-TLS X25519 handshake.
    pub async fn accept_session(&self) -> Result<Arc<QuicSession>, TransportError> {
        let incoming = self.endpoint.accept().await.ok_or(TransportError::Closed)?;
        let conn = tokio::time::timeout(HANDSHAKE_TIMEOUT, incoming)
            .await
            .map_err(|_| {
                TransportError::HandshakeFailed("server TLS handshake timed out".to_owned())
            })?
            .map_err(|err| {
                TransportError::HandshakeFailed(format!("server TLS handshake failed: {err}"))
            })?;

        verify_negotiated_alpn(&conn)?;
        let peer_pub = extract_verified_peer_key(&conn)?;
        let peer_fp = key_id_fingerprint(&peer_pub);

        let (mut send_stream, mut recv_stream) = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            conn.accept_bi(),
        )
        .await
        .map_err(|_| {
            TransportError::HandshakeFailed("timed out waiting for Lane B stream".to_owned())
        })?
        .map_err(|err| {
            TransportError::HandshakeFailed(format!("failed to accept Lane B stream: {err}"))
        })?;

        let peer_hs_bytes = read_peer_handshake_frame(&mut recv_stream).await?;
        let peer_hs = match validate_peer_handshake(&peer_hs_bytes, &peer_fp) {
            Ok(hs) => hs,
            Err(err) => {
                let reason = match err {
                    TransportError::ProtocolMismatch { .. } => DisconnectReason::PROTOCOL_MISMATCH,
                    TransportError::UntrustedPeer(_) | TransportError::RevokedPeer => {
                        DisconnectReason::AUTH_FAILED
                    }
                    _ => DisconnectReason::PROTOCOL_MISMATCH,
                };
                send_best_effort_disconnect_and_close(&mut send_stream, &conn, None, reason).await;
                return Err(err);
            }
        };

        let local_eph = EphemeralKeyPair::generate()?;
        let server_hs_bytes = build_local_handshake(&self.identity, &local_eph)?;
        write_lane_b_frame(&mut send_stream, Channel::Control, &server_hs_bytes).await?;

        let secrets =
            local_eph.derive_session_secrets(&peer_hs.ephemeral_public_key, &peer_hs.nonce, false)?;

        Ok(QuicSession::spawn(
            conn,
            None,
            send_stream,
            recv_stream,
            peer_fp,
            secrets,
        ))
    }

    /// Closes the server endpoint cleanly.
    pub fn close(&self) {
        self.endpoint.close(
            VarInt::from_u32(u32::from(DisconnectReason::USER_CLOSED.0)),
            b"server closed",
        );
    }
}

/// Encrypted split-lane `quinn` + `rustls` TLS 1.3 transport session (`REQ-07`, `REQ-08`, `CON-04`).
///
/// - Lane A (unreliable QUIC datagrams): unprefixed `"MVID"` `VideoFrame` fragments.
/// - Lane B (reliable bidi QUIC stream): 5-byte framed `0x02` `INPUT` and `0x03` `CONTROL`.
pub struct QuicSession {
    conn: Connection,
    owned_endpoint: Option<Endpoint>,
    lane_b_send: Mutex<SendStream>,
    watchdog: StdMutex<HeartbeatWatchdog>,
    secrets: StdMutex<EphemeralSessionSecrets>,
    input_tx: mpsc::Sender<Vec<u8>>,
    input_rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    control_rx_tx: mpsc::Sender<Vec<u8>>,
    control_rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    shutdown_tx: watch::Sender<bool>,
    closed: AtomicBool,
    stats: QuicStatsCounters,
}

impl QuicSession {
    /// Connects to `server_addr` using mutual pinned-Ed25519 TLS 1.3 (`ALPN = modorid/1`).
    ///
    /// Fails closed if `pins` is empty or the server certificate is untrusted/revoked.
    pub async fn connect(
        bind_addr: SocketAddr,
        server_addr: SocketAddr,
        identity: DeviceIdentity,
        pins: PeerPinSet,
    ) -> Result<Arc<Self>, TransportError> {
        let client_config = build_quic_client_config(&identity, pins)?;
        let mut endpoint = Endpoint::client(bind_addr)?;
        endpoint.set_default_client_config(client_config);

        let conn = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            endpoint
                .connect(server_addr, MODORID_SNI)
                .map_err(|err| {
                    TransportError::HandshakeFailed(format!("QUIC connect failed: {err}"))
                })?
                .await
                .map_err(|err| {
                    TransportError::HandshakeFailed(format!("client TLS handshake failed: {err}"))
                })
        })
        .await
        .map_err(|_| TransportError::HandshakeFailed("client TLS handshake timed out".to_owned()))??;

        verify_negotiated_alpn(&conn)?;
        let peer_pub = extract_verified_peer_key(&conn)?;
        let peer_fp = key_id_fingerprint(&peer_pub);

        let (mut send_stream, mut recv_stream) = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            conn.open_bi(),
        )
        .await
        .map_err(|_| {
            TransportError::HandshakeFailed("timed out opening Lane B stream".to_owned())
        })?
        .map_err(|err| {
            TransportError::HandshakeFailed(format!("failed to open Lane B stream: {err}"))
        })?;

        // In `quinn`, server `accept_bi()` only resolves once the client writes at least 1 byte.
        let local_eph = EphemeralKeyPair::generate()?;
        let client_hs_bytes = build_local_handshake(&identity, &local_eph)?;
        write_lane_b_frame(&mut send_stream, Channel::Control, &client_hs_bytes).await?;

        let peer_hs_bytes = read_peer_handshake_frame(&mut recv_stream).await?;
        let peer_hs = match validate_peer_handshake(&peer_hs_bytes, &peer_fp) {
            Ok(hs) => hs,
            Err(err) => {
                let reason = match err {
                    TransportError::ProtocolMismatch { .. } => DisconnectReason::PROTOCOL_MISMATCH,
                    TransportError::UntrustedPeer(_) | TransportError::RevokedPeer => {
                        DisconnectReason::AUTH_FAILED
                    }
                    _ => DisconnectReason::PROTOCOL_MISMATCH,
                };
                send_best_effort_disconnect_and_close(
                    &mut send_stream,
                    &conn,
                    Some(&endpoint),
                    reason,
                )
                .await;
                return Err(err);
            }
        };

        let secrets =
            local_eph.derive_session_secrets(&peer_hs.ephemeral_public_key, &peer_hs.nonce, true)?;

        Ok(Self::spawn(
            conn,
            Some(endpoint),
            send_stream,
            recv_stream,
            peer_fp,
            secrets,
        ))
    }

    fn spawn(
        conn: Connection,
        owned_endpoint: Option<Endpoint>,
        send_stream: SendStream,
        recv_stream: RecvStream,
        peer_key_fingerprint: [u8; KEY_ID_FINGERPRINT_LEN],
        secrets: EphemeralSessionSecrets,
    ) -> Arc<Self> {
        let (input_tx, input_rx) = mpsc::channel(LANE_B_CHANNEL_CAPACITY);
        let (control_rx_tx, control_rx) = mpsc::channel(LANE_B_CHANNEL_CAPACITY);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);

        let session = Arc::new(Self {
            conn,
            owned_endpoint,
            lane_b_send: Mutex::new(send_stream),
            watchdog: StdMutex::new(HeartbeatWatchdog::with_defaults(Instant::now())),
            secrets: StdMutex::new(secrets),
            input_tx,
            input_rx: Mutex::new(input_rx),
            control_rx_tx,
            control_rx: Mutex::new(control_rx),
            shutdown_tx,
            closed: AtomicBool::new(false),
            stats: QuicStatsCounters::new(peer_key_fingerprint),
        });

        spawn_lane_b_pump(Arc::downgrade(&session), recv_stream);
        spawn_heartbeat_watchdog(Arc::downgrade(&session));
        session
    }

    /// Returns a `VideoReceiver` handle performing Lane A reassembly and IDR requests on loss.
    ///
    /// Only one active video consumer should read datagrams per session.
    pub fn video_receiver(self: &Arc<Self>) -> QuicVideoReceiver {
        QuicVideoReceiver {
            session: Arc::clone(self),
            reassembler: VideoReassembler::with_defaults(),
            synced_dropped_frames: 0,
            shutdown_rx: self.shutdown_tx.subscribe(),
        }
    }

    /// Returns the maximum raw video payload bytes permitted in a single Lane A datagram.
    pub fn max_datagram_payload(&self) -> Result<usize, TransportError> {
        let max_dgram = self.conn.max_datagram_size().ok_or_else(|| {
            TransportError::DatagramError("peer does not support QUIC datagrams".to_owned())
        })?;
        max_fragment_payload_len(max_dgram)
    }

    /// Fragments `payload` dynamically to fit `max_datagram_size()` and sends on Lane A.
    pub async fn send_video_frame(
        &self,
        meta: VideoFrameMeta,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        if self.is_closed() {
            return Err(TransportError::Closed);
        }
        let max_dgram = self.conn.max_datagram_size().ok_or_else(|| {
            TransportError::DatagramError("peer does not support QUIC datagrams".to_owned())
        })?;
        let datagrams = fragment_video_frame(meta, payload, max_dgram)?;
        let count = datagrams.len() as u64;
        for dgram in datagrams {
            self.conn.send_datagram(dgram.into()).map_err(|err| {
                TransportError::DatagramError(format!("QUIC datagram send failed: {err}"))
            })?;
        }
        self.stats
            .datagrams_sent
            .fetch_add(count, Ordering::Relaxed);
        Ok(())
    }

    /// Receives one raw unprefixed Lane A `"MVID"` datagram, returning `Ok(None)` on close.
    pub async fn recv_video_datagram(&self) -> Result<Option<Vec<u8>>, TransportError> {
        if self.is_closed() {
            return Ok(None);
        }
        let mut shutdown = self.shutdown_tx.subscribe();
        if *shutdown.borrow() {
            return Ok(None);
        }
        tokio::select! {
            biased;
            _ = shutdown.changed() => Ok(None),
            res = self.conn.read_datagram() => match res {
                Ok(bytes) => {
                    self.stats.datagrams_received.fetch_add(1, Ordering::Relaxed);
                    Ok(Some(bytes.to_vec()))
                }
                Err(quinn::ConnectionError::ApplicationClosed(_))
                | Err(quinn::ConnectionError::LocallyClosed) => Ok(None),
                Err(err) => Err(TransportError::DatagramError(format!(
                    "QUIC datagram read failed: {err}"
                ))),
            }
        }
    }

    /// Receives the next verified `"MINP"` input packet pumped off Lane B (`None` on close).
    pub async fn recv_input(&self) -> Option<Vec<u8>> {
        let mut rx = self.input_rx.lock().await;
        let mut shutdown = self.shutdown_tx.subscribe();
        if *shutdown.borrow() {
            return rx.try_recv().ok();
        }
        tokio::select! {
            biased;
            msg = rx.recv() => msg,
            _ = shutdown.changed() => rx.try_recv().ok(),
        }
    }

    /// Receives the next non-heartbeat control event (e.g., `KeyframeRequest`) from Lane B.
    pub async fn recv_control_event(&self) -> Option<Vec<u8>> {
        let mut rx = self.control_rx.lock().await;
        let mut shutdown = self.shutdown_tx.subscribe();
        if *shutdown.borrow() {
            return rx.try_recv().ok();
        }
        tokio::select! {
            biased;
            msg = rx.recv() => msg,
            _ = shutdown.changed() => rx.try_recv().ok(),
        }
    }

    /// Returns the truncated 8-byte SHA-256 fingerprint of the verified peer Ed25519 key.
    pub fn peer_fingerprint(&self) -> [u8; KEY_ID_FINGERPRINT_LEN] {
        self.stats.peer_key_fingerprint
    }

    /// Returns `true` iff all bytes of `EphemeralSessionSecrets` are zeroized (`NFR-06`).
    pub fn ephemeral_secrets_wiped(&self) -> bool {
        self.secrets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_zeroized()
    }

    /// Returns a snapshot of current session counters and disconnect status.
    pub fn stats(&self) -> QuicSessionStats {
        self.stats.snapshot()
    }

    /// Idempotently closes the session, transmits `DisconnectNotice`, and wipes ephemeral secrets.
    pub async fn teardown_with_reason(
        &self,
        reason: DisconnectReason,
    ) -> Result<(), TransportError> {
        self.teardown_inner(reason, true).await
    }

    async fn send_lane_b(&self, channel: Channel, payload: &[u8]) -> Result<(), TransportError> {
        // Validate framing limits strictly before acquiring locks or writing bytes.
        let _header = FrameHeader::new(channel, payload.len())?;
        if self.is_closed() {
            return Err(TransportError::Closed);
        }
        let mut send = self.lane_b_send.lock().await;
        if self.is_closed() {
            return Err(TransportError::Closed);
        }
        write_lane_b_frame(&mut send, channel, payload).await
    }

    async fn send_keyframe_request(&self, last_received_frame_id: u64) -> Result<(), TransportError> {
        let payload = encode_control_keyframe_request(last_received_frame_id, now_us())?;
        self.send_lane_b(Channel::Control, &payload).await?;
        self.stats
            .keyframe_requests_sent
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn teardown_inner(
        &self,
        reason: DisconnectReason,
        send_notice: bool,
    ) -> Result<(), TransportError> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.stats.set_disconnect_reason_if_unset(reason);
        let _ = self.shutdown_tx.send(true);

        if send_notice {
            if let Ok(payload) = encode_control_disconnect(reason) {
                let _ = tokio::time::timeout(DISCONNECT_SEND_TIMEOUT, async {
                    let mut send = self.lane_b_send.lock().await;
                    let _ = write_lane_b_frame(&mut send, Channel::Control, &payload).await;
                    let _ = send.finish();
                    let _ = tokio::time::timeout(DISCONNECT_FLUSH_WAIT, send.stopped()).await;
                })
                .await;
            }
        }

        let code = VarInt::from_u32(u32::from(reason.0));
        self.conn.close(code, b"disconnect");
        if let Some(ref ep) = self.owned_endpoint {
            ep.close(code, b"disconnect");
        }

        self.secrets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .wipe();
        Ok(())
    }
}

impl Drop for QuicSession {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
        self.secrets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .wipe();
        let code = VarInt::from_u32(u32::from(DisconnectReason::USER_CLOSED.0));
        self.conn.close(code, b"drop");
        if let Some(ref ep) = self.owned_endpoint {
            ep.close(code, b"drop");
        }
    }
}

impl InputSender for QuicSession {
    fn send_input(&self, packet: Vec<u8>) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move {
            self.send_lane_b(Channel::Input, &packet).await?;
            self.stats.inputs_sent.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })
    }
}

impl ControlChannel for QuicSession {
    fn send_control(&self, msg: Vec<u8>) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move { self.send_lane_b(Channel::Control, &msg).await })
    }

    fn disconnect(&self, reason: DisconnectReason) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move { self.teardown_with_reason(reason).await })
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

impl TransportSession for QuicSession {
    fn send_video(&self, frame: Vec<u8>) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move {
            let decoded = decode_video_frame(&frame)?;
            let meta = VideoFrameMeta::from_frame(&decoded);
            self.send_video_frame(meta, decoded.payload().bytes()).await
        })
    }

    fn security_mode(&self) -> TransportSecurityMode {
        TransportSecurityMode::Tls13Pinned
    }
}

/// Concurrent Lane A receive handle implementing `VideoReceiver` without locking `QuicSession`.
pub struct QuicVideoReceiver {
    session: Arc<QuicSession>,
    reassembler: VideoReassembler,
    synced_dropped_frames: u64,
    shutdown_rx: watch::Receiver<bool>,
}

impl QuicVideoReceiver {
    fn sync_dropped_counter(&mut self) {
        let total = self.reassembler.stats().dropped_frames;
        if total > self.synced_dropped_frames {
            let delta = total - self.synced_dropped_frames;
            self.synced_dropped_frames = total;
            self.session
                .stats
                .frames_dropped
                .fetch_add(delta, Ordering::Relaxed);
        }
    }
}

impl VideoReceiver for QuicVideoReceiver {
    fn recv_video(&mut self) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        Box::pin(async move {
            loop {
                if self.session.is_closed() || *self.shutdown_rx.borrow() {
                    return Ok(None);
                }
                let deadline = self
                    .reassembler
                    .pending_frame_deadline()
                    .map(tokio::time::Instant::from_std);

                tokio::select! {
                    biased;
                    _ = self.shutdown_rx.changed() => {
                        return Ok(None);
                    }
                    res = self.session.conn.read_datagram() => match res {
                        Ok(dgram) => {
                            self.session.stats.datagrams_received.fetch_add(1, Ordering::Relaxed);
                            match self.reassembler.push_datagram(&dgram, Instant::now()) {
                                Ok(ReassemblyEvent::FrameComplete { frame, .. }) => {
                                    self.sync_dropped_counter();
                                    self.session.stats.frames_completed.fetch_add(1, Ordering::Relaxed);
                                    return Ok(Some(frame));
                                }
                                Ok(ReassemblyEvent::Incomplete) => {}
                                Ok(ReassemblyEvent::DroppedStale { request_keyframe, .. }) => {
                                    self.sync_dropped_counter();
                                    if let Some(last_id) = request_keyframe {
                                        let _ = self.session.send_keyframe_request(last_id).await;
                                    }
                                }
                                Err(err) => {
                                    self.session.stats.frames_dropped.fetch_add(1, Ordering::Relaxed);
                                    tracing::debug!(error = %err, "dropped malformed Lane A datagram");
                                }
                            }
                        }
                        Err(quinn::ConnectionError::ApplicationClosed(_))
                        | Err(quinn::ConnectionError::LocallyClosed) => {
                            return Ok(None);
                        }
                        Err(err) => {
                            return Err(TransportError::DatagramError(format!(
                                "QUIC datagram read failed: {err}"
                            )));
                        }
                    },
                    _ = async {
                        if let Some(at) = deadline {
                            tokio::time::sleep_until(at).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        let req = self.reassembler.flush_expired(Instant::now());
                        self.sync_dropped_counter();
                        if let Some(last_id) = req {
                            let _ = self.session.send_keyframe_request(last_id).await;
                        }
                    }
                }
            }
        })
    }
}

fn spawn_lane_b_pump(weak: std::sync::Weak<QuicSession>, mut recv_stream: RecvStream) {
    tokio::spawn(async move {
        let Some(init) = weak.upgrade() else {
            return;
        };
        let mut shutdown = init.shutdown_tx.subscribe();
        drop(init);

        loop {
            if *shutdown.borrow() {
                break;
            }
            let frame_res = tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                res = read_frame_async(&mut recv_stream) => res,
            };

            let Some(session) = weak.upgrade() else {
                break;
            };

            match frame_res {
                Ok(None) => {
                    let _ = session
                        .teardown_inner(DisconnectReason::NETWORK_ERROR, false)
                        .await;
                    break;
                }
                Ok(Some((Channel::Input, payload))) => {
                    if let Err(err) = decode_input_packet(&payload) {
                        tracing::warn!(
                            byte_len = payload.len(),
                            error = %err,
                            "invalid Lane B InputPacket; tearing down session"
                        );
                        let _ = session
                            .teardown_inner(DisconnectReason::PROTOCOL_MISMATCH, true)
                            .await;
                        break;
                    }
                    session
                        .stats
                        .inputs_received
                        .fetch_add(1, Ordering::Relaxed);
                    let _ = session.input_tx.try_send(payload);
                }
                Ok(Some((Channel::Control, payload))) => {
                    let msg = match decode_control_message(&payload) {
                        Ok(m) => m,
                        Err(err) => {
                            tracing::warn!(
                                byte_len = payload.len(),
                                error = %err,
                                "invalid Lane B ControlMessage; tearing down session"
                            );
                            let _ = session
                                .teardown_inner(DisconnectReason::PROTOCOL_MISMATCH, true)
                                .await;
                            break;
                        }
                    };
                    match msg.payload_type() {
                        ControlPayload::Heartbeat => {
                            if let Some(hb) = msg.payload_as_heartbeat() {
                                let seq = hb.sequence();
                                let res = session
                                    .watchdog
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .record_peer(seq, Instant::now());
                                match res {
                                    Ok(()) => {
                                        session
                                            .stats
                                            .heartbeats_received
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                    Err(TransportError::ReplayDetected) => {
                                        tracing::warn!(
                                            seq,
                                            "heartbeat replay detected; tearing down session"
                                        );
                                        let _ = session
                                            .teardown_inner(DisconnectReason::AUTH_FAILED, true)
                                            .await;
                                        break;
                                    }
                                    Err(_) => {}
                                }
                            }
                        }
                        ControlPayload::KeyframeRequest => {
                            session
                                .stats
                                .keyframe_requests_received
                                .fetch_add(1, Ordering::Relaxed);
                            let _ = session.control_rx_tx.try_send(payload);
                        }
                        ControlPayload::DisconnectNotice => {
                            let reason = msg
                                .payload_as_disconnect_notice()
                                .map_or(DisconnectReason::USER_CLOSED, |n| n.reason());
                            let _ = session.teardown_inner(reason, false).await;
                            break;
                        }
                        ControlPayload::Handshake => {
                            tracing::warn!(
                                "unexpected post-establishment Handshake; tearing down session"
                            );
                            let _ = session
                                .teardown_inner(DisconnectReason::PROTOCOL_MISMATCH, true)
                                .await;
                            break;
                        }
                        _ => {
                            let _ = session
                                .teardown_inner(DisconnectReason::PROTOCOL_MISMATCH, true)
                                .await;
                            break;
                        }
                    }
                }
                Ok(Some((Channel::Video, _))) => {
                    tracing::warn!("VIDEO frame received on Lane B; tearing down session");
                    let _ = session
                        .teardown_inner(DisconnectReason::PROTOCOL_MISMATCH, true)
                        .await;
                    break;
                }
                Err(err) => {
                    tracing::debug!(error = %err, "Lane B read terminated");
                    let _ = session
                        .teardown_inner(DisconnectReason::NETWORK_ERROR, false)
                        .await;
                    break;
                }
            }
        }
    });
}

fn spawn_heartbeat_watchdog(weak: std::sync::Weak<QuicSession>) {
    tokio::spawn(async move {
        let Some(init) = weak.upgrade() else {
            return;
        };
        let mut shutdown = init.shutdown_tx.subscribe();
        drop(init);

        let mut ticker = tokio::time::interval(WATCHDOG_TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                _ = ticker.tick() => {}
            }

            let Some(session) = weak.upgrade() else {
                break;
            };
            if session.is_closed() {
                break;
            }

            let now = Instant::now();
            let (timed_out, next_seq) = {
                let mut wd = session.watchdog.lock().unwrap_or_else(|e| e.into_inner());
                if wd.is_timed_out(now) {
                    (true, None)
                } else if wd.should_send(now) {
                    let seq = wd.next_outbound_seq();
                    wd.mark_sent(now);
                    (false, Some(seq))
                } else {
                    (false, None)
                }
            };

            if timed_out {
                tracing::warn!("heartbeat timeout reached; tearing down session");
                let _ = session
                    .teardown_inner(DisconnectReason::HEARTBEAT_TIMEOUT, true)
                    .await;
                break;
            }

            if let Some(seq) = next_seq {
                if let Ok(hb) = encode_control_heartbeat(
                    seq,
                    now_us(),
                    255,
                    false,
                    modorid_protocol::ScreenState::UNKNOWN,
                ) {
                    match session.send_lane_b(Channel::Control, &hb).await {
                        Ok(()) => {
                            session.stats.heartbeats_sent.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => {
                            let _ = session
                                .teardown_inner(DisconnectReason::NETWORK_ERROR, false)
                                .await;
                            break;
                        }
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use modorid_protocol::{
        encode_input_packet, encode_video_frame, CodecId, InputEvent, InputEventType,
        InputModifier, VideoFlags, VideoFrameInput,
    };

    use super::*;

    #[test]
    fn validate_peer_handshake_checks_version_nonce_key_and_fingerprint() {
        let peer = DeviceIdentity::generate().expect("peer identity");
        let other = DeviceIdentity::generate().expect("other identity");
        let eph = EphemeralKeyPair::generate().expect("ephemeral");
        let peer_fp = peer.fingerprint();
        let other_fp = other.fingerprint();

        let valid = encode_control_handshake(
            PROTOCOL_VERSION,
            &[1u8; 8],
            eph.public_key(),
            Some(&peer_fp),
            None,
            Some(eph.nonce()),
        )
        .expect("encode valid handshake");
        let parsed = validate_peer_handshake(&valid, &peer_fp).expect("valid handshake");
        assert_eq!(&parsed.ephemeral_public_key, eph.public_key());
        assert_eq!(&parsed.nonce, eph.nonce());

        // Mismatched protocol version -> ProtocolMismatch.
        let bad_ver = encode_control_handshake(
            2,
            &[1u8; 8],
            eph.public_key(),
            Some(&peer_fp),
            None,
            Some(eph.nonce()),
        )
        .expect("encode bad version");
        assert!(matches!(
            validate_peer_handshake(&bad_ver, &peer_fp),
            Err(TransportError::ProtocolMismatch {
                expected: 1,
                actual: 2
            })
        ));

        // Short nonce -> HandshakeFailed.
        let short_nonce = encode_control_handshake(
            PROTOCOL_VERSION,
            &[1u8; 8],
            eph.public_key(),
            Some(&peer_fp),
            None,
            Some(&[0u8; 15]),
        )
        .expect("encode short nonce");
        assert!(matches!(
            validate_peer_handshake(&short_nonce, &peer_fp),
            Err(TransportError::HandshakeFailed(_))
        ));

        // Mismatched fingerprint -> UntrustedPeer.
        assert!(matches!(
            validate_peer_handshake(&valid, &other_fp),
            Err(TransportError::UntrustedPeer(_))
        ));
    }

    #[tokio::test]
    async fn quic_loopback_mutual_pin_split_lane_and_untrusted_rejection() {
        let server_id = DeviceIdentity::generate().expect("server id");
        let client_id = DeviceIdentity::generate().expect("client id");
        let rogue_id = DeviceIdentity::generate().expect("rogue id");

        let server_pins = PeerPinSet::new([client_id.public_key_bytes()]);
        let client_pins = PeerPinSet::new([server_id.public_key_bytes()]);

        let loopback: SocketAddr = "127.0.0.1:0".parse().expect("loopback");
        let server = QuicServer::bind(
            loopback,
            DeviceIdentity::from_pkcs8_der(&server_id.export_pkcs8_der()).expect("clone server"),
            server_pins,
        )
        .expect("bind server");
        let server_addr = server.local_addr().expect("server addr");

        // Untrusted rogue client must be rejected during mutual TLS 1.3 handshake.
        let rogue_pins = PeerPinSet::new([server_id.public_key_bytes()]);
        let rogue_server_accept = tokio::spawn(QuicSession::connect(
            loopback,
            server_addr,
            rogue_id,
            rogue_pins,
        ));
        let accept_rogue = server.accept_session().await;
        assert!(accept_rogue.is_err(), "server must reject untrusted client");
        assert!(
            rogue_server_accept.await.expect("join rogue").is_err(),
            "untrusted client handshake must fail"
        );

        // Trusted client connects and exchanges Lane A video + Lane B input.
        let accept_task = tokio::spawn(async move { server.accept_session().await });
        let client = QuicSession::connect(loopback, server_addr, client_id, client_pins)
            .await
            .expect("trusted client connect");
        let server_session = accept_task
            .await
            .expect("join accept")
            .expect("server accept trusted");

        assert_eq!(client.security_mode(), TransportSecurityMode::Tls13Pinned);
        assert_eq!(
            server_session.security_mode(),
            TransportSecurityMode::Tls13Pinned
        );
        assert!(!client.ephemeral_secrets_wiped());
        assert!(!server_session.ephemeral_secrets_wiped());

        let mut video_rx = client.video_receiver();
        let frame_payload: Vec<u8> = (0..1800).map(|i| (i % 251) as u8).collect();
        let frame = encode_video_frame(VideoFrameInput {
            frame_id: 1,
            timestamp_us: 100,
            is_keyframe: true,
            codec_id: CodecId::H264,
            flags: VideoFlags::empty(),
            width: 1920,
            height: 1080,
            fragment_index: 0,
            fragment_count: 1,
            payload: &frame_payload,
        })
        .expect("encode video");
        server_session
            .send_video(frame)
            .await
            .expect("send fragmented Lane A video");

        let received_frame = video_rx
            .recv_video()
            .await
            .expect("recv video ok")
            .expect("some video frame");
        let decoded_video = decode_video_frame(&received_frame).expect("decode reassembled");
        assert_eq!(decoded_video.payload().bytes(), frame_payload.as_slice());

        let input = encode_input_packet(&InputEvent::new(
            InputEventType::KEY,
            1,
            InputModifier::empty(),
            0.0,
            0.0,
            66,
            999,
        ))
        .expect("encode input");
        client.send_input(input.clone()).await.expect("send input");
        let received_input = tokio::time::timeout(
            Duration::from_secs(1),
            server_session.recv_input(),
        )
        .await
        .expect("input timeout")
        .expect("input received");
        assert_eq!(received_input, input);

        // Clean disconnect wipes ephemeral secrets on both sides.
        client
            .disconnect(DisconnectReason::USER_CLOSED)
            .await
            .expect("client disconnect");
        assert!(client.ephemeral_secrets_wiped());
        assert!(client.is_closed());

        tokio::time::timeout(Duration::from_secs(2), async {
            while !server_session.ephemeral_secrets_wiped() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("server must wipe secrets after client disconnect");
    }
}
