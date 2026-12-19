use std::future::Future;
use std::pin::Pin;

use modorid_protocol::DisconnectReason;

use crate::error::TransportError;

/// Dyn-compatible `Send` future alias used by split-lane transport traits without `async-trait`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Transport security posture enforced by a session carrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportSecurityMode {
    /// Level 1 USB `adb forward` / loopback (`127.0.0.1` or `::1`).
    LoopbackOnly,
    /// Explicitly opted-in plaintext LAN dev benchmarking mode (forbidden outside dev testing; `CON-04`).
    InsecureLanDevOnly,
    /// Reserved for Phase 2 `quinn` + `rustls` TLS 1.3 with pinned device public keys.
    Tls13Pinned,
}

/// Decoded and verified framed message received from a multiplexed stream carrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundMessage {
    /// Verified unprefixed `VideoFrame` FlatBuffers payload (`"MVID"`).
    Video(Vec<u8>),
    /// Verified unprefixed `InputPacket` FlatBuffers payload (`"MINP"`, `< 64` B).
    Input(Vec<u8>),
    /// Verified unprefixed `ControlMessage` FlatBuffers payload (`"MCTL"`).
    Control(Vec<u8>),
}

/// Receive lane for encoded video frames.
///
/// In Phase 2 (`quinn` + `rustls`), this maps directly to unreliable QUIC datagrams (Lane A)
/// carrying unprefixed `VideoFrame` payloads without the 5-byte stream header.
pub trait VideoReceiver: Send {
    /// Receives the next video frame payload, returning `Ok(None)` on orderly EOF.
    fn recv_video(&mut self) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>>;
}

/// Send lane for compact binary input packets (`< 64` B).
///
/// In Phase 2 (`quinn` + `rustls`), this maps to the reliable QUIC control/input stream (Lane B)
/// using the exact 5-byte `modorid_protocol::framing` envelope.
pub trait InputSender: Send + Sync {
    /// Sends one unprefixed `InputPacket` payload (`1..=63` B).
    fn send_input(&self, packet: Vec<u8>) -> BoxFuture<'_, Result<(), TransportError>>;
}

/// Reliable control lane carrying handshakes, heartbeats, keyframe requests, and teardown notices.
///
/// In Phase 2 (`quinn` + `rustls`), this shares the reliable QUIC stream (Lane B) with input,
/// using the exact 5-byte `modorid_protocol::framing` envelope.
pub trait ControlChannel: Send + Sync {
    /// Sends one unprefixed `ControlMessage` payload (`1..=4096` B).
    fn send_control(&self, msg: Vec<u8>) -> BoxFuture<'_, Result<(), TransportError>>;

    /// Transmits `ControlMessage(DisconnectNotice(reason))` and closes the outbound lane idempotently.
    fn disconnect(&self, reason: DisconnectReason) -> BoxFuture<'_, Result<(), TransportError>>;

    /// Returns `true` once `disconnect` has been initiated on this session.
    fn is_closed(&self) -> bool;
}

/// Combined split-lane session abstraction shared by Level 1 TCP and Phase 2 QUIC carriers.
///
/// Phase 2 `quinn` + `rustls` maps:
/// - `send_video` -> unreliable QUIC datagrams (Lane A, unprefixed `VideoFrame`).
/// - `send_input` / `send_control` -> reliable QUIC stream (Lane B, 5-byte framed envelope).
///
/// Callers depend only on this trait and require zero API changes when switching carriers.
pub trait TransportSession: InputSender + ControlChannel {
    /// Sends one unprefixed `VideoFrame` payload (`1..=4_194_304` B).
    fn send_video(&self, frame: Vec<u8>) -> BoxFuture<'_, Result<(), TransportError>>;

    /// Returns the security mode enforced for this session.
    fn security_mode(&self) -> TransportSecurityMode;
}

/// Convenience alias emphasizing the session-level carrier contract.
pub use self::TransportSession as SessionTransport;
