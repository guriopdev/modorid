use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use modorid_protocol::{
    decode_control_message, decode_input_packet, decode_video_frame, encode_control_disconnect,
    Channel, DisconnectReason, FrameHeader, FramingError, HEADER_LEN,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

use crate::error::TransportError;
use crate::traits::{
    BoxFuture, ControlChannel, InboundMessage, InputSender, TransportSecurityMode, TransportSession,
};

/// Configuration for the Level 1 TCP carrier (`adb forward` loopback by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpTransportConfig {
    pub addr: SocketAddr,
    /// Must remain `false` outside explicit local latency benchmarking (`CON-04`).
    pub allow_insecure_lan_dev: bool,
    pub connect_timeout: Duration,
}

impl TcpTransportConfig {
    /// Default outbound TCP connect timeout.
    pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

    /// Bounded timeout for transmitting `DisconnectNotice` and shutting down the write half.
    pub const DISCONNECT_TIMEOUT: Duration = Duration::from_millis(500);

    /// Returns a fail-closed loopback configuration targeting `127.0.0.1:<port>` for USB `adb forward`.
    pub fn usb_loopback(port: u16) -> Self {
        Self {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            allow_insecure_lan_dev: false,
            connect_timeout: Self::DEFAULT_CONNECT_TIMEOUT,
        }
    }
}

/// Validates Level 1 address security policy (`CON-04`).
///
/// Loopback addresses (`127.0.0.1`, `::1`) are always permitted in Level 1. Non-loopback
/// addresses are refused unless `allow_insecure_lan_dev` is explicitly enabled.
pub fn validate_security(
    cfg: &TcpTransportConfig,
) -> Result<TransportSecurityMode, TransportError> {
    if cfg.addr.ip().is_loopback() {
        Ok(TransportSecurityMode::LoopbackOnly)
    } else if cfg.allow_insecure_lan_dev {
        tracing::warn!(
            "Level 1 plaintext LAN dev mode active; forbidden outside dev testing — Level 2 QUIC/TLS 1.3 required"
        );
        Ok(TransportSecurityMode::InsecureLanDevOnly)
    } else {
        Err(TransportError::InsecureAddressRefused(cfg.addr.to_string()))
    }
}

/// Asynchronously reads and header-validates one 5-byte framed message.
///
/// - Clean EOF before header byte 0 returns `Ok(None)`.
/// - Mid-header EOF returns `Err(TransportError::Framing(FramingError::TruncatedHeader))`.
/// - Channel ID, zero length, and channel payload bounds are verified **before** allocating
///   the payload buffer (`T-06`).
pub async fn read_frame_async<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<(Channel, Vec<u8>)>, TransportError> {
    let mut header_bytes = [0u8; HEADER_LEN];
    let mut read = 0usize;
    while read < HEADER_LEN {
        let n = reader.read(&mut header_bytes[read..]).await?;
        if n == 0 {
            return if read == 0 {
                Ok(None)
            } else {
                Err(TransportError::Framing(FramingError::TruncatedHeader))
            };
        }
        read += n;
    }

    let header = FrameHeader::decode(header_bytes)?;
    let mut payload = vec![0u8; header.payload_len as usize];
    if let Err(err) = reader.read_exact(&mut payload).await {
        return if err.kind() == io::ErrorKind::UnexpectedEof {
            Err(TransportError::Framing(FramingError::LengthMismatch))
        } else {
            Err(TransportError::Io(err))
        };
    }

    Ok(Some((header.channel, payload)))
}

/// Level 1 split-half TCP session using `modorid_protocol::framing` 5-byte envelopes.
///
/// Reader and writer halves live behind independent async mutexes so concurrent receive and
/// send tasks on an `Arc<TcpSession>` never contend or deadlock.
pub struct TcpSession {
    reader: Mutex<OwnedReadHalf>,
    writer: Mutex<OwnedWriteHalf>,
    closed: AtomicBool,
    security_mode: TransportSecurityMode,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
}

impl TcpSession {
    /// Wraps an established `TcpStream`, enabling `TCP_NODELAY` for low-latency input/frames.
    pub fn from_stream(
        stream: TcpStream,
        security_mode: TransportSecurityMode,
    ) -> Result<Self, TransportError> {
        stream.set_nodelay(true)?;
        let local_addr = stream.local_addr()?;
        let peer_addr = stream.peer_addr()?;
        let (read_half, write_half) = stream.into_split();
        Ok(Self {
            reader: Mutex::new(read_half),
            writer: Mutex::new(write_half),
            closed: AtomicBool::new(false),
            security_mode,
            local_addr,
            peer_addr,
        })
    }

    /// Validates security policy and connects to the configured address with `connect_timeout`.
    pub async fn connect(cfg: &TcpTransportConfig) -> Result<Self, TransportError> {
        let security_mode = validate_security(cfg)?;
        let stream = tokio::time::timeout(cfg.connect_timeout, TcpStream::connect(cfg.addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tcp connect timed out"))??;
        Self::from_stream(stream, security_mode)
    }

    /// Validates security policy and binds a `TcpListener` (useful for ephemeral `127.0.0.1:0` tests).
    pub async fn bind_listener(
        cfg: &TcpTransportConfig,
    ) -> Result<(TcpListener, TransportSecurityMode), TransportError> {
        let security_mode = validate_security(cfg)?;
        let listener = TcpListener::bind(cfg.addr).await?;
        Ok((listener, security_mode))
    }

    /// Accepts a single peer from an already-bound listener with `TCP_NODELAY = true`.
    pub async fn accept_one(
        listener: &TcpListener,
        security_mode: TransportSecurityMode,
    ) -> Result<Self, TransportError> {
        let (stream, _addr) = listener.accept().await?;
        Self::from_stream(stream, security_mode)
    }

    /// Validates security policy, binds, and accepts one inbound session (loopback simulation/tests).
    pub async fn listen_once(cfg: &TcpTransportConfig) -> Result<Self, TransportError> {
        let (listener, security_mode) = Self::bind_listener(cfg).await?;
        Self::accept_one(&listener, security_mode).await
    }

    /// Local socket address of the underlying TCP stream.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Remote socket address of the underlying TCP stream.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Reads one header-validated frame without decoding its FlatBuffers body.
    pub async fn recv_raw_frame(&self) -> Result<Option<(Channel, Vec<u8>)>, TransportError> {
        let mut reader = self.reader.lock().await;
        read_frame_async(&mut *reader).await
    }

    /// Reads one frame and structurally verifies its FlatBuffers body via `modorid_protocol::decode_*`.
    ///
    /// Returns `Ok(None)` on clean EOF before the next frame header byte 0.
    pub async fn recv_message(&self) -> Result<Option<InboundMessage>, TransportError> {
        let Some((channel, payload)) = self.recv_raw_frame().await? else {
            return Ok(None);
        };
        match channel {
            Channel::Video => {
                let _ = decode_video_frame(&payload)?;
                Ok(Some(InboundMessage::Video(payload)))
            }
            Channel::Input => {
                let _ = decode_input_packet(&payload)?;
                Ok(Some(InboundMessage::Input(payload)))
            }
            Channel::Control => {
                let _ = decode_control_message(&payload)?;
                Ok(Some(InboundMessage::Control(payload)))
            }
        }
    }

    async fn send_frame(&self, channel: Channel, payload: &[u8]) -> Result<(), TransportError> {
        // Validate channel and byte limits strictly before locking or writing any wire bytes.
        let header = FrameHeader::new(channel, payload.len())?;
        if self.is_closed() {
            return Err(TransportError::Closed);
        }
        let mut writer = self.writer.lock().await;
        if self.is_closed() {
            return Err(TransportError::Closed);
        }
        let header_bytes = header.encode();
        writer.write_all(&header_bytes).await?;
        writer.write_all(payload).await?;
        writer.flush().await?;
        Ok(())
    }
}

impl InputSender for TcpSession {
    fn send_input(&self, packet: Vec<u8>) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move { self.send_frame(Channel::Input, &packet).await })
    }
}

impl ControlChannel for TcpSession {
    fn send_control(&self, msg: Vec<u8>) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move { self.send_frame(Channel::Control, &msg).await })
    }

    fn disconnect(&self, reason: DisconnectReason) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move {
            if self.closed.swap(true, Ordering::AcqRel) {
                return Ok(());
            }

            let payload = encode_control_disconnect(reason)?;
            let header = FrameHeader::new(Channel::Control, payload.len())?;
            let header_bytes = header.encode();

            let result = tokio::time::timeout(TcpTransportConfig::DISCONNECT_TIMEOUT, async {
                let mut writer = self.writer.lock().await;
                writer.write_all(&header_bytes).await?;
                writer.write_all(&payload).await?;
                writer.flush().await?;
                writer.shutdown().await?;
                Ok::<(), io::Error>(())
            })
            .await;

            match result {
                Ok(Ok(())) => Ok(()),
                Ok(Err(err)) => {
                    tracing::debug!(error_kind = ?err.kind(), "tcp disconnect write/shutdown failed");
                    Err(TransportError::Io(err))
                }
                Err(_) => {
                    tracing::debug!("tcp disconnect notice timed out after 500 ms");
                    Err(TransportError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "disconnect notice timed out",
                    )))
                }
            }
        })
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

impl TransportSession for TcpSession {
    fn send_video(&self, frame: Vec<u8>) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move { self.send_frame(Channel::Video, &frame).await })
    }

    fn security_mode(&self) -> TransportSecurityMode {
        self.security_mode
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::net::Ipv6Addr;

    use super::*;

    #[test]
    fn loopback_addresses_allowed_by_default() {
        let v4 = TcpTransportConfig::usb_loopback(27183);
        assert_eq!(
            validate_security(&v4).expect("IPv4 loopback allowed"),
            TransportSecurityMode::LoopbackOnly
        );

        let v6 = TcpTransportConfig {
            addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 27183),
            allow_insecure_lan_dev: false,
            connect_timeout: TcpTransportConfig::DEFAULT_CONNECT_TIMEOUT,
        };
        assert_eq!(
            validate_security(&v6).expect("IPv6 loopback allowed"),
            TransportSecurityMode::LoopbackOnly
        );
    }

    #[test]
    fn non_loopback_addresses_refused_unless_dev_opt_in() {
        let cases = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)), 27183),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 27183),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 27183),
        ];
        for addr in cases {
            let cfg = TcpTransportConfig {
                addr,
                allow_insecure_lan_dev: false,
                connect_timeout: TcpTransportConfig::DEFAULT_CONNECT_TIMEOUT,
            };
            assert!(matches!(
                validate_security(&cfg),
                Err(TransportError::InsecureAddressRefused(_))
            ));
        }

        let lan_dev = TcpTransportConfig {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)), 27183),
            allow_insecure_lan_dev: true,
            connect_timeout: TcpTransportConfig::DEFAULT_CONNECT_TIMEOUT,
        };
        assert_eq!(
            validate_security(&lan_dev).expect("explicit dev opt-in allowed"),
            TransportSecurityMode::InsecureLanDevOnly
        );
    }

    #[tokio::test]
    async fn read_frame_async_handles_eof_truncation_and_bad_headers() {
        let mut empty = Cursor::new(Vec::<u8>::new());
        assert!(read_frame_async(&mut empty)
            .await
            .expect("clean EOF")
            .is_none());

        let mut mid_header = Cursor::new(vec![0x02u8, 0x00, 0x00]);
        assert!(matches!(
            read_frame_async(&mut mid_header).await,
            Err(TransportError::Framing(FramingError::TruncatedHeader))
        ));

        let mut truncated_payload = Cursor::new(vec![0x02u8, 0x00, 0x00, 0x00, 0x10, 0xAA, 0xBB]);
        assert!(matches!(
            read_frame_async(&mut truncated_payload).await,
            Err(TransportError::Framing(FramingError::LengthMismatch))
        ));

        let mut zero_len = Cursor::new(vec![0x02u8, 0x00, 0x00, 0x00, 0x00]);
        assert!(matches!(
            read_frame_async(&mut zero_len).await,
            Err(TransportError::Framing(FramingError::EmptyPayload))
        ));

        let mut oversized = Cursor::new(vec![0x02u8, 0x00, 0x00, 0x00, 0x40]);
        assert!(matches!(
            read_frame_async(&mut oversized).await,
            Err(TransportError::Framing(FramingError::PayloadTooLarge {
                channel: Channel::Input,
                len: 64,
                max: 63
            }))
        ));

        let mut unknown = Cursor::new(vec![0x99u8, 0x00, 0x00, 0x00, 0x04]);
        assert!(matches!(
            read_frame_async(&mut unknown).await,
            Err(TransportError::Framing(FramingError::UnknownChannel(0x99)))
        ));
    }
}
