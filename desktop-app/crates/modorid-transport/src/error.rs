use std::io;

use modorid_protocol::{FramingError, ProtocolError};
use thiserror::Error;

/// Errors returned by `modorid-transport` carriers and helpers.
///
/// Diagnostic messages intentionally omit raw payloads, keycodes, and touch coordinates (`T-08`).
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("refusing plaintext non-loopback address {0}; Level 2 QUIC/TLS 1.3 required (CON-04)")]
    InsecureAddressRefused(String),
    #[error("transport I/O error: {0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[error(transparent)]
    Framing(#[from] FramingError),
    #[error("transport session is closed")]
    Closed,
    #[error("invalid adb device serial: {0}")]
    InvalidAdbSerial(String),
    #[error("adb command failed: {0}")]
    AdbFailed(String),
}
