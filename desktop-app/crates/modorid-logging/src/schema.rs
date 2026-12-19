//! Strict allowlist-only JSON log schema matching `docs/THREAT_MODEL.md` §5.1.

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

use crate::redact::redact_sensitive_text;

/// Maximum permitted byte length for a sanitized `LogErrorCode`.
pub const MAX_ERROR_CODE_LEN: usize = 64;

/// Minimum length for an ephemeral hex `SessionTag`.
pub const MIN_SESSION_TAG_LEN: usize = 8;

/// Maximum length for an ephemeral hex `SessionTag`.
pub const MAX_SESSION_TAG_LEN: usize = 16;

/// Errors emitted by `modorid-logging`.
///
/// `Display` messages never echo raw secret values, log payloads, or full OS paths.
#[derive(Debug, Error)]
pub enum LoggingError {
    #[error("invalid log configuration: {reason}")]
    InvalidConfig { reason: &'static str },
    #[error("invalid session tag format")]
    InvalidSessionTag,
    #[error("invalid UTC timestamp format")]
    InvalidTimestamp,
    #[error("log event exceeds max_file_bytes ({size} > {limit})")]
    EventTooLarge { size: usize, limit: u64 },
    #[error("log line rejected by allowlist schema")]
    SchemaRejected,
    #[error("log export exceeds max memory limit ({limit} bytes)")]
    ExportTooLarge { limit: usize },
    #[error("log serialization failed")]
    SerializationFailed,
    #[error("log I/O error: {kind}")]
    Io { kind: io::ErrorKind },
}

impl From<io::Error> for LoggingError {
    fn from(err: io::Error) -> Self {
        Self::Io { kind: err.kind() }
    }
}

/// Formats Unix epoch milliseconds as UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SS.mmmZ`)
/// using Howard Hinnant's civil-from-days conversion (zero external date crates).
pub fn format_utc_rfc3339_millis(epoch_millis: u64) -> String {
    let total_secs = epoch_millis / 1_000;
    let millis = epoch_millis % 1_000;
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Formats a `SystemTime` as UTC RFC 3339 with millisecond precision.
pub fn format_system_time_utc(time: SystemTime) -> String {
    let millis = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let clamped = u64::try_from(millis).unwrap_or(u64::MAX);
    format_utc_rfc3339_millis(clamped)
}

/// Checks whether `ts` matches strict UTC RFC 3339 millisecond format (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
pub fn is_valid_utc_rfc3339_millis(ts: &str) -> bool {
    let b = ts.as_bytes();
    if b.len() != 24 {
        return false;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'.'
        || b[23] != b'Z'
    {
        return false;
    }
    for &idx in &[
        0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18, 20, 21, 22,
    ] {
        if !b[idx].is_ascii_digit() {
            return false;
        }
    }
    let year = parse_ascii_u32(&b[0..4]);
    let month = parse_ascii_u32(&b[5..7]);
    let day = parse_ascii_u32(&b[8..10]);
    let hour = parse_ascii_u32(&b[11..13]);
    let minute = parse_ascii_u32(&b[14..16]);
    let second = parse_ascii_u32(&b[17..19]);

    let max_day = days_in_month(year, month);
    (1..=12).contains(&month)
        && max_day > 0
        && (1..=max_day).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 60
}

fn parse_ascii_u32(digits: &[u8]) -> u32 {
    let mut acc = 0u32;
    for &d in digits {
        acc = acc * 10 + u32::from(d - b'0');
    }
    acc
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100))
                || year.is_multiple_of(400);
            if leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn deserialize_utc_ts<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    if is_valid_utc_rfc3339_millis(&raw) {
        Ok(raw)
    } else {
        Err(serde::de::Error::custom("invalid UTC timestamp"))
    }
}

/// Severity level serialized in uppercase to match `THREAT_MODEL.md` §5.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn from_tracing(level: &tracing::Level) -> Self {
        match *level {
            tracing::Level::ERROR => Self::Error,
            tracing::Level::WARN => Self::Warn,
            tracing::Level::INFO => Self::Info,
            tracing::Level::DEBUG | tracing::Level::TRACE => Self::Debug,
        }
    }
}

/// Allowlisted subsystem name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogComponent {
    Transport,
    Ble,
    Codec,
    Helper,
    Auth,
    Biometric,
    Display,
    Clipboard,
    Logging,
    Ui,
}

impl LogComponent {
    pub fn parse_tag(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "transport" => Some(Self::Transport),
            "ble" => Some(Self::Ble),
            "codec" => Some(Self::Codec),
            "helper" => Some(Self::Helper),
            "auth" => Some(Self::Auth),
            "biometric" => Some(Self::Biometric),
            "display" => Some(Self::Display),
            "clipboard" => Some(Self::Clipboard),
            "logging" => Some(Self::Logging),
            "ui" => Some(Self::Ui),
            _ => None,
        }
    }
}

/// Enumerated state-transition and diagnostic event codes (no free-form message field).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogEventCode {
    SessionStarting,
    SessionStreaming,
    SessionStopped,
    BiometricApproved,
    BiometricBlocked,
    BiometricError,
    DarkScreenEnabled,
    DarkScreenRestored,
    PhysicalUnlockAbort,
    P2pFallbackLan,
    HeartbeatTimeout,
    ClipboardSyncToggled,
    ClipboardSyncDropped,
    LogExported,
    LogRotated,
    PolicyViolation,
    TransportError,
    ProtocolError,
    BleScanState,
}

impl LogEventCode {
    pub fn parse_tag(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "session_starting" => Some(Self::SessionStarting),
            "session_streaming" => Some(Self::SessionStreaming),
            "session_stopped" => Some(Self::SessionStopped),
            "biometric_approved" => Some(Self::BiometricApproved),
            "biometric_blocked" => Some(Self::BiometricBlocked),
            "biometric_error" => Some(Self::BiometricError),
            "dark_screen_enabled" => Some(Self::DarkScreenEnabled),
            "dark_screen_restored" => Some(Self::DarkScreenRestored),
            "physical_unlock_abort" => Some(Self::PhysicalUnlockAbort),
            "p2p_fallback_lan" => Some(Self::P2pFallbackLan),
            "heartbeat_timeout" => Some(Self::HeartbeatTimeout),
            "clipboard_sync_toggled" => Some(Self::ClipboardSyncToggled),
            "clipboard_sync_dropped" => Some(Self::ClipboardSyncDropped),
            "log_exported" => Some(Self::LogExported),
            "log_rotated" => Some(Self::LogRotated),
            "policy_violation" => Some(Self::PolicyViolation),
            "transport_error" => Some(Self::TransportError),
            "protocol_error" => Some(Self::ProtocolError),
            "ble_scan_state" => Some(Self::BleScanState),
            _ => None,
        }
    }
}

/// Allowlisted video codec identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CodecTag {
    H264,
    Hevc,
}

impl CodecTag {
    pub fn parse_tag(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "H264" | "AVC" => Some(Self::H264),
            "HEVC" | "H265" => Some(Self::Hevc),
            _ => None,
        }
    }
}

/// Bounded ASCII `[A-Za-z0-9_:-]` error code scrubbed through `redact_sensitive_text`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct LogErrorCode(String);

impl LogErrorCode {
    /// Scrubs `raw` via `redact_sensitive_text`, normalizes disallowed runs to `_`,
    /// and truncates to `MAX_ERROR_CODE_LEN` bytes.
    pub fn sanitize(raw: &str) -> (Self, usize) {
        let scrubbed = redact_sensitive_text(raw);
        let mut out = String::with_capacity(scrubbed.text.len().min(MAX_ERROR_CODE_LEN));
        let mut last_was_underscore = false;

        for ch in scrubbed.text.chars() {
            if out.len() >= MAX_ERROR_CODE_LEN {
                break;
            }
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | ':' | '-') {
                if ch == '_' {
                    if !last_was_underscore {
                        out.push('_');
                        last_was_underscore = true;
                    }
                } else {
                    out.push(ch);
                    last_was_underscore = false;
                }
            } else if !last_was_underscore && !out.is_empty() {
                out.push('_');
                last_was_underscore = true;
            }
        }

        while out.ends_with('_') {
            out.pop();
        }
        if out.is_empty() {
            out.push_str("UNKNOWN");
        }

        (Self(out), scrubbed.redactions)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for LogErrorCode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::sanitize(&raw).0)
    }
}

/// Ephemeral non-identifying session correlation tag (`8..=16` lowercase hex characters).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct SessionTag(String);

impl SessionTag {
    pub fn new(raw: &str) -> Result<Self, LoggingError> {
        let len = raw.len();
        if !(MIN_SESSION_TAG_LEN..=MAX_SESSION_TAG_LEN).contains(&len) {
            return Err(LoggingError::InvalidSessionTag);
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(LoggingError::InvalidSessionTag);
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for SessionTag {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::new(&raw).map_err(|_| serde::de::Error::custom("invalid session_tag"))
    }
}

/// Strict allowlist-only structured JSON log record (`#[serde(deny_unknown_fields)]`).
///
/// Free-form message fields are intentionally omitted so raw tokens, keys, emails,
/// MACs, IPs, keystrokes, touch coordinates, or clipboard text cannot be serialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SanitizedLogEvent {
    #[serde(deserialize_with = "deserialize_utc_ts")]
    pub ts: String,
    pub level: LogLevel,
    pub component: LogComponent,
    pub event: LogEventCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codec: Option<CodecTag>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fps: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dropped_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encode_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decode_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heartbeat_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_len: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<LogErrorCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_tag: Option<SessionTag>,
}

impl SanitizedLogEvent {
    /// Creates an event with a validated explicit UTC RFC 3339 timestamp.
    pub fn new(
        ts: impl Into<String>,
        level: LogLevel,
        component: LogComponent,
        event: LogEventCode,
    ) -> Result<Self, LoggingError> {
        let ts = ts.into();
        if !is_valid_utc_rfc3339_millis(&ts) {
            return Err(LoggingError::InvalidTimestamp);
        }
        Ok(Self {
            ts,
            level,
            component,
            event,
            protocol_version: None,
            codec: None,
            width: None,
            height: None,
            fps: None,
            frame_count: None,
            dropped_count: None,
            encode_ms: None,
            decode_ms: None,
            heartbeat_seq: None,
            rtt_ms: None,
            input_len: None,
            error_code: None,
            session_tag: None,
        })
    }

    /// Creates an event stamped with `SystemTime::now()` in UTC RFC 3339 format.
    pub fn now(level: LogLevel, component: LogComponent, event: LogEventCode) -> Self {
        Self {
            ts: format_system_time_utc(SystemTime::now()),
            level,
            component,
            event,
            protocol_version: None,
            codec: None,
            width: None,
            height: None,
            fps: None,
            frame_count: None,
            dropped_count: None,
            encode_ms: None,
            decode_ms: None,
            heartbeat_seq: None,
            rtt_ms: None,
            input_len: None,
            error_code: None,
            session_tag: None,
        }
    }

    /// Verifies that the event timestamp satisfies strict UTC RFC 3339 formatting.
    pub fn validate(&self) -> Result<(), LoggingError> {
        if !is_valid_utc_rfc3339_millis(&self.ts) {
            return Err(LoggingError::InvalidTimestamp);
        }
        Ok(())
    }
}
