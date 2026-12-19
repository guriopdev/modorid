//! Allowlist-first structured JSON logging, defense-in-depth redaction,
//! bounded file rotation, `tracing` adapter, and pre-export sanitization.

pub mod export;
pub mod redact;
pub mod schema;
pub mod tracing_layer;
pub mod writer;

pub use export::{
    export_sanitized_lines, export_sanitized_logs, ExportedLogsBundle, EXPORT_SCHEMA_VERSION,
    MAX_EXPORT_BYTES,
};
pub use redact::{redact_sensitive_text, scrub_json_line, RedactionResult};
pub use schema::{
    format_system_time_utc, format_utc_rfc3339_millis, is_valid_utc_rfc3339_millis, CodecTag,
    LogComponent, LogErrorCode, LogEventCode, LogLevel, LoggingError, SanitizedLogEvent,
    SessionTag, MAX_ERROR_CODE_LEN,
};
pub use tracing_layer::SanitizedTracingSubscriber;
pub use writer::{
    LogConfig, RotatingJsonLogWriter, DEFAULT_MAX_AGE_SECS, DEFAULT_MAX_FILES,
    DEFAULT_MAX_FILE_BYTES, MIN_MAX_FILE_BYTES,
};
