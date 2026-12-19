//! Direct `tracing::Subscriber` adapter enforcing allowlist-only field capture.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use tracing::field::{Field, Visit};
use tracing::{span, Event, Level, Metadata, Subscriber};

use crate::schema::{
    format_system_time_utc, CodecTag, LogComponent, LogErrorCode, LogEventCode, LogLevel,
    SanitizedLogEvent, SessionTag,
};
use crate::writer::RotatingJsonLogWriter;

/// `tracing::Subscriber` that extracts strictly allowlisted structured fields
/// and silently discards every unknown field before writing to `RotatingJsonLogWriter`.
pub struct SanitizedTracingSubscriber {
    writer: RotatingJsonLogWriter,
    min_level: Level,
    next_span_id: AtomicU64,
    dropped_write_errors: AtomicU64,
}

impl SanitizedTracingSubscriber {
    pub fn new(writer: RotatingJsonLogWriter, min_level: Level) -> Self {
        Self {
            writer,
            min_level,
            next_span_id: AtomicU64::new(1),
            dropped_write_errors: AtomicU64::new(0),
        }
    }

    pub fn dropped_write_errors(&self) -> u64 {
        self.dropped_write_errors.load(Ordering::Relaxed)
    }
}

impl Subscriber for SanitizedTracingSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= self.min_level
    }

    fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
        let mut raw = self.next_span_id.fetch_add(1, Ordering::Relaxed);
        if raw == 0 {
            raw = self.next_span_id.fetch_add(1, Ordering::Relaxed).max(1);
        }
        span::Id::from_u64(raw)
    }

    fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}

    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        if !self.enabled(event.metadata()) {
            return;
        }

        let mut visitor = AllowlistVisitor::default();
        event.record(&mut visitor);

        let (Some(component), Some(event_code)) = (visitor.component, visitor.event) else {
            // Require explicit allowlisted component + event code; never emit free-form events.
            return;
        };

        let record = SanitizedLogEvent {
            ts: format_system_time_utc(SystemTime::now()),
            level: LogLevel::from_tracing(event.metadata().level()),
            component,
            event: event_code,
            protocol_version: visitor.protocol_version,
            codec: visitor.codec,
            width: visitor.width,
            height: visitor.height,
            fps: visitor.fps,
            frame_count: visitor.frame_count,
            dropped_count: visitor.dropped_count,
            encode_ms: visitor.encode_ms,
            decode_ms: visitor.decode_ms,
            heartbeat_seq: visitor.heartbeat_seq,
            rtt_ms: visitor.rtt_ms,
            input_len: visitor.input_len,
            error_code: visitor.error_code,
            session_tag: visitor.session_tag,
        };

        if self.writer.write_event(&record).is_err() {
            self.dropped_write_errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn enter(&self, _span: &span::Id) {}

    fn exit(&self, _span: &span::Id) {}
}

#[derive(Default)]
struct AllowlistVisitor {
    component: Option<LogComponent>,
    event: Option<LogEventCode>,
    protocol_version: Option<u32>,
    codec: Option<CodecTag>,
    width: Option<u32>,
    height: Option<u32>,
    fps: Option<u32>,
    frame_count: Option<u64>,
    dropped_count: Option<u64>,
    encode_ms: Option<u32>,
    decode_ms: Option<u32>,
    heartbeat_seq: Option<u64>,
    rtt_ms: Option<u32>,
    input_len: Option<u32>,
    error_code: Option<LogErrorCode>,
    session_tag: Option<SessionTag>,
}

impl AllowlistVisitor {
    fn set_u64_field(&mut self, name: &str, value: u64) {
        match name {
            "protocol_version" => self.protocol_version = u32::try_from(value).ok(),
            "width" => self.width = u32::try_from(value).ok(),
            "height" => self.height = u32::try_from(value).ok(),
            "fps" => self.fps = u32::try_from(value).ok(),
            "frame_count" => self.frame_count = Some(value),
            "dropped_count" => self.dropped_count = Some(value),
            "encode_ms" => self.encode_ms = u32::try_from(value).ok(),
            "decode_ms" => self.decode_ms = u32::try_from(value).ok(),
            "heartbeat_seq" => self.heartbeat_seq = Some(value),
            "rtt_ms" => self.rtt_ms = u32::try_from(value).ok(),
            "input_len" => self.input_len = u32::try_from(value).ok(),
            _ => {}
        }
    }
}

impl Visit for AllowlistVisitor {
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.set_u64_field(field.name(), value);
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if let Ok(non_negative) = u64::try_from(value) {
            self.set_u64_field(field.name(), non_negative);
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "component" => self.component = LogComponent::parse_tag(value),
            "event" => self.event = LogEventCode::parse_tag(value),
            "codec" => self.codec = CodecTag::parse_tag(value),
            "error_code" => self.error_code = Some(LogErrorCode::sanitize(value).0),
            "session_tag" => self.session_tag = SessionTag::new(value).ok(),
            // All unknown fields (`message`, `token`, `oauth_token`, `clipboard_text`,
            // `password`, `pin`, `email`, `mac`, `ip`, `secret`, etc.) are dropped.
            _ => {}
        }
    }

    fn record_debug(&mut self, _field: &Field, _value: &dyn fmt::Debug) {
        // Intentionally drop Debug-formatted values so arbitrary structs/messages never leak.
    }
}
