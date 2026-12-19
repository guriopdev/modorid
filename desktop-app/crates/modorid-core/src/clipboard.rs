//! Opt-in UTF-8 plain-text clipboard synchronization policy (`REQ-13`, `T-08`).
//!
//! Defaults strictly to **disabled** (`false`). Never echoes clipboard contents in
//! `Debug`, `Display`, or error values so sensitive copied text cannot leak into logs.

use std::fmt;

/// Maximum permitted clipboard payload size in UTF-8 bytes (`64 KiB`).
pub const MAX_CLIPBOARD_BYTES: usize = 65_536;

/// Non-sensitive reason a clipboard payload was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardDropReason {
    Disabled,
    NonTextMime,
    Empty,
    InvalidUtf8,
    BinaryControlRejected,
    EmptyAfterStrip,
    ExceedsMaxBytes,
}

impl ClipboardDropReason {
    /// Returns a stable non-sensitive snake_case identifier for IPC errors and logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::NonTextMime => "non_text_mime",
            Self::Empty => "empty",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::BinaryControlRejected => "binary_control_rejected",
            Self::EmptyAfterStrip => "empty_after_strip",
            Self::ExceedsMaxBytes => "exceeds_max_bytes",
        }
    }
}

impl fmt::Display for ClipboardDropReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated plain-text clipboard payload with redacting `Debug` and intentionally no `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct SanitizedClipboardText {
    text: String,
}

impl SanitizedClipboardText {
    /// Returns the sanitized UTF-8 plain text slice.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Returns the sanitized UTF-8 byte length.
    pub fn len(&self) -> usize {
        self.text.len()
    }

    /// Returns `true` if the sanitized text is empty (always `false` from policy constructors).
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }
}

impl fmt::Debug for SanitizedClipboardText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SanitizedClipboardText")
            .field("byte_len", &self.text.len())
            .field("redacted", &true)
            .finish()
    }
}

/// Opt-in clipboard sync policy defaulting strictly to **disabled** (`false`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClipboardSyncPolicy {
    enabled: bool,
}

impl ClipboardSyncPolicy {
    /// Creates a policy with clipboard sync disabled (`false`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns whether clipboard sync is explicitly enabled by the user.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Enables or disables clipboard synchronization.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// Validates an outgoing clipboard payload, accepting only ASCII-case-insensitive
    /// `"text/plain"` up to [`MAX_CLIPBOARD_BYTES`] UTF-8 bytes and stripping unsafe control
    /// characters except `\n`, `\r`, and `\t`.
    pub fn sanitize_outgoing(
        &self,
        mime_type: &str,
        text: &str,
    ) -> Result<SanitizedClipboardText, ClipboardDropReason> {
        if !self.enabled {
            return Err(ClipboardDropReason::Disabled);
        }
        if !mime_type.trim().eq_ignore_ascii_case("text/plain") {
            return Err(ClipboardDropReason::NonTextMime);
        }
        if text.is_empty() {
            return Err(ClipboardDropReason::Empty);
        }
        if text.len() > MAX_CLIPBOARD_BYTES {
            return Err(ClipboardDropReason::ExceedsMaxBytes);
        }
        let cleaned = strip_unsafe_controls(text);
        if cleaned.is_empty() {
            return Err(ClipboardDropReason::EmptyAfterStrip);
        }
        Ok(SanitizedClipboardText { text: cleaned })
    }

    /// Validates an incoming raw clipboard payload, rejecting disabled state, empty data,
    /// oversized payloads, NUL (`0x00`), invalid UTF-8, and binary C0 control bytes while
    /// stripping remaining control characters except `\n`, `\r`, and `\t`.
    pub fn sanitize_incoming(
        &self,
        payload: &[u8],
    ) -> Result<SanitizedClipboardText, ClipboardDropReason> {
        if !self.enabled {
            return Err(ClipboardDropReason::Disabled);
        }
        if payload.is_empty() {
            return Err(ClipboardDropReason::Empty);
        }
        if payload.len() > MAX_CLIPBOARD_BYTES {
            return Err(ClipboardDropReason::ExceedsMaxBytes);
        }
        if payload.contains(&0x00) {
            return Err(ClipboardDropReason::BinaryControlRejected);
        }
        let text = std::str::from_utf8(payload).map_err(|_| ClipboardDropReason::InvalidUtf8)?;
        if text
            .bytes()
            .any(|b| b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t'))
        {
            return Err(ClipboardDropReason::BinaryControlRejected);
        }
        let cleaned = strip_unsafe_controls(text);
        if cleaned.is_empty() {
            return Err(ClipboardDropReason::EmptyAfterStrip);
        }
        Ok(SanitizedClipboardText { text: cleaned })
    }
}

fn strip_unsafe_controls(text: &str) -> String {
    text.chars()
        .filter(|&ch| !ch.is_control() || matches!(ch, '\n' | '\r' | '\t'))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_defaults_to_disabled() {
        let policy = ClipboardSyncPolicy::default();
        assert!(!policy.is_enabled());
        assert_eq!(
            policy.sanitize_outgoing("text/plain", "hello"),
            Err(ClipboardDropReason::Disabled)
        );
        assert_eq!(
            policy.sanitize_incoming(b"hello"),
            Err(ClipboardDropReason::Disabled)
        );
    }

    #[test]
    fn rejects_non_text_mime_and_accepts_case_insensitive_text_plain() {
        let mut policy = ClipboardSyncPolicy::new();
        policy.set_enabled(true);

        for mime in ["image/png", "text/html", "application/octet-stream", ""] {
            assert_eq!(
                policy.sanitize_outgoing(mime, "hello"),
                Err(ClipboardDropReason::NonTextMime)
            );
        }
        let ok = policy
            .sanitize_outgoing("TEXT/Plain", "line1\nline2\t!\r\n")
            .expect("text/plain allowed");
        assert_eq!(ok.as_str(), "line1\nline2\t!\r\n");
        assert_eq!(ok.len(), "line1\nline2\t!\r\n".len());
        assert!(!ok.is_empty());
    }

    #[test]
    fn rejects_oversized_and_empty_payloads() {
        let mut policy = ClipboardSyncPolicy::new();
        policy.set_enabled(true);

        assert_eq!(
            policy.sanitize_outgoing("text/plain", ""),
            Err(ClipboardDropReason::Empty)
        );
        assert_eq!(
            policy.sanitize_incoming(b""),
            Err(ClipboardDropReason::Empty)
        );

        let exact = "a".repeat(MAX_CLIPBOARD_BYTES);
        assert_eq!(
            policy
                .sanitize_outgoing("text/plain", &exact)
                .expect("exact limit allowed")
                .len(),
            MAX_CLIPBOARD_BYTES
        );
        assert_eq!(
            policy
                .sanitize_incoming(exact.as_bytes())
                .expect("exact incoming limit allowed")
                .len(),
            MAX_CLIPBOARD_BYTES
        );

        let over = "a".repeat(MAX_CLIPBOARD_BYTES + 1);
        assert_eq!(
            policy.sanitize_outgoing("text/plain", &over),
            Err(ClipboardDropReason::ExceedsMaxBytes)
        );
        assert_eq!(
            policy.sanitize_incoming(over.as_bytes()),
            Err(ClipboardDropReason::ExceedsMaxBytes)
        );
    }

    #[test]
    fn incoming_rejects_nul_binary_controls_and_invalid_utf8() {
        let mut policy = ClipboardSyncPolicy::new();
        policy.set_enabled(true);

        assert_eq!(
            policy.sanitize_incoming(b"abc\x00def"),
            Err(ClipboardDropReason::BinaryControlRejected)
        );
        assert_eq!(
            policy.sanitize_incoming(b"abc\x07def"),
            Err(ClipboardDropReason::BinaryControlRejected)
        );
        assert_eq!(
            policy.sanitize_incoming(b"abc\x1b[31mred"),
            Err(ClipboardDropReason::BinaryControlRejected)
        );
        assert_eq!(
            policy.sanitize_incoming(&[0xFF, 0xFE, 0xFD]),
            Err(ClipboardDropReason::InvalidUtf8)
        );
        // DEL and C1 control characters are stripped on valid UTF-8 incoming text.
        let cleaned = policy
            .sanitize_incoming("hi\u{007F}\u{0085}ok".as_bytes())
            .expect("DEL/C1 stripped");
        assert_eq!(cleaned.as_str(), "hiok");
    }

    #[test]
    fn outgoing_strips_unsafe_controls_and_rejects_empty_after_strip() {
        let mut policy = ClipboardSyncPolicy::new();
        policy.set_enabled(true);

        let cleaned = policy
            .sanitize_outgoing("text/plain", "a\x00b\x07c\x1bd\x7fe\nf\tg\r")
            .expect("controls stripped keeping whitespace");
        assert_eq!(cleaned.as_str(), "abcde\nf\tg\r");

        assert_eq!(
            policy.sanitize_outgoing("text/plain", "\x00\x07\x1b\x7f"),
            Err(ClipboardDropReason::EmptyAfterStrip)
        );
    }

    #[test]
    fn debug_and_error_output_never_leak_clipboard_content() {
        let secret = "SUPER_SECRET_CLIPBOARD_TOKEN_987654";
        let mut policy = ClipboardSyncPolicy::new();
        let err = policy
            .sanitize_outgoing("text/plain", secret)
            .expect_err("disabled must reject");
        assert!(!format!("{err:?}").contains(secret));
        assert!(!format!("{err}").contains(secret));

        policy.set_enabled(true);
        let sanitized = policy
            .sanitize_outgoing("text/plain", secret)
            .expect("enabled accepts plain text");
        let debug_repr = format!("{sanitized:?}");
        assert!(!debug_repr.contains(secret));
        assert!(debug_repr.contains("redacted: true"));
        assert!(debug_repr.contains(&format!("byte_len: {}", secret.len())));
    }
}
