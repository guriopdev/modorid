//! Pre-export re-sanitization bundle DTO (`NFR-09`, `T-08`).

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::redact::scrub_json_line;
use crate::schema::{format_system_time_utc, LoggingError};
use crate::writer::{list_log_files_for_config, prune_expired_at, LogConfig};

/// Schema version for exported diagnostic log bundles.
pub const EXPORT_SCHEMA_VERSION: u16 = 1;

/// Hard upper bound on exported bytes read/emitted in memory (16 MiB).
pub const MAX_EXPORT_BYTES: usize = 16 * 1024 * 1024;

/// Strictly sanitized diagnostic log export bundle ready for UI/IPC transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedLogsBundle {
    pub schema_version: u16,
    pub exported_at: String,
    pub record_count: usize,
    pub dropped_line_count: usize,
    pub redaction_count: usize,
    pub jsonl: String,
}

/// Re-validates and re-scrubs rotated JSONL files in `config.dir` (oldest -> newest),
/// dropping any malformed, non-UTF-8, or unknown-field line before building the bundle.
pub fn export_sanitized_logs(
    config: &LogConfig,
    now: SystemTime,
) -> Result<ExportedLogsBundle, LoggingError> {
    config.validate()?;
    let _ = prune_expired_at(config, now)?;
    let files = list_log_files_for_config(config)?;

    let mut out_lines = Vec::new();
    let mut record_count = 0usize;
    let mut dropped_line_count = 0usize;
    let mut redaction_count = 0usize;
    let mut total_read_bytes = 0usize;
    let mut total_out_bytes = 0usize;

    for path in files {
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        let mut reader = BufReader::new(file);
        let mut raw_buf = Vec::new();

        loop {
            raw_buf.clear();
            let bytes_read = reader.read_until(b'\n', &mut raw_buf)?;
            if bytes_read == 0 {
                break;
            }
            total_read_bytes = total_read_bytes.saturating_add(bytes_read);
            if total_read_bytes > MAX_EXPORT_BYTES {
                return Err(LoggingError::ExportTooLarge {
                    limit: MAX_EXPORT_BYTES,
                });
            }

            while matches!(raw_buf.last(), Some(b'\n' | b'\r')) {
                raw_buf.pop();
            }
            if raw_buf.iter().all(u8::is_ascii_whitespace) {
                continue;
            }

            let Ok(line) = std::str::from_utf8(&raw_buf) else {
                dropped_line_count += 1;
                continue;
            };

            match scrub_json_line(line) {
                Ok((clean, redactions)) => {
                    let needed = clean.len().saturating_add(usize::from(!out_lines.is_empty()));
                    total_out_bytes = total_out_bytes.saturating_add(needed);
                    if total_out_bytes > MAX_EXPORT_BYTES {
                        return Err(LoggingError::ExportTooLarge {
                            limit: MAX_EXPORT_BYTES,
                        });
                    }
                    out_lines.push(clean);
                    record_count += 1;
                    redaction_count += redactions;
                }
                Err(_) => {
                    dropped_line_count += 1;
                }
            }
        }
    }

    Ok(ExportedLogsBundle {
        schema_version: EXPORT_SCHEMA_VERSION,
        exported_at: format_system_time_utc(now),
        record_count,
        dropped_line_count,
        redaction_count,
        jsonl: out_lines.join("\n"),
    })
}

/// Re-validates and re-scrubs an in-memory sequence of raw JSONL lines deterministically.
pub fn export_sanitized_lines(
    raw_lines: &[&str],
    now: SystemTime,
) -> Result<ExportedLogsBundle, LoggingError> {
    let mut out_lines = Vec::new();
    let mut record_count = 0usize;
    let mut dropped_line_count = 0usize;
    let mut redaction_count = 0usize;
    let mut total_out_bytes = 0usize;

    for &line in raw_lines {
        if line.trim().is_empty() {
            continue;
        }
        match scrub_json_line(line) {
            Ok((clean, redactions)) => {
                let needed = clean.len().saturating_add(usize::from(!out_lines.is_empty()));
                total_out_bytes = total_out_bytes.saturating_add(needed);
                if total_out_bytes > MAX_EXPORT_BYTES {
                    return Err(LoggingError::ExportTooLarge {
                        limit: MAX_EXPORT_BYTES,
                    });
                }
                out_lines.push(clean);
                record_count += 1;
                redaction_count += redactions;
            }
            Err(_) => {
                dropped_line_count += 1;
            }
        }
    }

    Ok(ExportedLogsBundle {
        schema_version: EXPORT_SCHEMA_VERSION,
        exported_at: format_system_time_utc(now),
        record_count,
        dropped_line_count,
        redaction_count,
        jsonl: out_lines.join("\n"),
    })
}
