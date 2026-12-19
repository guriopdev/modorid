---
phase: 4
plan: 1
completed_at: 2026-12-19
branch: feat/level-4-security-ux
status: complete
---

# Summary: Plan 4.1 — `modorid-logging` Allowlist JSON Schema, Redaction, Rotation & Export

## Results
- 3/3 tasks implemented and empirically verified after quota interruption recovery.
- `cargo test --manifest-path desktop-app/Cargo.toml -p modorid-logging` passed (**7/7** tests in `tests/log_sanitization.rs`).
- `cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-logging --all-targets -- -D warnings` passed (exit `0`, zero crate warnings).
- Consumes `serde` and `serde_json` workspace dependencies from `desktop-app/Cargo.toml` (reducing unused workspace dep warnings from 2 down to 1: `bytes`).

## Files Changed
- `desktop-app/crates/modorid-logging/Cargo.toml` — New crate depending on `serde`, `serde_json`, `thiserror`, `tracing`.
- `desktop-app/crates/modorid-logging/src/lib.rs` — Public re-exports for `schema`, `redact`, `writer`, `tracing_layer`, and `export`.
- `desktop-app/crates/modorid-logging/src/schema.rs` — Allowlist-first JSON schema (`LogLevel`, `LogComponent`, `LogEventCode`, `CodecTag`, `LogErrorCode`, `SessionTag`, `SanitizedLogEvent`, RFC 3339 UTC timestamp formatting/validation).
- `desktop-app/crates/modorid-logging/src/redact.rs` — Defense-in-depth sensitive text redaction and JSON line scrubber.
- `desktop-app/crates/modorid-logging/src/writer.rs` — Size/count/age rotating JSONL writer (`RotatingJsonLogWriter`, `LogConfig`).
- `desktop-app/crates/modorid-logging/src/tracing_layer.rs` — `SanitizedTracingSubscriber` adapter dropping denylisted fields end-to-end.
- `desktop-app/crates/modorid-logging/src/export.rs` — Pre-export sanitizer (`export_sanitized_logs`, `export_sanitized_lines`, `ExportedLogsBundle`).
- `desktop-app/crates/modorid-logging/tests/log_sanitization.rs` — 7 integration tests covering RFC 3339 formatting, redaction, path traversal, tracing adapter, poisoned line export, age pruning, and file rotation.
- `desktop-app/Cargo.lock` — Updated lockfile.

## Verification Evidence
- `cargo test --manifest-path desktop-app/Cargo.toml -p modorid-logging` → exit `0`, `7 passed; 0 failed; 0 ignored`
- `cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-logging --all-targets -- -D warnings` → exit `0`
