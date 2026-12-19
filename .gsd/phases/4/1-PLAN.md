---
phase: 4
plan: 1
wave: 1
depends_on: []
gap_closure: false
files_modified:
  - desktop-app/crates/modorid-logging/Cargo.toml
  - desktop-app/crates/modorid-logging/src/lib.rs
  - desktop-app/crates/modorid-logging/src/schema.rs
  - desktop-app/crates/modorid-logging/src/redact.rs
  - desktop-app/crates/modorid-logging/src/writer.rs
  - desktop-app/crates/modorid-logging/src/tracing_layer.rs
  - desktop-app/crates/modorid-logging/src/export.rs
  - desktop-app/crates/modorid-logging/tests/log_sanitization.rs
  - desktop-app/Cargo.lock
autonomous: true
must_haves:
  truths:
    - "`modorid-logging` compiles offline using only pre-declared workspace dependencies (`serde`, `serde_json`, `thiserror`, `tracing`) — clearing unused `serde_json` workspace dependency warnings in `desktop-app/Cargo.toml` with zero new crates.io dependencies."
    - "`SanitizedLogEvent` enforces a strict allowlist-only JSON schema matching `docs/THREAT_MODEL.md` §5.1 (UTC ISO-8601 timestamp, level, component, enumerated event code, numeric telemetry, protocol version, codec ID, resolution/FPS, error code, and ephemeral session tag), making it structurally impossible to serialize raw tokens, keys, emails, MACs, IPs, keystrokes, touch coordinates, or clipboard text."
    - "`redact_sensitive_text` deterministically scrubs PEM private-key blocks, Bearer/OAuth tokens, JWTs (`eyJ...`), email addresses, MAC addresses, IPv4 literals, IPv6 literals (including `fe80::...`), long hex secrets (`>= 32` hex chars), and credential key/value pairs (`token=`, `password=`, `secret=`, `key=`, `authorization:`)."
    - "`RotatingJsonLogWriter` enforces bounded file size, file count, and age retention (defaults: 5 MiB per file, 3 files, 7 days) and writes one sanitized JSON object per line (`.jsonl`)."
    - "`export_sanitized_logs` re-reads rotated log files, re-scrubs every line through allowlist validation + `redact_sensitive_text`, drops corrupted lines, and emits a clean `ExportedLogsBundle` DTO free of any secret or clipboard payload (`NFR-09`, `T-08`)."
    - "`SanitizedTracingSubscriber` implements `tracing::Subscriber` directly, accepting only allowlisted field names and dropping all unknown fields (such as `token`, `clipboard`, `email`, `mac`, `ip`, `password`, or free-form secrets) before forwarding to `RotatingJsonLogWriter`."
  artifacts:
    - "desktop-app/crates/modorid-logging/Cargo.toml"
    - "desktop-app/crates/modorid-logging/src/lib.rs"
    - "desktop-app/crates/modorid-logging/src/schema.rs"
    - "desktop-app/crates/modorid-logging/src/redact.rs"
    - "desktop-app/crates/modorid-logging/src/writer.rs"
    - "desktop-app/crates/modorid-logging/src/tracing_layer.rs"
    - "desktop-app/crates/modorid-logging/src/export.rs"
    - "desktop-app/crates/modorid-logging/tests/log_sanitization.rs"
  key_links:
    - "`desktop-app/Cargo.toml` already uses `members = [\"crates/*\"]`, so `modorid-logging` joins the workspace automatically without editing `desktop-app/Cargo.toml`."
    - "`modorid-logging` exposes `ExportedLogsBundle`, `RotatingJsonLogWriter`, `SanitizedLogEvent`, `LogConfig`, and `export_sanitized_logs` consumed by `modorid-tauri` in Plan 4.4."
---

# Plan 4.1: Rust `modorid-logging` — Allowlist Sanitized Rotating JSON Logs, `tracing` Adapter & Export Bundle

## Objective
Create the `desktop-app/crates/modorid-logging` workspace crate implementing Modorid's strict allowlist-first structured JSON logging policy (`docs/THREAT_MODEL.md` §5, `REQ-13`, `NFR-09`, `T-08`), defense-in-depth redaction scrubber, size/count/age rotating `.jsonl` writer, direct `tracing::Subscriber` adapter, and pre-export re-sanitization bundle DTO — reusing `serde` and `serde_json` already declared in `desktop-app/Cargo.toml` with zero new external crates.

## Context
Load these files for context:
- `.gsd/SPEC.md` (`CON-01`, `CON-02`, Goals §4, Non-Goals)
- `.gsd/REQUIREMENTS.md` (`REQ-13`, `NFR-09`, `NFR-10`)
- `docs/THREAT_MODEL.md` (§5.1 Allowlist vs. Denylist, §5.2 Rotation & Export Safeguards, `T-08`)
- `desktop-app/Cargo.toml` (`members = ["crates/*"]`; workspace deps `serde`, `serde_json`, `thiserror`, `tracing`)

Toolchain notes:
- Prefix PowerShell commands with `$env:Path = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:Path`.
- Do NOT add `regex`, `chrono`, `time`, or `tracing-subscriber` — implement UTC ISO-8601 formatting (Howard Hinnant civil-from-days algorithm) and deterministic pattern redaction in pure Rust so compilation works 100% offline.
- Do NOT add fake usage of `bytes` to silence Cargo notes; report honestly in the summary if Cargo still emits an unused workspace dep note for `bytes`.
- Do NOT run `git commit` or `git branch`.

## Tasks

<task type="auto">
  <name>Scaffold `modorid-logging` crate with allowlist JSON schema and pure-Rust defense-in-depth redaction scrubber</name>
  <files>
    desktop-app/crates/modorid-logging/Cargo.toml
    desktop-app/crates/modorid-logging/src/lib.rs
    desktop-app/crates/modorid-logging/src/schema.rs
    desktop-app/crates/modorid-logging/src/redact.rs
  </files>
  <action>
    Create `desktop-app/crates/modorid-logging/` (automatically included by `members = ["crates/*"]` in `desktop-app/Cargo.toml`):

    1. `Cargo.toml`:
       - `name = "modorid-logging"`, `version.workspace = true`, `edition.workspace = true`, `license.workspace = true`.
       - Dependencies strictly from workspace: `serde.workspace = true`, `serde_json.workspace = true`, `thiserror.workspace = true`, `tracing.workspace = true`.
    2. `src/schema.rs`:
       - Pure-Rust `format_utc_rfc3339_millis(epoch_millis: u64) -> String` using Howard Hinnant's civil-from-days calendar conversion (handles leap years and epoch `0` -> `"1970-01-01T00:00:00.000Z"`).
       - Strict `#[serde(deny_unknown_fields)]` structs/enums matching `THREAT_MODEL.md` §5.1:
         - `LogLevel { Debug, Info, Warn, Error }` (`snake_case` or `UPPERCASE` — pick `UPPERCASE` matching §5.1).
         - `LogComponent { Transport, Ble, Codec, Helper, Auth, Biometric, Display, Clipboard, Logging, Ui }`.
         - `LogEventCode` enum (no free-form message field!): `SessionStarting`, `SessionStreaming`, `SessionStopped`, `BiometricApproved`, `BiometricBlocked`, `BiometricError`, `DarkScreenEnabled`, `DarkScreenRestored`, `PhysicalUnlockAbort`, `P2pFallbackLan`, `HeartbeatTimeout`, `ClipboardSyncToggled`, `ClipboardSyncDropped`, `LogExported`, `LogRotated`, `PolicyViolation`, `TransportError`, `ProtocolError`, `BleScanState`.
         - `CodecTag { H264, Hevc }`.
         - `LogErrorCode` (sanitized bounded string wrapper truncated to 64 ASCII `[A-Za-z0-9_:-]` chars after passing `redact_sensitive_text`, replacing disallowed runs with `_`).
         - `SessionTag` (ephemeral non-identifying correlation tag: 8–16 lowercase hex chars only; rejects anything else!).
         - `SanitizedLogEvent` with ONLY allowlisted fields (`ts`, `level`, `component`, `event`, optional `protocol_version`, `codec`, `width`, `height`, `fps`, `frame_count`, `dropped_count`, `encode_ms`, `decode_ms`, `heartbeat_seq`, `rtt_ms`, `input_len`, `error_code`, `session_tag`).
         - `LoggingError` (`thiserror::Error`) whose Display messages NEVER echo raw secret inputs.
    3. `src/redact.rs`:
       - Pure-Rust zero-dependency `redact_sensitive_text(input: &str) -> RedactionResult { pub text: String, pub redactions: usize }`:
         - Strips/replaces `-----BEGIN ... PRIVATE KEY-----` ... `-----END ... PRIVATE KEY-----` (and unclosed PEM header blocks) with `[REDACTED_PEM]`.
         - Redacts `Bearer <token>` / `Basic <token>` (case-insensitive) -> `Bearer [REDACTED_TOKEN]`.
         - Redacts JWT-shaped 3-segment base64url strings starting with `eyJ` -> `[REDACTED_JWT]`.
         - Redacts credential key/value pairs where key (case-insensitive) matches `password`, `passwd`, `pin`, `passcode`, `oauth_token`, `access_token`, `refresh_token`, `id_token`, `token`, `secret`, `private_key`, `ble_secret`, `api_key`, `authorization`, `cookie`, `clipboard`, `clipboard_text` followed by `=` or `:` -> `<key>=[REDACTED]`.
         - Redacts email-shaped tokens (`local@domain.tld`) -> `[REDACTED_EMAIL]`.
         - Redacts MAC addresses (`aa:bb:cc:dd:ee:ff` or `aa-bb-cc-dd-ee-ff`) -> `[REDACTED_MAC]`.
         - Redacts IPv4 literals (`0..=255` octets) -> `[REDACTED_IP]` (avoid corrupting semver like `1.2.3` — require exactly 4 dot-separated decimal octets `0..=255`!).
         - Redacts IPv6 literals (including link-local `fe80::1%12`, `fe80::abcd:1234`, `::1`, `2001:db8::1`) -> `[REDACTED_IP]`.
         - Redacts standalone long hex blobs (`>= 32` contiguous hex digits, such as raw Ed25519/X25519/AES keys or BLE secrets) -> `[REDACTED_HEX]`.
         - Strips ASCII control characters (`0x00..=0x1F`, `0x7F`) except single spaces.
       - `scrub_json_line(raw_line: &str) -> Result<(String, usize), LoggingError>` that parses as JSON, enforces `SanitizedLogEvent` strict `#[serde(deny_unknown_fields)]` deserialization (dropping unknown fields/invalid JSON loudly with `LoggingError::SchemaRejected`), re-scrubs `error_code`, and re-serializes deterministically!
    4. `src/lib.rs`: re-export all public types and functions cleanly (`schema`, `redact`, and placeholders/modules wired in Task 2).

    AVOID: Adding a free-form `message: String` field on `SanitizedLogEvent` (violates allowlist-first policy in `THREAT_MODEL.md` §5.1) or pulling `regex`/`chrono` crates from crates.io.
    USE: Strict `#[serde(deny_unknown_fields)]` structs, pure-Rust UTC conversion, and explicit multi-pass token redaction with accurate redaction counters.
  </action>
  <verify>
    $env:Path = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:Path
    Test-Path desktop-app/crates/modorid-logging/Cargo.toml
    Test-Path desktop-app/crates/modorid-logging/src/schema.rs
    Test-Path desktop-app/crates/modorid-logging/src/redact.rs
  </verify>
  <done>Crate manifest, `schema.rs`, `redact.rs`, and `lib.rs` exist with zero external dependencies beyond existing workspace crates and strict `#[serde(deny_unknown_fields)]` allowlist enforcement.</done>
</task>

<task type="auto">
  <name>Implement `RotatingJsonLogWriter`, `SanitizedTracingSubscriber`, and pre-export `export_sanitized_logs` bundle</name>
  <files>
    desktop-app/crates/modorid-logging/src/writer.rs
    desktop-app/crates/modorid-logging/src/tracing_layer.rs
    desktop-app/crates/modorid-logging/src/export.rs
    desktop-app/crates/modorid-logging/src/lib.rs
  </files>
  <action>
    1. `src/writer.rs`:
       - `LogConfig`: `dir: PathBuf`, `file_stem: String` (default `"modorid"`, validated `[A-Za-z0-9_-]+` to prevent path traversal!), `max_file_bytes: u64` (default `5 * 1024 * 1024`), `max_files: usize` (default `3`, minimum `1`), `max_age: Duration` (default `7 * 86_400 s`).
       - `RotatingJsonLogWriter` (thread-safe `Arc<Mutex<WriterState>>` so it is `Clone + Send + Sync`):
         - Creates `dir` if missing.
         - Writes UTF-8 JSONL lines (`event` validated + serialized via `serde_json::to_string` + `\n`).
         - Before appending `line_bytes`, if `current_size + line_bytes.len() > max_file_bytes` (and `current_size > 0`), rotates `modorid.jsonl` -> `modorid.1.jsonl`, `modorid.1.jsonl` -> `modorid.2.jsonl`, deleting anything beyond `max_files - 1` backups (total files never exceeds `max_files`).
         - `prune_expired(now: SystemTime)` deletes any matching rotated file whose modification time is older than `max_age` (called on open and rotation).
         - Single-record guard: rejects serialized lines exceeding `max_file_bytes` cleanly (when `max_file_bytes < 4096`, still permits a valid event if `current_size == 0` OR returns `LoggingError::EventTooLarge` — prefer clean explicit limit: `max_file_bytes >= 128` checked on config build!).
         - `list_log_files()` returns active + rotated files ordered oldest -> newest.
         - Implements `Debug` printing only `file_stem`, `max_file_bytes`, `max_files`, and current size (never log contents!).
    2. `src/tracing_layer.rs`:
       - `SanitizedTracingSubscriber` implementing `tracing::Subscriber` directly (zero `tracing-subscriber` dependency!):
         - Holds `writer: RotatingJsonLogWriter`, `min_level: tracing::Level`, `next_span_id: AtomicU64`.
         - Custom `tracing::field::Visit` implementation extracting ONLY allowlisted field names (`component`, `event`, `protocol_version`, `codec`, `width`, `height`, `fps`, `frame_count`, `dropped_count`, `encode_ms`, `decode_ms`, `heartbeat_seq`, `rtt_ms`, `input_len`, `error_code`, `session_tag`) and **silently ignoring** every other field (`message`, `token`, `oauth_token`, `password`, `pin`, `email`, `mac`, `ip`, `host`, `clipboard`, `secret`, `private_key`, etc.!).
         - Maps `tracing::Level` to `LogLevel` and forwards the constructed `SanitizedLogEvent` into `writer.write_event(...)` (swallowing IO errors safely without panicking inside logging hooks; tracks `dropped_write_errors: AtomicU64` counter).
    3. `src/export.rs`:
       - `ExportedLogsBundle` (`#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]`):
         - `schema_version: u16` (`1`)
         - `exported_at: String` (UTC RFC 3339 millis)
         - `record_count: usize`
         - `dropped_line_count: usize`
         - `redaction_count: usize`
         - `jsonl: String` (newline-joined strictly re-scrubbed allowlisted JSON objects, guaranteed free of raw unknown fields and secret patterns!)
       - `export_sanitized_logs(config: &LogConfig, now: SystemTime) -> Result<ExportedLogsBundle, LoggingError>`:
         - Prunes expired files older than `config.max_age`.
         - Reads files oldest -> newest, caps total export memory (e.g., `MAX_EXPORT_BYTES = 16 MiB`).
         - Passes EVERY single line through `scrub_json_line` (strictly deserializes into `SanitizedLogEvent`, re-scrubs `error_code`, drops invalid/poisoned/unknown-field lines while incrementing `dropped_line_count`).
         - Also supports `export_sanitized_lines(raw_lines: &[&str], now: SystemTime)` so unit tests and callers can sanitize arbitrary pre-existing/synthetic streams deterministically.
    4. Update `src/lib.rs` to declare and re-export all modules (`schema`, `redact`, `writer`, `tracing_layer`, `export`) and run `cargo check --manifest-path desktop-app/Cargo.toml -p modorid-logging` to confirm offline compilation!

    AVOID: Path traversal via `file_stem`, panicking inside `tracing::Subscriber::event`, or returning un-scrubbed raw file reads directly from `export_sanitized_logs`.
    USE: Strict `file_stem` validation, `deny_unknown_fields` re-parse during export, bounded read size, and accurate dropped/redacted counters.
  </action>
  <verify>
    $env:Path = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:Path
    cargo check --manifest-path desktop-app/Cargo.toml -p modorid-logging --all-targets
  </verify>
  <done>`modorid-logging` compiles cleanly offline with zero errors and exposes `SanitizedLogEvent`, `redact_sensitive_text`, `scrub_json_line`, `RotatingJsonLogWriter`, `SanitizedTracingSubscriber`, `ExportedLogsBundle`, and `export_sanitized_logs`.</done>
</task>

<task type="auto">
  <name>Write `tests/log_sanitization.rs` proving zero secret/clipboard leakage, rotation, age pruning, and `tracing` allowlist filtering</name>
  <files>
    desktop-app/crates/modorid-logging/tests/log_sanitization.rs
  </files>
  <action>
    Write comprehensive integration tests in `desktop-app/crates/modorid-logging/tests/log_sanitization.rs` using isolated temp dirs under `std::env::temp_dir()` (cleaned up on completion):
    1. `utc_rfc3339_formatting_handles_epoch_and_leap_years`: tests epoch `0`, `2024-02-29T23:59:59.500Z`, and `2026-12-19T12:34:56.789Z`.
    2. `redact_sensitive_text_scrubs_all_denylisted_secret_classes`: feeds synthetic OAuth Bearer tokens, `eyJ...` JWTs, PEM Ed25519 private key blocks, emails (`alice@example.com`), MACs (`AA:BB:CC:DD:EE:FF` and `aa-bb-cc-dd-ee-ff`), IPv4 (`192.168.1.42`), link-local IPv6 (`fe80::1%12`, `fe80::abcd:1234`), 64-char hex keys, `password=hunter2`, `oauth_token=ya29.abc`, `clipboard=SECRET_CLIPBOARD_99`, and asserts **zero** original sentinel substrings remain and `redactions > 0`. Also asserts clean semver `"1.2.3"` is preserved!
    3. `rotating_writer_caps_size_and_file_count`: configures `max_file_bytes = 512`, `max_files = 3`, writes 40 events, confirms active + rotated file count is strictly `<= 3`, every file size is `<= 512` bytes, and oldest records are evicted first.
    4. `export_re_scrubs_poisoned_lines_and_drops_unknown_fields`: injects poisoned raw lines directly onto disk containing unknown JSON keys (`"oauth_token"`, `"email"`, `"clipboard_text"`, `"mac"`, `"ip"`), secret-laden `error_code`, and invalid non-JSON text; runs `export_sanitized_logs`, confirms `dropped_line_count >= 2`, `redaction_count >= 1`, `record_count >= 1`, and ZERO poisoned sentinels appear anywhere in `bundle.jsonl`.
    5. `tracing_subscriber_drops_denylisted_fields_end_to_end`: installs a scoped `tracing::subscriber::with_default(subscriber, ...)` emitting events with allowlisted fields (`component = "biometric"`, `event = "biometric_blocked"`, `rtt_ms = 12`) ALONGSIDE forbidden fields (`oauth_token = "ya29.SUPER_SECRET"`, `clipboard_text = "MY_SECRET_PW"`, `email = "user@example.com"`, `mac = "DE:AD:BE:EF:00:11"`, `ip = "fe80::1234%5"`), flushes, exports, and asserts allowlisted fields are present while **every forbidden key and value is 100% absent** from disk and export!
    6. `file_stem_rejects_path_traversal`: asserts `"../evil"`, `"a/b"`, `"a\\b"`, and `""` fail cleanly.
    7. `age_pruning_removes_expired_rotated_files`: verifies `prune_expired` deletes files older than `max_age` while preserving fresh files.
    8. Run `cargo test` and `cargo clippy --all-targets -- -D warnings` on `modorid-logging`!
  </action>
  <verify>
    $env:Path = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:Path
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-logging -- --nocapture
    cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-logging --all-targets -- -D warnings
  </verify>
  <done>All tests in `log_sanitization.rs` pass with exit code 0, zero denylisted secrets/PII/clipboard sentinels survive in logs or exports, and `cargo clippy -p modorid-logging --all-targets -- -D warnings` passes with zero warnings.</done>
</task>

## Must-Haves
- [ ] `modorid-logging` compiles offline reusing `serde`, `serde_json`, `thiserror`, and `tracing` from `desktop-app/Cargo.toml` with zero new external crates.
- [ ] Allowlist-only JSON schema (`#[serde(deny_unknown_fields)]`) + defense-in-depth redaction scrubber block OAuth tokens, JWTs, PEM keys, emails, MACs, IPv4/IPv6, long hex keys, passwords, and clipboard text (`NFR-09`, `T-08`).
- [ ] Size/count/age rotation, `SanitizedTracingSubscriber`, and pre-export `export_sanitized_logs` all pass automated tests and `clippy -- -D warnings`.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Zero regressions in existing workspace crates
- [ ] Record test count and note `serde_json` workspace dependency usage in execution summary
