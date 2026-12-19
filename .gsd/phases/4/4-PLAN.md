---
phase: 4
plan: 4
wave: 2
depends_on:
  - 1
gap_closure: false
files_modified:
  - desktop-app/crates/modorid-core/src/biometric.rs
  - desktop-app/crates/modorid-core/src/clipboard.rs
  - desktop-app/crates/modorid-core/src/lib.rs
  - desktop-app/src-tauri/Cargo.toml
  - desktop-app/src-tauri/Cargo.lock
  - desktop-app/src-tauri/src/lib.rs
  - desktop-app/src-tauri/tests/security_ux.rs
autonomous: true
must_haves:
  truths:
    - "`modorid-core::biometric` provides a cross-platform `BiometricVerifier` trait, single-use `SessionAuthGrant`, `BiometricGate`, deterministic `MockBiometricVerifier`, and OS-gated `WindowsHelloContract` / `TouchIdContract` adapters (failing closed as `Unavailable` until native WinRT/LocalAuthentication runtime features are attached) — proving cancelling/error/timeout blocks session startup 100% of the time (`REQ-11`, `T-01`)."
    - "`modorid-core::clipboard` provides `ClipboardSyncPolicy` defaulting to **disabled (`false`)**, accepting only UTF-8 text `<= 65_536` bytes, rejecting binary/NUL/invalid UTF-8/oversized payloads, stripping unsafe control chars, and NEVER printing clipboard content in `Debug`/`Display`/error strings (`REQ-13`, `T-08`)."
    - "`modorid-tauri` wires `modorid-logging`, `modorid-core::biometric`, and `modorid-core::clipboard` into `SessionController` (fail-closed `biometric_required = true` by default, `dark_screen_enabled = false`, `abort_on_physical_unlock = true`, `clipboard_sync_enabled = false`), enforces per-session biometric verification on BOTH `start_session` and `connect_discovered_peer`, exposes `get_security_settings`, `update_security_settings`, and `export_sanitized_logs` commands in `tauri_bridge`, and logs strictly allowlisted events without PII, secrets, or clipboard text."
    - "All existing Phase 1/3 `modorid-tauri` tests, new `tests/security_ux.rs` tests, and `cargo clippy --all-targets -- -D warnings` pass across both `desktop-app/` workspace and `desktop-app/src-tauri`."
  artifacts:
    - "desktop-app/crates/modorid-core/src/biometric.rs"
    - "desktop-app/crates/modorid-core/src/clipboard.rs"
    - "desktop-app/crates/modorid-core/src/lib.rs"
    - "desktop-app/src-tauri/Cargo.toml"
    - "desktop-app/src-tauri/src/lib.rs"
    - "desktop-app/src-tauri/tests/security_ux.rs"
  key_links:
    - "`modorid-tauri/Cargo.toml` adds `modorid-logging = { path = \"../crates/modorid-logging\" }` from Plan 4.1."
    - "`SessionController::export_sanitized_logs` returns `modorid_logging::ExportedLogsBundle` (re-scrubbed JSONL bundle + counts) for consumption by `desktop-app/src-tauri/ui/app.js` in Plan 4.5."
---

# Plan 4.4: Rust Biometric Gate & Clipboard Policy (`modorid-core`) + `modorid-tauri` Security & Log Export Bridge

## Objective
Add the desktop Rust biometric session-gate trait/contracts (`Windows Hello` / `Touch ID` contracts + deterministic `MockBiometricVerifier`) and opt-in UTF-8 text-only `ClipboardSyncPolicy` into `modorid-core` (zero new dependencies), then wire `modorid-logging` (Plan 4.1), biometric gating, dark-screen/abort-on-unlock settings, opt-in clipboard sync toggle, and one-click `export_sanitized_logs` into `modorid-tauri` with full automated tests and `-D warnings` Clippy cleanliness.

## Context
Load these files for context:
- `.gsd/SPEC.md` (Goals §4, Non-Goals, `CON-01..CON-04`)
- `.gsd/REQUIREMENTS.md` (`REQ-11`, `REQ-12`, `REQ-13`, `NFR-09`, `NFR-10`)
- `docs/THREAT_MODEL.md` (`T-01`, `T-07`, `T-08`, §5.1–5.2)
- `desktop-app/crates/modorid-core/src/lib.rs`
- `desktop-app/crates/modorid-core/Cargo.toml`
- `desktop-app/crates/modorid-logging/src/lib.rs` (created in Plan 4.1)
- `desktop-app/src-tauri/Cargo.toml`
- `desktop-app/src-tauri/src/lib.rs`

Toolchain notes:
- Prefix PowerShell commands with `$env:Path = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:Path`.
- Do NOT add `windows` / WinRT / `objc` crates in default builds (zero extra downloads; keep OS prompt contracts cleanly trait-abstracted and fail-closed `Unavailable` until native feature integration).
- Do NOT run `git commit` or `git branch`.

## Tasks

<task type="auto">
  <name>Implement `modorid-core::biometric` and `modorid-core::clipboard` (zero new dependencies)</name>
  <files>
    desktop-app/crates/modorid-core/src/biometric.rs
    desktop-app/crates/modorid-core/src/clipboard.rs
    desktop-app/crates/modorid-core/src/lib.rs
  </files>
  <action>
    1. `desktop-app/crates/modorid-core/src/biometric.rs`:
       - `BiometricBackendKind { WindowsHello, TouchId, PlatformUnsupported, MockTest }`.
       - `BiometricOutcome { Authenticated, Cancelled, Error, Timeout, Lockout, NotEnrolled, Unavailable }` (`Debug, Clone, Copy, PartialEq, Eq`).
       - `BiometricRequest { pub session_tag: String, pub reason: &'static str }` (non-PII opaque tag + static prompt copy; never prompts for or stores passwords/PINs per `CON-01`).
       - `BiometricVerifier: Send + Sync` trait:
         - `fn backend_kind(&self) -> BiometricBackendKind;`
         - `fn verify(&self, req: &BiometricRequest) -> BiometricOutcome;`
       - `SessionAuthGrant`: single-use token struct whose `consume(&self) -> bool` uses `AtomicBool::compare_exchange(false, true, ...)` so no grant can ever be replayed across sessions!
       - `BiometricGate` holding `Arc<dyn BiometricVerifier>` and `required: bool` (defaults to `true`!):
         - `authorize_session(&self, session_tag: &str) -> Result<SessionAuthGrant, BiometricOutcome>`:
           - Calls `self.verifier.verify(...)` freshly on every session attempt when `required == true`.
           - Returns `Err(outcome)` **100% of the time** for every outcome other than `BiometricOutcome::Authenticated`.
           - Returns `Ok(SessionAuthGrant::new(session_tag))` ONLY on `Authenticated` (or when `required == false`).
       - `MockBiometricVerifier` exposing `MockBiometricVerifier::always(outcome: BiometricOutcome)`, `MockBiometricVerifier::from_sequence(outcomes: Vec<BiometricOutcome>)`, and `call_count(&self) -> usize` (thread-safe scripted queue + call counter for deterministic unit/integration tests!).
       - Platform backend contracts:
         - `WindowsHelloContract` (`#[cfg(target_os = "windows")]` returns `BiometricBackendKind::WindowsHello` and fail-closed `BiometricOutcome::Unavailable` until native WinRT `UserConsentVerifier` feature is wired).
         - `TouchIdContract` (`#[cfg(target_os = "macos")]` returns `BiometricBackendKind::TouchId` and fail-closed `BiometricOutcome::Unavailable` until `LocalAuthentication` adapter is wired).
         - `default_platform_verifier() -> Arc<dyn BiometricVerifier>` returning the OS contract (or `UnavailableVerifier` on Linux/other until Secret Service/polkit adapter exists) — ALWAYS fail-closed!
       - Include concise unit tests covering: all 6 non-`Authenticated` outcomes block 100%, 50 repeated cancels block 50/50, single-use grant consumption rejects replay, and `WindowsHelloContract`/`default_platform_verifier` fail closed.
    2. `desktop-app/crates/modorid-core/src/clipboard.rs`:
       - `pub const MAX_CLIPBOARD_BYTES: usize = 65_536;`
       - `ClipboardDropReason { Disabled, NonTextMime, Empty, InvalidUtf8, BinaryControlRejected, EmptyAfterStrip, ExceedsMaxBytes }`.
       - `SanitizedClipboardText`: holds private `String` (intentionally NO `Display` printing content, custom `Debug` printing ONLY `byte_len` and `redacted: true` so clipboard secrets never leak into logs per `T-08`!), with `as_str(&self) -> &str` and `len(&self) -> usize`.
       - `ClipboardSyncPolicy` defaulting to `enabled: false` (`Default` impl = OFF!):
         - `is_enabled(&self) -> bool`, `set_enabled(&mut self, enabled: bool)`.
         - `sanitize_outgoing(&self, mime_type: &str, text: &str) -> Result<SanitizedClipboardText, ClipboardDropReason>` (accepts only ASCII-case-insensitive `"text/plain"`, strips unsafe control chars except `\n`, `\r`, `\t`, rejects empty or `> 65_536` UTF-8 bytes!).
         - `sanitize_incoming(&self, payload: &[u8]) -> Result<SanitizedClipboardText, ClipboardDropReason>` (rejects disabled, empty, `> 65_536` bytes, invalid UTF-8, NUL `0x00`, or binary control bytes; strips safe control chars except `\n`/`\r`/`\t`).
       - Unit tests covering: disabled by default, non-text MIME rejected (`image/png`, `text/html`), oversized rejected (`65_537` bytes), NUL/binary/invalid UTF-8 rejected, control chars stripped, `Debug` output strictly omits text content!
    3. Export `pub mod biometric; pub mod clipboard;` in `desktop-app/crates/modorid-core/src/lib.rs`.

    AVOID: Caching a boolean biometric approval across multiple session starts, logging or formatting clipboard text inside `Debug`/`Display`/error strings, or adding new Cargo dependencies to `modorid-core`.
    USE: Atomic single-use `SessionAuthGrant`, fail-closed OS contracts, and `Default` = disabled clipboard sync.
  </action>
  <verify>
    $env:Path = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:Path
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-core -- --nocapture
    cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-core --all-targets -- -D warnings
  </verify>
  <done>All existing + new `modorid-core` tests pass and `cargo clippy -p modorid-core --all-targets -- -D warnings` exits 0 with zero new Cargo dependencies.</done>
</task>

<task type="auto">
  <name>Wire `modorid-logging`, biometric gate, security toggles, and `export_sanitized_logs` into `modorid-tauri`</name>
  <files>
    desktop-app/src-tauri/Cargo.toml
    desktop-app/src-tauri/Cargo.lock
    desktop-app/src-tauri/src/lib.rs
  </files>
  <action>
    1. `desktop-app/src-tauri/Cargo.toml`:
       - Add `modorid-logging = { path = "../crates/modorid-logging" }` under `[dependencies]`. (Keep `default = []` and optional `tauri-app` unchanged!)
    2. `desktop-app/src-tauri/src/lib.rs`:
       - Add DTOs (strict allowlist, zero PII/secrets/clipboard text!):
         - `SecuritySettingsDto { pub biometric_required: bool, pub dark_screen_enabled: bool, pub abort_on_physical_unlock: bool, pub clipboard_sync_enabled: bool, pub biometric_backend: String }`
         - `UpdateSecuritySettingsRequest { pub biometric_required: Option<bool>, pub dark_screen_enabled: Option<bool>, pub abort_on_physical_unlock: Option<bool>, pub clipboard_sync_enabled: Option<bool> }`
         - `BiometricStatusDto { pub last_outcome: Option<String>, pub backend: String }` (or embed in `SecuritySettingsDto` / `SessionStatus` cleanly — keeping `SessionStatus` JSON keys **identical** (`protocol_version`, `state`, `target_mode`) so existing Phase 1 test `session_status_serializes_cleanly_without_secrets_or_pii` passes untouched!).
         - Add `CommandError::BiometricBlocked { outcome: String }`, `CommandError::Logging(String)`, `CommandError::ClipboardRejected { reason: String }`.
       - Extend `SessionController`:
         - Default `SessionController::new()` uses fail-closed `default_platform_verifier()`, `biometric_required = true`, `dark_screen_enabled = false`, `abort_on_physical_unlock = true`, `clipboard_sync_enabled = false`, and optional `RotatingJsonLogWriter` (e.g., `None` until configured or `with_components(verifier, log_config)` so `new()` performs zero disk writes unless configured!).
         - Add `pub fn with_components(verifier: Arc<dyn BiometricVerifier>, log_config: Option<LogConfig>) -> Result<Self, CommandError>` and `pub fn with_biometric_verifier(verifier: Arc<dyn BiometricVerifier>) -> Self` (zero disk writes, great for tests!).
         - Enforce biometric verification in **BOTH** `start_session` and `connect_discovered_peer`:
           - Validate address/peer/CON-04/shader first (or check state transition first so invalid transitions return `InvalidStateTransition` before prompting the user!).
           - When `biometric_required == true`, run `BiometricGate::authorize_session(...)` freshly per session attempt; if denied, emit sanitized `LogEventCode::BiometricBlocked` (if logger attached), keep state `Idle` and `active_lane = None`, and return `Err(CommandError::BiometricBlocked { outcome })`!
           - On approval, consume the single-use `SessionAuthGrant`, emit `BiometricApproved` + `SessionStarting`, and transition to `Connecting`!
         - Add `get_security_settings(&self) -> SecuritySettingsDto`.
         - Add `update_security_settings(&self, req: UpdateSecuritySettingsRequest) -> Result<SecuritySettingsDto, CommandError>` — logs allowlisted transitions (`DarkScreenEnabled`/`DarkScreenRestored`, `ClipboardSyncToggled`) with zero payload values!
         - Add `sanitize_clipboard_outgoing(&self, mime_type: &str, text: &str) -> Result<usize, CommandError>` (returns accepted byte count ONLY — never echoes clipboard text in DTO or logs! Emits `ClipboardSyncDropped` on rejection).
         - Add `trigger_physical_unlock(&self) -> Result<SessionStatus, CommandError>` — if `abort_on_physical_unlock == true` and session is active (`Connecting`/`Streaming`), emits `PhysicalUnlockAbort` + resets cleanly to `Idle` (`target_mode = None`, `active_lane = None`).
         - Add `export_sanitized_logs(&self) -> Result<ExportedLogsBundle, CommandError>` — calls `modorid_logging::export_sanitized_logs` on attached `log_config` (or returns empty valid `ExportedLogsBundle` when no file logger is attached in volatile mode), emitting `LogExported`!
       - Register `get_security_settings`, `update_security_settings`, and `export_sanitized_logs` inside `tauri_bridge::run()`.
       - Update ONLY the controller constructor line in existing Phase 1/3 `#[cfg(test)] mod tests` in `src/lib.rs` (using a tiny local test helper `fn allow_controller() -> SessionController` backed by `MockBiometricVerifier::always(BiometricOutcome::Authenticated)` so all 13 existing Phase 1/3 assertions stay intact and unchanged while production `SessionController::new()` stays fail-closed!).

    AVOID: Mutating `SessionStatus`'s JSON key set (would break Phase 1 contract test), logging raw clipboard text or target IPs, or exposing `set_biometric_verifier` as a `#[tauri::command]`.
    USE: Fail-closed `SessionController::new()`, single-use `SessionAuthGrant`, and strictly allowlisted `modorid-logging` events.
  </action>
  <verify>
    $env:Path = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:Path
    cargo test --manifest-path desktop-app/src-tauri/Cargo.toml
    cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings
  </verify>
  <done>`modorid-tauri` compiles cleanly with `modorid-logging`, all 13 existing Phase 1/3 tests pass untouched in assertions, and `cargo clippy --all-targets -- -D warnings` exits 0.</done>
</task>

<task type="auto">
  <name>Write `desktop-app/src-tauri/tests/security_ux.rs` verifying biometric blocking, clipboard defaults, unlock abort & zero-secret log export</name>
  <files>
    desktop-app/src-tauri/tests/security_ux.rs
  </files>
  <action>
    Write integration tests in `desktop-app/src-tauri/tests/security_ux.rs` exercising the public `modorid_tauri` API end-to-end (with temp dir cleaned up after each test):
    1. `default_controller_fails_closed_without_native_biometric_verifier`: confirms `SessionController::new()` has `biometric_required == true`, `dark_screen_enabled == false`, `abort_on_physical_unlock == true`, `clipboard_sync_enabled == false`, and refuses `start_session` with `CommandError::BiometricBlocked`.
    2. `biometric_cancel_error_timeout_lockout_block_start_and_connect_100_percent`: loops over `[Cancelled, Error, Timeout, Lockout, NotEnrolled, Unavailable]` and asserts BOTH `start_session` AND `connect_discovered_peer` return `Err(CommandError::BiometricBlocked { .. })`, leave `state == Idle`, `active_lane == None`, and invoke the verifier freshly on every attempt (no bypass!).
    3. `approved_biometric_allows_single_session_then_reprompts_next_session`: scripted `MockBiometricVerifier` returning `[Authenticated, Cancelled]` proves session 1 starts, stops cleanly, and session 2 is blocked (`call_count == 2` — proves zero grant reuse!).
    4. `physical_unlock_abort_respects_toggle`: active session aborts to `Idle` when `abort_on_physical_unlock == true`, stays `Connecting` when toggled `false`.
    5. `clipboard_sync_defaults_off_and_never_leaks_text_into_logs_or_errors`: tries sending `"SUPER_SECRET_CLIPBOARD_PASSWORD_123"` while disabled -> dropped; enables opt-in -> accepts UTF-8 text returning byte length only; rejects `"image/png"`, oversized (`> 65_536`), and checks `export_sanitized_logs()` contains **zero** occurrences of `"SUPER_SECRET_CLIPBOARD_PASSWORD_123"`, `"127.0.0.1"`, `"27183"`, `"ya29."`, `"@"`, or PEM headers!
    6. `export_sanitized_logs_scrubs_poisoned_disk_file_and_returns_valid_bundle_json`: writes poisoned raw JSONL line directly into log dir, runs `controller.export_sanitized_logs()`, verifies zero secrets survive and serialized `ExportedLogsBundle` JSON contains only allowlisted keys.
  </action>
  <verify>
    $env:Path = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:Path
    cargo test --manifest-path desktop-app/src-tauri/Cargo.toml -- --nocapture
    cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings
  </verify>
  <done>All `modorid-tauri` unit and integration tests (13 existing + 6 new in `security_ux.rs`) pass with exit code 0, zero secrets appear in exported logs, and `clippy --all-targets -- -D warnings` exits 0.</done>
</task>

## Must-Haves
- [ ] `modorid-core::biometric` and `modorid-core::clipboard` compile zero-warning with zero new Cargo dependencies and pass all unit tests.
- [ ] `modorid-tauri` fails closed by default (`biometric_required = true`, `clipboard_sync_enabled = false`), blocks session startup 100% on cancel/error/timeout/lockout, enforces single-use grant consumption, and exports strictly re-scrubbed JSONL log bundles.
- [ ] All `modorid-tauri` tests (Phase 1 + Phase 3 + Phase 4) and `cargo clippy --all-targets -- -D warnings` pass cleanly.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Record exact Rust test counts across `modorid-core` and `modorid-tauri` in execution summary
