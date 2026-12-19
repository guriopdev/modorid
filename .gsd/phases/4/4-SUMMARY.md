---
phase: 4
plan: 4
completed_at: 2026-12-19
branch: feat/level-4-security-ux
status: complete
---

# Summary: Plan 4.4 — Rust Biometric Gate & Clipboard Policy (`modorid-core`) + `modorid-tauri` Security & Log Export Bridge

## Results
- 3/3 tasks implemented and empirically verified (zero new Cargo dependencies added to `modorid-core`; `modorid-tauri` wired to local workspace crate `modorid-logging`).
- `modorid-core`: **33 passed; 0 failed; 0 ignored** (22 pre-existing + 5 `biometric::tests` + 6 `clipboard::tests`), `cargo clippy -p modorid-core --all-targets -- -D warnings` exit `0`.
- `modorid-tauri`: **19 passed; 0 failed; 0 ignored** (13 existing unit tests in `src/lib.rs` with original assertions preserved + 6 new integration tests in `tests/security_ux.rs`), `cargo clippy --all-targets -- -D warnings` exit `0`.
- `desktop-app/` workspace: `cargo clippy --workspace --all-targets -- -D warnings` exit `0` (only pre-existing workspace manifest unused dependency warning for `bytes`).

## Tasks Completed
| Task | Description | Commit | Status |
|------|-------------|--------|--------|
| 1 | Implement `modorid-core::biometric` and `modorid-core::clipboard` (zero new dependencies) | Uncommitted (orchestrator commits) | ✅ |
| 2 | Wire `modorid-logging`, biometric gate, security toggles, and `export_sanitized_logs` into `modorid-tauri` | Uncommitted (orchestrator commits) | ✅ |
| 3 | Write `desktop-app/src-tauri/tests/security_ux.rs` verifying biometric blocking, clipboard defaults, unlock abort & zero-secret log export | Uncommitted (orchestrator commits) | ✅ |

## Files Changed
- `desktop-app/crates/modorid-core/src/biometric.rs` — New module providing `BiometricBackendKind`, `BiometricOutcome`, `BiometricRequest`, `BiometricVerifier`, non-`Clone`/non-`Copy` atomic single-use `SessionAuthGrant`, fail-closed `BiometricGate` (`required = true` by default, zero caching), thread-safe `MockBiometricVerifier` (`always`, `from_sequence`, `call_count`), OS-gated `WindowsHelloContract` / `TouchIdContract` + `UnavailableVerifier` and `default_platform_verifier()` (all failing closed as `Unavailable`), and 5 unit tests.
- `desktop-app/crates/modorid-core/src/clipboard.rs` — New module providing `MAX_CLIPBOARD_BYTES` (`65_536`), `ClipboardDropReason`, redacting `SanitizedClipboardText` (no `Display`, `Debug` emits only `byte_len` and `redacted: true`), `ClipboardSyncPolicy` (`Default` = disabled `false`), `sanitize_outgoing`, `sanitize_incoming`, and 6 unit tests.
- `desktop-app/crates/modorid-core/src/lib.rs` — Exported `pub mod biometric;` and `pub mod clipboard;`.
- `desktop-app/src-tauri/Cargo.toml` — Added `modorid-logging = { path = "../crates/modorid-logging" }` (kept `default = []` and optional `tauri-app` unchanged).
- `desktop-app/src-tauri/Cargo.lock` — Updated lockfile adding local `modorid-logging v0.1.0`.
- `desktop-app/src-tauri/src/lib.rs` — Added `SecuritySettingsDto`, `UpdateSecuritySettingsRequest`, `BiometricStatusDto`, `CommandError::{BiometricBlocked, Logging, ClipboardRejected}`, fail-closed `SessionController::new()` (with `with_biometric_verifier` and `with_components`), per-session biometric gating on both `start_session` and `connect_discovered_peer`, `get_security_settings`, `update_security_settings`, `get_biometric_status`, `sanitize_clipboard_outgoing`, `trigger_physical_unlock`, `export_sanitized_logs`, allowlisted `modorid-logging` emission, and Tauri command registration (`get_security_settings`, `update_security_settings`, `export_sanitized_logs`). Existing 13 unit tests switched only from `SessionController::new()` to local `allow_controller()` helper (all assertions intact).
- `desktop-app/src-tauri/tests/security_ux.rs` — New integration test suite (6 tests) covering fail-closed defaults, 100% blocking on all 6 non-auth biometric outcomes for both `start_session` and `connect_discovered_peer`, single-use grant / non-reuse re-prompting, `abort_on_physical_unlock` toggle, disabled-by-default non-leaking clipboard policy, and poisoned JSONL file re-scrubbing export validation.

## Deviations Applied
- `[Rule 1 - Bug]` Removed `PartialEq` comparison on `Result<SessionAuthGrant, BiometricOutcome>` in `biometric::tests` by asserting with `.expect_err(...)` / `matches!` instead of deriving `PartialEq` on the atomic single-use `SessionAuthGrant` token.
- `[Rule 2 - Missing Critical]` Released the `SessionState` mutex while invoking `BiometricVerifier::verify` in `start_session` and `connect_discovered_peer` (so OS biometric prompts cannot stall `get_session_status()` polling), and re-validated session state, peer existence, and `CON-04` lane policy after re-acquiring the lock to prevent TOCTOU races.

## Verification Outputs
- `cargo test --manifest-path desktop-app/Cargo.toml -p modorid-core -- --nocapture`
  - Exit `0`: `test result: ok. 33 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s` (doc-tests: `0 passed; 0 failed`).
- `cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-core --all-targets -- -D warnings`
  - Exit `0` (only pre-existing workspace manifest warning: unused workspace dependency `bytes`).
- `cargo test --manifest-path desktop-app/src-tauri/Cargo.toml -- --nocapture`
  - Exit `0`:
    - `unittests src\lib.rs`: `13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s`
    - `unittests src\main.rs`: `0 passed; 0 failed; 0 ignored`
    - `tests\security_ux.rs`: `6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s`
    - `doc-tests modorid_tauri`: `0 passed; 0 failed`
- `cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings`
  - Exit `0` (zero warnings).
- `cargo clippy --manifest-path desktop-app/Cargo.toml --workspace --all-targets -- -D warnings`
  - Exit `0` (only pre-existing workspace manifest warning: unused workspace dependency `bytes`).

## Suggested Commit Messages
1. `feat(phase-4): add biometric gate and opt-in clipboard policy to modorid-core`
   - `desktop-app/crates/modorid-core/src/biometric.rs`
   - `desktop-app/crates/modorid-core/src/clipboard.rs`
   - `desktop-app/crates/modorid-core/src/lib.rs`
2. `feat(phase-4): wire modorid-logging, biometric gate, and security toggles into modorid-tauri`
   - `desktop-app/src-tauri/Cargo.toml`
   - `desktop-app/src-tauri/Cargo.lock`
   - `desktop-app/src-tauri/src/lib.rs`
3. `test(phase-4): add security UX integration tests for biometric, clipboard, and log export`
   - `desktop-app/src-tauri/tests/security_ux.rs`

## Deferred
- Pre-existing unused workspace dependency warning for `bytes` in `desktop-app/Cargo.toml` (out of scope for Plan 4.4).
- Native WinRT `UserConsentVerifier` and macOS `LocalAuthentication` feature-gated bindings remain fail-closed `Unavailable` contracts until native OS adapter phase.
