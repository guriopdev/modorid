# Level 4 Verification Checklist — Biometrics, Dark Screen, Clipboard & Sanitized Logs

> **Status:** Host-side automated checks passed; **real physical `BiometricPrompt` / Windows Hello / Touch ID prompts, OLED/LCD Dark Screen panel power-off & power-button restore, physical-unlock abort on hardware, cross-device clipboard sync, `./gradlew lint` on JDK 17/21, and native Tauri v2 WebView2 runtime launch remain pending**.
> **Rule:** Never mark a `[ ]` checkbox `[x]` without captured empirical evidence from the target hardware, OS biometric prompt, browser/WebView2 runtime, or JDK 17/21 Gradle toolchain.
> **Related Docs:** [docs/LEVEL1_CHECKLIST.md](LEVEL1_CHECKLIST.md) · [docs/LEVEL2_CHECKLIST.md](LEVEL2_CHECKLIST.md) · [docs/LEVEL3_CHECKLIST.md](LEVEL3_CHECKLIST.md) · [docs/THREAT_MODEL.md](THREAT_MODEL.md)

---

## 1. Automated Host-Verified Checks

Host toolchain recorded on this machine:
- `rustc` / `cargo` `1.100.1` (`stable-x86_64-pc-windows-gnu`, `clippy` + `rustfmt`, linked via MSYS2 UCRT64 `gcc`) at `$env:USERPROFILE\.cargo\bin`
- `flatc` `25.12.19` (WinGet `Google.FlatBuffers`) and Python `3.14.2` (`C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe`)
- `node` `v24.18.0` (`node --check` + headless behavioral DOM smoke test)
- JDK `26.0.1` (`java`), Android SDK `platforms/android-34/android.jar`, `build-tools/36.0.0/d8.bat`
- Physical Android device, native OS biometric hardware prompt, and JDK 17/21 Gradle wrapper: **not attached / not provisioned**

Phase 4 commits prior to Plan 4.5:
- `5116174` — `mirror-helper/` `DarkScreenController`, `PhysicalUnlockGuard`, and display hooks
- `ad9fcad` — `modorid-logging` allowlist JSON schema, redaction, rotation, and export
- `f724a6b` — `android-app/` biometric gate, sanitized JSON logger, clipboard policy, and adapters
- `2aa4782` — `modorid-core` biometric gate & clipboard policy + fail-closed `modorid-tauri` integration

### Per-Session Biometric Gate (`REQ-11`, `CON-01`, `CON-03`, `T-01`)
- [x] **Rust `modorid-core::biometric` + `modorid-tauri` fail-closed gate & single-use grants (`2aa4782`)**
  - Verified in `cargo test --manifest-path desktop-app/Cargo.toml --workspace` (`modorid-core`: `33 passed; 0 failed; 0 ignored; finished in 0.05s`), including:
    - `biometric::tests::default_platform_verifier_fails_closed`
    - `biometric::tests::gate_defaults_to_required_and_blocks_all_non_auth_outcomes`
    - `biometric::tests::fifty_repeated_cancels_block_fifty_out_of_fifty`
    - `biometric::tests::single_use_grant_rejects_replay_and_sequence_does_not_cache`
    - `biometric::tests::disabling_requirement_allows_grant_without_invoking_verifier`
  - Verified in `cargo test --manifest-path desktop-app/src-tauri/Cargo.toml` (`tests/security_ux.rs`: `6 passed; 0 failed; 0 ignored; finished in 0.02s`), including:
    - `default_controller_fails_closed_without_native_biometric_verifier`
    - `biometric_cancel_error_timeout_lockout_block_start_and_connect_100_percent`
    - `approved_biometric_allows_single_session_then_reprompts_next_session`
- [x] **Android `BiometricSessionGate` pure-core checks (`f724a6b`, re-run on desktop JVM)**
  - Command:
    ```powershell
    java -cp "android-app/build/classes-core;android-app/build/classes-test" dev.modorid.app.SecurityUxTest
    ```
  - Result: exit `0`; `SECURITY_UX_TEST PASSED checks=201` (covers biometric cancel/error/timeout/lockout/replay blocking, sanitized JSON logger, and opt-in clipboard policy).

### Dark Screen Mode & Physical-Unlock Abort (`REQ-12`, `T-01`, `T-07`)
- [x] **`mirror-helper/` `DarkScreenController`, `PhysicalUnlockGuard`, `SurfaceControlDisplayController` & `MirrorSession` integration (`5116174`)**
  - Command:
    ```powershell
    java -cp "mirror-helper/build/classes/wire;mirror-helper/build/classes/main;mirror-helper/build/classes/android;.tools/flatbuffers-java/flatbuffers-java.jar;mirror-helper/build/classes/test" dev.modorid.helper.DarkScreenAndUnlockTest
    ```
  - Result: exit `0`; `PASS: DarkScreenAndUnlockTest (11 checks passed)` (including fault-tolerant restore error handling).
  - Pre-existing compiled artifacts confirmed on disk (compiled with `javac --release 17 -Xlint:all -Werror` vs `android-34/android.jar` and packaged via `d8.bat --min-api 26` in Plan 4.1 `5116174`; no Java files modified in Plan 4.5):
    - `mirror-helper/build/mirror-helper-jvm.jar` (`107017` bytes)
    - `mirror-helper/build/mirror-helper.jar` (`91848` bytes)
    - `android-app/build/android-app-jvm.jar` (`109292` bytes)
    - `android-app/build/android-app.jar` (`51860` bytes)
- [x] **Desktop `abort_on_physical_unlock` toggle verified in `modorid-tauri` (`2aa4782`)**
  - `tests/security_ux.rs::physical_unlock_abort_respects_toggle` passed (`6 passed; 0 failed`).

### Sanitized Rotating JSON Logs & Secret-Grep Audit (`REQ-13`, `NFR-09`, `T-08`)
- [x] **Rust `modorid-logging` allowlist schema, redaction, rotation, age pruning & pre-export scrubber (`ad9fcad`)**
  - Verified in `cargo test --manifest-path desktop-app/Cargo.toml --workspace` (`modorid-logging` `tests/log_sanitization.rs`: `7 passed; 0 failed; 0 ignored; finished in 0.04s`):
    - `utc_rfc3339_formatting_handles_epoch_and_leap_years`
    - `redact_sensitive_text_scrubs_all_denylisted_secret_classes`
    - `file_stem_rejects_path_traversal`
    - `tracing_subscriber_drops_denylisted_fields_end_to_end`
    - `export_re_scrubs_poisoned_lines_and_drops_unknown_fields`
    - `age_pruning_removes_expired_rotated_files`
    - `rotating_writer_caps_size_and_file_count`
  - End-to-end poisoned-disk-file re-scrub verified in `modorid-tauri` `tests/security_ux.rs::export_sanitized_logs_scrubs_poisoned_disk_file_and_returns_valid_bundle_json` (`passed`).
- [x] **UI asset secret-grep & Demo JSONL export allowlist audit**
  - Command:
    ```powershell
    $secretHits = Select-String -Path desktop-app/src-tauri/ui/index.html,desktop-app/src-tauri/ui/styles.css,desktop-app/src-tauri/ui/app.js -Pattern "ya29\.|BEGIN [A-Z ]*PRIVATE KEY|SUPER_SECRET_CLIPBOARD|hunter2|sk_live_"
    if ($secretHits) { throw "Unexpected secret literal in UI assets!" }
    Write-Host "UI SECRET GREP CLEAN (0 hits)"
    ```
  - Result: exit `0`; `UI SECRET GREP CLEAN (0 hits)`.
  - Headless Node Demo JSONL export check verified `12` allowlisted records (`ts`, `level`, `component`, `event`, `protocol_version`, `session_tag`, `error_code` only) with zero OAuth tokens, PEM private keys, emails, IPv4 literals, MACs, or clipboard text markers.

### Opt-In Text-Only Clipboard Sync (`REQ-13`, `T-08`)
- [x] **Disabled-by-default UTF-8 text-only policy (`<= 64 KiB`, zero logging) in Rust & Android**
  - `modorid-core::clipboard` (`6` unit tests in workspace run, all passed): `policy_defaults_to_disabled`, `rejects_non_text_mime_and_accepts_case_insensitive_text_plain`, `rejects_oversized_and_empty_payloads`, `outgoing_strips_unsafe_controls_and_rejects_empty_after_strip`, `incoming_rejects_nul_binary_controls_and_invalid_utf8`, `debug_and_error_output_never_leak_clipboard_content`.
  - `modorid-tauri` `tests/security_ux.rs::clipboard_sync_defaults_off_and_never_leaks_text_into_logs_or_errors` (`passed`).
  - `android-app/` `ClipboardSyncPolicy` + `AndroidClipboardBridge` covered inside `dev.modorid.app.SecurityUxTest` (`201` checks passed).

### Strict-CSP Security & Privacy Desktop UI (`desktop-app/src-tauri/ui/`)
- [x] **Syntax, strict CSP parity, element ID check & headless behavioral smoke tests (`index.html`, `styles.css`, `app.js`)**
  - `node --check desktop-app/src-tauri/ui/app.js`: exit `0`.
  - Python strict CSP & security audit against `desktop-app/src-tauri/tauri.conf.json` (`default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'`): exit `0`; `UI STRICT CSP & SECURITY AUDIT PASSED` (zero inline `<script>`, zero inline `<style>`, zero `style=`, zero `on*=`, zero `innerHTML`/`outerHTML`/`document.write`/`eval`/`new Function`, zero external `http(s)://` URLs).
  - Required Level 4 DOM ID check (`toggle-biometric`, `toggle-dark-screen`, `toggle-abort-unlock`, `toggle-clipboard-sync`, `export-logs-btn`, `biometric-dialog`, `logs-dialog`, `bio-approve-btn`, `bio-cancel-btn`, `logs-preview-text`, `logs-download-link`): exit `0`; `UI ELEMENT ID CHECK PASSED`.
  - Headless Node DOM-stub behavioral smoke test: exit `0`; `DEMO + TAURI UI BEHAVIORAL SMOKE TESTS PASSED (12 demo JSONL records, all IPC paths verified)` — verified fail-closed defaults (biometric ON, clipboard OFF), Demo biometric cancel button & Escape blocking startup 100%, Demo approve connecting & activating Dark Screen (`Panel Off`), Power Button restoring immediately (`Restored`), Physical Unlock continuing when OFF & aborting/resetting biometric pill when ON, JSONL Blob creation + revocation on dialog close, and Tauri IPC (`get_security_settings`, `update_security_settings` revert-on-error, `biometric_blocked` pill update, `export_sanitized_logs` stats & revoke).

### Full Cross-Repo Regression Sweep (`NFR-10` Rust side + FlatBuffers + JVM)
- [x] **`cargo test --manifest-path desktop-app/Cargo.toml --workspace`**
  - Result: exit `0`; **116 passed; 0 failed; 0 ignored**:
    - `modorid-core`: `33 passed` (`0.05s`)
    - `modorid-desktop` (`tests/quic_smoke_e2e.rs`): `3 passed` (`0.14s`)
    - `modorid-desktop` (`tests/smoke_e2e.rs`): `4 passed` (`0.18s`)
    - `modorid-discovery` (unit): `17 passed` (`0.11s`)
    - `modorid-discovery` (`tests/discovery_flow.rs`): `2 passed` (`0.18s`)
    - `modorid-logging` (`tests/log_sanitization.rs`): `7 passed` (`0.04s`)
    - `modorid-protocol` (unit): `11 passed` (`0.00s`)
    - `modorid-transport` (unit): `26 passed` (`0.03s`)
    - `modorid-transport` (`tests/loopback.rs`): `4 passed` (`0.00s`)
    - `modorid-transport` (`tests/quic_resilience.rs`): `3 passed` (`7.53s`)
    - `modorid-transport` (`tests/quic_security.rs`): `6 passed` (`0.14s`)
- [x] **`cargo clippy --manifest-path desktop-app/Cargo.toml --workspace --all-targets -- -D warnings`**
  - Result: exit `0` (`0.45s`; only pre-existing workspace manifest unused dependency warning for `bytes` in `desktop-app/Cargo.toml`).
- [x] **`cargo test --manifest-path desktop-app/src-tauri/Cargo.toml` & `cargo clippy --all-targets -- -D warnings`**
  - `cargo test`: exit `0`; **19 passed; 0 failed; 0 ignored** (`src/lib.rs`: `13 passed`, `0.01s`; `tests/security_ux.rs`: `6 passed`, `0.02s`).
  - `cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings`: exit `0` (`0.47s`, zero warnings).
- [x] **7 JVM test suites on desktop JDK `26.0.1`** (**596 checks passed**)
  - `mirror-helper` `DarkScreenAndUnlockTest`: `PASS: DarkScreenAndUnlockTest (11 checks passed)`
  - `mirror-helper` `SecurityTransportTest`: `PASS: SecurityTransportTest (9 checks passed; heartbeat timeout teardown=2012 ms)`
  - `mirror-helper` `MirrorSessionTest` (with `android-34/android.jar` on `-cp`): `PASS: MirrorSessionTest (11 checks passed)`
  - `mirror-helper` `CoreLogicTest`: `PASS: CoreLogicTest (108 checks passed)`
  - `android-app` `SecurityUxTest`: `SECURITY_UX_TEST PASSED checks=201`
  - `android-app` `CoordinatorTest` (with `android-app/build/classes-android` and `android-34/android.jar` on `-cp`): `COORDINATOR_TEST PASSED checks=87`
  - `android-app` `CoreAppLogicTest`: `GOLDEN_BLE_VECTOR bucket=5887194 token=0f0871d250da260d` / `CORE_APP_LOGIC_TEST PASSED checks=169`
- [x] **FlatBuffers schema regression (`protocol-spec/verify_schemas.py`)**
  - Result: exit `0`; `flatc version 25.12.19`; all 3 schemas zero-warning; all 5 `InputEventType` variants `48 B (< 64 B)`; `VideoFrame` (`88 B`), `Handshake` (`208 B`), `Heartbeat` (`72 B`) round-trips passed; 17 total definitions / 38 fields inspected, zero PII/credential fields; `ALL CHECKS PASSED`.

---

## 2. Pending Hardware, Native OS & Gradle/JDK 17–21 Checks (Must Remain `[ ]` Until Executed)

> All checks below require **physical Android hardware**, **native OS biometric prompt APIs**, **JDK 17/21 + Gradle wrapper**, or a **live Tauri v2 WebView2 / browser runtime**. Do not mark any checkbox `[x]` until real evidence is captured.

- [ ] **Real `BiometricPrompt` + `AndroidKeyStore` auth-per-use on physical handset (`REQ-11`, `CON-03`, `T-01`)**
  - Confirm hardware fingerprint/face prompt cancel blocks session startup 100%, and confirm the auth-per-use `CryptoObject` rejects operations when unauthenticated.
- [ ] **Real Windows Hello / Touch ID native backend adapters (`REQ-11`)**
  - Replace the fail-closed `Unavailable` contracts in `modorid-core::biometric` with optional feature-gated WinRT `UserConsentVerifier` (Windows) and `LocalAuthentication` (macOS) bindings and confirm cancel/error/timeout blocks session startup 100%.
- [ ] **Real physical OLED/LCD Dark Screen Mode & power-button restore (`REQ-12`, `T-07`)**
  - Verify `SurfaceControl.setDisplayPowerMode(POWER_MODE_OFF)` turns the physical panel completely off via Shizuku/ADB across target Android versions (including API 34 QPR1+ `DisplayControl.getPhysicalDisplayToken`) and restores instantaneously on window close, cable pull, or hardware power-button press.
- [ ] **Real physical-unlock abort test (`REQ-12`, `T-01`)**
  - Unlock the handset physically mid-session and confirm `DisconnectReason.PHYSICAL_UNLOCK` + ephemeral key wipe + display restore complete within `<= 3 s` when **Abort on Physical Unlock** is enabled, and streaming continues uninterrupted when disabled.
- [ ] **Real cross-device opt-in text clipboard sync (`REQ-13`, `T-08`)**
  - Verify end-to-end encrypted clipboard transfer between Android `ClipboardManager` and the desktop OS clipboard (disabled by default, images/rich text ignored, `<= 64 KiB` UTF-8 limit enforced, zero clipboard text present in exported logs).
- [ ] **Gradle wrapper + `./gradlew test lint` on JDK 17 or JDK 21 (`NFR-10`)**
  - Host machine runs JDK `26.0.1`, which is incompatible with AGP `8.13.2`; keep unchecked until a Gradle wrapper and JDK 17 or JDK 21 toolchain are provisioned (e.g., Phase 5 CI workflow).
- [ ] **Native Tauri v2 WebView2 runtime launch (`--features tauri-app`) & live browser visual check**
  - Open `desktop-app/src-tauri/ui/index.html` in a real browser and inside Tauri v2 WebView2 to verify responsive layout, `<dialog>` modal styling/backdrop, `.jsonl` Blob download behavior, and zero DevTools CSP errors (no headless/live browser screenshot tool was available in this session).
