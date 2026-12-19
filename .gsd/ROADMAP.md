---
milestone: Modorid v1.0 Beta
version: 0.0.0
updated: 2026-12-19
---

# Roadmap

> **Current Phase:** 5 - CI/CD, Signing & Public Beta Deployment
> **Status:** Phase 5 plans 5.1 through 5.3 executed; Plan 5.4 has documented local results with release gates still open.
> **Source Blueprint:** [android-mirroring-blueprint.md](../android-mirroring-blueprint.md)
> **Git Workflow:** Every phase executes on its own feature branch off `main` and merges into `main` only after every Level Check passes.

## Must-Haves (from SPEC)

- [x] FlatBuffers wire protocol locked (`Handshake`, `VideoFrame`, `InputEvent` < 64 B, `Heartbeat`) with zero PII/password fields
- [x] Security threat model (`docs/THREAT_MODEL.md`) and chipset matrix (`docs/CHIPSET_MATRIX.md`) documented
- [ ] Working zero-root 1080p @ 60 fps USB/LAN mirroring MVP with low-latency GPU decode and input injection
- [ ] 100% encrypted split-lane QUIC/TLS 1.3 transport with pinned keys, 2 s heartbeat, and key wiping
- [ ] BLE rotating-hash discovery + channel-matched Wi-Fi Direct (STA+P2P) with automatic LAN fallback
- [ ] Biometric session gate, dark physical screen mode, sanitized rotating JSON logs, and opt-in text clipboard sync
- [ ] Automated CI/CD builds, signing via GitHub Secrets, `SHA-256` checksums, and first-run `README.md` onboarding

---

## Phases

### Phase 0: Protocol Spec & Design Docs (Blueprint Level 0)
**Status:** ✅ Complete (Verified 11/11 must-haves)
**Branch:** `feat/level-0-protocol-spec` (tag: `v0.0.1-level0`)
**Objective:** Scaffold the monorepo layout + secret-safe `.gitignore`, lock down the binary FlatBuffers wire schemas in `protocol-spec/`, verify `InputEvent` < 64 bytes with zero password/email fields, and author `docs/THREAT_MODEL.md`, `docs/CHIPSET_MATRIX.md`, and `docs/BLUEPRINT.md`.
**Requirements:** REQ-01, REQ-02, REQ-03, REQ-04, NFR-01, CON-01, CON-02, CON-05

**Level 0 Check (Must-Haves):**
- [x] All `.fbs` schemas compile cleanly with zero warnings (`flatc 25.12.19`).
- [x] `InputEvent` serializes to strictly under 64 bytes per event.
- [x] No raw password/email fields exist anywhere in the schemas.
- [x] `docs/THREAT_MODEL.md` covers stolen-device, MITM, and BLE tracking threats.
- [x] `docs/CHIPSET_MATRIX.md` has columns: `Device`, `SoC / Wi-Fi Chip`, `Android Ver`, `STA+P2P Works?`, `MediaCodec Latency`.

**Plans:**
- [x] Plan 0.1 (`1-PLAN.md`, wave 1, 2 tasks): Prepare `feat/level-0-protocol-spec` off `main`, scaffold monorepo dirs, add secret-safe `.gitignore`, and mirror blueprint to `docs/BLUEPRINT.md` (`edd614d`, `806193a`)
- [x] Plan 0.2 (`2-PLAN.md`, wave 2, 3 tasks): Install/locate `flatc`, author `protocol-spec/{video,input,control}.fbs`, and run real FlatBuffers `<64B` size, round-trip, and zero-PII verification (`1100e23`)
- [x] Plan 0.3 (`3-PLAN.md`, wave 2, 2 tasks): Author `docs/THREAT_MODEL.md` and 5-column `docs/CHIPSET_MATRIX.md` template with Untested placeholder rows (`b692262`)

---

### Phase 1: Core Mirroring MVP — USB / Local LAN (Blueprint Level 1)
**Status:** ✅ Code Complete & Verified (11/11 automated; ⏳ Hardware gates in `docs/LEVEL1_CHECKLIST.md`)
**Branch:** `feat/level-1-core-mvp` (tag: `v0.1.0-level1-code`)
**Objective:** Build `mirror-helper/` (Shizuku + ADB fallback, `SurfaceControl` virtual display → hardware `MediaCodec` H.264 CBR/zero-B-frame/low-latency, `InputManager` injection) and `desktop-app/` (Tauri + Rust, `ffmpeg-next`, `wgpu`, 1-frame GPU decode queue, mouse/drag/scroll/keyboard capture).
**Depends on:** Phase 0
**Requirements:** REQ-05, REQ-06, NFR-02, NFR-03

**Level 1 Check (Must-Haves):**
- [ ] Sustained 1080p @ 60 fps runs for 10+ minutes without crashes or memory leaks. *(synthetic 6,000-frame queue soak verified; physical handset soak pending)*
- [ ] Glass-to-glass latency < 50 ms over USB and < 80 ms over 5 GHz LAN. *(pending physical handset)*
- [ ] Clicks, scrolling, typing, and drag gestures register accurately at every screen edge. *(unit/math verified; physical Pointer Location check pending)*
- [ ] Phone disconnects cleanly when the desktop window closes. *(loopback clean disconnect verified; physical check pending)*

**Plans:**
- [x] Plan 1.1 (`1-PLAN.md`, wave 1, 3 tasks): Wire framing spec, `.gitignore`, `desktop-app/` workspace, `modorid-protocol` (`a0c9eb2`)
- [x] Plan 1.2 (`2-PLAN.md`, wave 1, 3 tasks): `mirror-helper/` Gradle + core Java (`09c0dcd`)
- [x] Plan 1.3 (`3-PLAN.md`, wave 2, 3 tasks): `modorid-core` + `naga` NV12 shader (`a1ef16d`)
- [x] Plan 1.4 (`4-PLAN.md`, wave 2, 3 tasks): `modorid-transport` + loopback TCP + `adb forward` (`fbae034`)
- [x] Plan 1.5 (`5-PLAN.md`, wave 2, 2 tasks): `mirror-helper/` `WireFraming` & `ProtocolCodec` (`4bcb05c`)
- [x] Plan 1.6 (`6-PLAN.md`, wave 3, 3 tasks): `mirror-helper/` Android capture/encoder/injector/Shizuku + DEX (`04bf26d`)
- [x] Plan 1.7 (`7-PLAN.md`, wave 3, 3 tasks): `modorid-desktop` CLI + soak test + `docs/LEVEL1_CHECKLIST.md` (`610701e`)
- [x] Plan 1.8 (`8-PLAN.md`, wave 3, 2 tasks): `desktop-app/src-tauri/` strict-CSP Tauri v2 shell (`a25a877`)

---

### Phase 2: Encrypted Split-Lane Transport — QUIC / TLS 1.3 (Blueprint Level 2)
**Status:** ✅ Code Complete & Verified (12/12 automated; ⏳ HW Wireshark/cable-pull checks in `docs/LEVEL2_CHECKLIST.md`)
**Branch:** `feat/level-2-quic-transport` (tag: `v0.2.0-level2-code`)
**Objective:** Replace raw transport with encrypted split-lane QUIC (`quinn` + `rustls` TLS 1.3): Lane A unreliable datagrams for video (stale-frame drop + IDR keyframe request on loss), Lane B reliable low-latency stream for input + 2 s heartbeat, pinned public-key verification, and ephemeral key wiping on teardown.
**Depends on:** Phase 1
**Requirements:** REQ-07, REQ-08, NFR-04, NFR-05, NFR-06, CON-03, CON-04

**Level 2 Check (Must-Haves):**
- [ ] Wireshark capture shows 100% encrypted traffic (no readable headers or video frames). *(loopback UDP proxy byte inspection verified; external Wireshark check open)*
- [ ] Simulated 5% packet loss degrades video briefly without freezing mouse/keyboard input. *(loopback UDP 5%-loss proxy test verified; physical handset check open)*
- [ ] Connecting an untrusted device/key is immediately rejected. *(automated mutual Ed25519 pinning rejection verified)*
- [ ] Pulling the network cable triggers clean disconnect + key wipe within <= 3 seconds. *(loopback cutoff proxy + `zeroize` verified; physical cable-pull check open)*

**Plans:**
- [x] Plan 2.1 (`1-PLAN.md`, wave 1, 3 tasks): `ring` TLS 1.3-only backend, Ed25519 pinning, X25519+HKDF zeroized secrets, `KeyVault` (`095daf0`)
- [x] Plan 2.2 (`2-PLAN.md`, wave 1, 3 tasks): `mirror-helper/` TLS/QUIC contracts, JCA pinning, key zeroing, heartbeat watchdog (`6901926`)
- [x] Plan 2.3 (`3-PLAN.md`, wave 2, 3 tasks): Lane A datagrams + IDR recovery, Lane B replay-safe watchdog, `QuicServer`/`QuicSession` (`0437d99`)
- [x] Plan 2.4 (`4-PLAN.md`, wave 3, 3 tasks): UDP proxy, zero-plaintext, pinning, 5%-loss, replay & <=3s cutoff tests (`62358e1`)
- [x] Plan 2.5 (`5-PLAN.md`, wave 4, 3 tasks): `modorid-desktop` `--mode quic`/`--smoke-quic-loopback` + `docs/LEVEL2_CHECKLIST.md` (`9fc7534`)

---

### Phase 3: BLE Discovery & Channel-Matched Wi-Fi Direct (Blueprint Level 3)
**Status:** ✅ Code Complete & Verified (12/12 automated; ⏳ HW BLE/Wi-Fi Direct/chipset checks in `docs/LEVEL3_CHECKLIST.md`)
**Branch:** `feat/level-3-ble-wifidirect` (tag: `v0.3.0-level3-code`)
**Objective:** Remove manual IP entry via `android-app/` (Google Sign-In via Credential Manager OAuth 2.0 token only, rotating truncated-hash BLE beacon via `BluetoothLeAdvertiser`, channel-matched `WifiP2pManager` STA+P2P with automatic LAN fallback) and `desktop-app/` (`btleplug` scanner, Connect UI, link-local IPv6 peer connect).
**Depends on:** Phase 2
**Requirements:** REQ-09, REQ-10, NFR-07, NFR-08, CON-01, CON-02, CON-04

**Level 3 Check (Must-Haves):**
- [ ] Desktop detects paired phone over BLE within <= 3 seconds without manual IP entry. *(simulated scanner + HKDF rotating-hash interop verified; radio test open)*
- [ ] BLE sniffer shows rotating hash only — no static email, MAC, or device name leaked. *(payload builder privacy audit verified; RF sniffer check open)*
- [ ] Both devices retain home Wi-Fi internet access while mirroring over Wi-Fi Direct. *(channel-matched `WifiP2pManager` config verified; live STA+P2P open)*
- [ ] Disabling Wi-Fi Direct or enabling hotspot triggers automatic LAN fallback cleanly. *(state machine & `CON-04` QUIC fallback verified; live test open)*
- [ ] Verified on >= 2 different Wi-Fi chipsets (e.g., Qualcomm + MediaTek) and logged in `docs/CHIPSET_MATRIX.md`. *(pending physical devices)*

**Plans:**
- [x] Plan 3.1 (`1-PLAN.md`, wave 1, 3 tasks): `android-app/` Gradle + pure-Java HKDF BLE beacon, OAuth token-only, fallback, keystore (`8003d9a`)
- [x] Plan 3.2 (`2-PLAN.md`, wave 1, 3 tasks): `modorid-discovery` Rust crate + optional `btleplug-scanner` + IPv6 + fallback SM (`cae82f6`)
- [x] Plan 3.3 (`3-PLAN.md`, wave 2, 3 tasks): `android-app/` manifest, `AndroidKeyStore`, `CredentialManager`, BLE, Wi-Fi Direct, DEX (`9fd9116`)
- [x] Plan 3.4 (`4-PLAN.md`, wave 2, 3 tasks): `modorid-tauri` discovery integration + strict-CSP Connect UI (`222f587`)
- [x] Plan 3.5 (`5-PLAN.md`, wave 3, 2 tasks): Java↔Rust BLE interop, E2E flow, `docs/LEVEL3_CHECKLIST.md` (`20e3260`)

---

### Phase 4: Biometric Gate, Dark Screen Mode & Diagnostic Logs (Blueprint Level 4)
**Status:** ✅ Code Complete & Verified (18/18 automated; ⏳ HW/Gradle lint checks in `docs/LEVEL4_CHECKLIST.md`)
**Branch:** `feat/level-4-security-ux` (tag: `v0.4.0-level4-code`)
**Objective:** Add per-session `BiometricPrompt` (Keystore-backed) and/or Windows Hello / Touch ID gate, dark physical screen mode with instant restore, configurable abort on physical phone unlock, rotating sanitized JSON logs (`tracing` + Android file logger) with one-click Export Logs, and opt-in text-only clipboard sync.
**Depends on:** Phase 3
**Requirements:** REQ-11, REQ-12, REQ-13, NFR-09, NFR-10, CON-03

**Level 4 Check (Must-Haves):**
- [ ] Cancelling biometric prompt blocks session startup 100% of the time. *(fail-closed Rust + Android `BiometricSessionGate` verified; real `BiometricPrompt` / Windows Hello HW check open)*
- [ ] Dark screen mode turns physical panel off and reliably restores on window close or power button. *(`DarkScreenController` + `PhysicalUnlockGuard` verified; real OLED panel check open)*
- [ ] Exported diagnostic logs contain zero OAuth tokens, keys, IP-sensitive payloads, or clipboard text. *(allowlist `modorid-logging` + `SanitizedJsonLogger` + UI export audit verified)*
- [ ] `./gradlew lint` and `cargo clippy -- -D warnings` pass. *(`cargo clippy --workspace --all-targets -- -D warnings` & `javac -Xlint:all -Werror` verified; `./gradlew lint` on JDK 17/21 open)*

**Plans:**
- [x] Plan 4.1 (`1-PLAN.md`, wave 1, 3 tasks): `modorid-logging` allowlist JSON schema, redaction scrubber, rotating writer, `tracing` adapter, export (`ad9fcad`)
- [x] Plan 4.2 (`2-PLAN.md`, wave 1, 3 tasks): `mirror-helper/` `DarkScreenController`, `PhysicalUnlockGuard`, `SurfaceControlDisplayController`, DEX (`5116174`)
- [x] Plan 4.3 (`3-PLAN.md`, wave 1, 3 tasks): `android-app/` `BiometricSessionGate`, `SanitizedJsonLogger`, `ClipboardSyncPolicy`, adapters, DEX (`f724a6b`)
- [x] Plan 4.4 (`4-PLAN.md`, wave 2, 3 tasks): `modorid-core` biometric/clipboard + `modorid-tauri` fail-closed gating & `export_sanitized_logs` (`2aa4782`)
- [x] Plan 4.5 (`5-PLAN.md`, wave 3, 3 tasks): Strict-CSP Security & Privacy UI, cross-repo audit, `docs/LEVEL4_CHECKLIST.md` (`334f4bf`)

---

### Phase 5: CI/CD, Signing & Public Beta Deployment (Blueprint Level 5)
**Status:** In Progress (CI/docs authored; local and remote verification gates open)
**Branch:** `chore/level-5-release-pipeline` (tag: `v1.0.0-beta.1`)
**Objective:** Add `.github/workflows/ci.yml` for automated test, lint, Android APK, and Tauri desktop installer builds on `v*` tags, generate `SHA-256` checksums, configure GitHub Secrets signing documentation, and write end-to-end Shizuku / Wireless Debugging first-run onboarding in `README.md`.
**Depends on:** Phase 4
**Requirements:** REQ-14, REQ-15, NFR-11

**Plans:**
- [x] Plan 5.1 (`1-PLAN.md`): Release verifier CLI and offline unit tests; final suite 7/7 passed.
- [x] Plan 5.2 (`2-PLAN.md`): Release signing guide and end-to-end onboarding README.
- [x] Plan 5.3 (`3-PLAN.md`): Hardened CI/release workflow; linter and consistency checks pass. Upstream action SHA lookup remains blocked by DNS.
- [ ] Plan 5.4 (`4-PLAN.md`): Local verification and Level 5 checklist completed with open blockers documented; history scan, format checks, Android DEX, and remote release gates remain unverified.

**Level 5 Check (Must-Haves):**
- [ ] Tagging a release triggers GitHub Actions and outputs APK + desktop installers automatically.
- [ ] Fresh install on clean PC + factory-reset phone completes pairing using only `README.md`.
- [ ] `git status` and secret-scanning confirm zero keys/tokens committed in Git history.
- [ ] Every release artifact matches its published `SHA-256` checksum.

---

## Progress Summary

| Phase | Blueprint Level | Branch | Status | Plans | Complete |
|-------|-----------------|--------|--------|-------|----------|
| 0 | Level 0 — Protocol Spec & Docs | `feat/level-0-protocol-spec` | ✅ Verified | 3 | 3 |
| 1 | Level 1 — Core Mirroring MVP | `feat/level-1-core-mvp` | ✅ Code Verified (⏳ HW) | 8 | 8 |
| 2 | Level 2 — QUIC/TLS 1.3 Transport | `feat/level-2-quic-transport` | ✅ Code Verified (⏳ HW) | 5 | 5 |
| 3 | Level 3 — BLE & Wi-Fi Direct | `feat/level-3-ble-wifidirect` | ✅ Code Verified (⏳ HW) | 5 | 5 |
| 4 | Level 4 — Biometrics, Dark Screen & Logs | `feat/level-4-security-ux` | ✅ Code Verified (⏳ HW) | 5 | 5 |
| 5 | Level 5 - CI/CD, Signing & Beta Release | `chore/level-5-release-pipeline` | In progress | 4 | 3 |

---

## Timeline

| Phase | Started | Completed | Duration |
|-------|---------|-----------|----------|
| 0 | 2026-12-19 | 2026-12-19 | < 1 session |
| 1 | 2026-12-19 | 2026-12-19 (code) | < 1 session |
| 2 | 2026-12-19 | 2026-12-19 (code) | < 1 session |
| 3 | 2026-12-19 | 2026-12-19 (code) | < 1 session |
| 4 | 2026-12-19 | 2026-12-19 (code) | < 1 session |
| 5 | 2026-12-19 | - | In progress |
