# SPEC.md — Project Specification

> **Status**: `FINALIZED`
>
> Derived directly from [android-mirroring-blueprint.md](../android-mirroring-blueprint.md) with explicit default selections for open blueprint choices. Confirm or adjust defaults before executing Phase 1+.

## Vision

**Modorid** is a zero-root, low-latency, Continuity-style Android-to-desktop screen mirroring and control application (Windows primary target, cross-platform Rust/Tauri architecture). It pairs **BLE rotating-hash discovery**, **channel-matched Wi-Fi Direct (STA+P2P)**, **encrypted split-lane QUIC (TLS 1.3)**, and **hardware `MediaCodec` + GPU decoding** to stream and control Android devices securely over USB, local LAN, or direct Wi-Fi P2P.

## Goals

1. **Zero-Root Low-Latency Mirroring** — Capture via Shizuku/ADB shell (`mirror-helper/`) using `SurfaceControl` + hardware `MediaCodec` (H.264/HEVC, CBR, zero B-frames, low-latency) and decode on desktop GPU (`wgpu`) with a 1-frame queue (< 50 ms USB, < 80 ms 5 GHz LAN).
2. **Responsive Split-Lane Encrypted Transport** — Send video frames over unreliable QUIC datagrams and compact binary input/heartbeat packets (< 64 bytes) over a separate reliable QUIC stream (`quinn` + `rustls`, TLS 1.3) with pinned public keys, 2-second heartbeat timeout, and key zeroing on teardown.
3. **Zero-Config Proximity Pairing & Concurrency** — Discover paired devices in < 3 seconds via BLE rotating truncated hashes (`BluetoothLeAdvertiser` / `btleplug`), authenticate via Google OAuth 2.0 (Credential Manager, token only) + long-term Ed25519/X25519 key pairing, and connect over channel-matched Wi-Fi Direct (STA+P2P) with automatic LAN/USB fallback.
4. **Security-First Continuity UX** — Enforce per-session biometric gating (`BiometricPrompt` / Windows Hello / Touch ID), optional dark physical screen mode with immediate restoration on disconnect, physical-unlock abort toggle, rotating sanitized JSON logs with export, and opt-in text-only clipboard sync.
5. **Automated Signed Releases** — Build, test, lint, checksum (`SHA-256`), and publish repeatable APK and desktop installers via GitHub Actions on `v*` tags, with end-to-end onboarding documentation.

## Non-Goals (Out of Scope)

- Rooting Android devices or modifying system partitions.
- Prompting for, transmitting, or storing Google account passwords or device PINs/passcodes.
- Plaintext fallback transport on LAN or Wi-Fi Direct (every packet must travel inside encrypted QUIC/TLS 1.3).
- Broadcasting raw email addresses, static device names, or static MAC addresses over BLE.
- Logging OAuth tokens, private keys, session secrets, IP-sensitive payloads, raw clipboard text, or screen frames.
- Rich-media/image clipboard sync in v1 (text-only opt-in).
- Google Play Store distribution for v1 (direct APK via GitHub Releases / F-Droid first due to Shizuku/ADB restrictions).

## Constraints

- **Security Rules (Non-Negotiable):**
  - Never prompt for or store Google passwords or phone PIN/passcode.
  - Pin device public keys during initial pairing; reject unknown peers immediately.
  - Hardware-backed key storage (`AndroidKeyStore` TEE/StrongBox on Android; OS Credential Vault on desktop).
  - Zero plaintext fallback on LAN or Wi-Fi Direct.
  - Sanitize all structured logs.
- **Git Branching Workflow:**
  - Every new feature/level is built on a dedicated branch off `main` (e.g., `feat/level-0-protocol-spec`).
  - Merge back into `main` only after empirical verification passes.
  - Commit format: Conventional Commits (`<type>(<scope>): <short description>`).
- **Primary Architecture Defaults** (resolutions of blueprint A/B choices):
  - **Wire Schema Format:** FlatBuffers (`.fbs`) — matches `protocol-spec/{video,input,control}.fbs`.
  - **Encrypted Transport:** `quinn` + `rustls` (TLS 1.3) with pinned public-key verification (over `snow` Noise XX).
  - **Desktop Renderer:** `wgpu` inside Tauri + Rust (over SDL2).
  - **Primary Desktop Target:** Windows first (DXVA2/D3D12, `.msi`/`.exe`), keeping code portable for macOS/Linux.
- **Target Monorepo Layout:** `.github/workflows/ci.yml`, `docs/`, `protocol-spec/`, `android-app/`, `mirror-helper/`, `desktop-app/`, `.gitignore`, `README.md`.
- **Execution Gate:** Levels 0–5 must execute sequentially; do not begin the next level until every Level Check item passes.

## Success Criteria

- [ ] **Level 0:** FlatBuffers schemas compile cleanly with zero warnings, `InputEvent` < 64 bytes, zero password/email fields, `docs/THREAT_MODEL.md` and `docs/CHIPSET_MATRIX.md` complete.
- [ ] **Level 1:** Sustained 1080p @ 60 fps for 10+ min without crashes/leaks; < 50 ms USB / < 80 ms 5 GHz LAN glass-to-glass latency; accurate edge-to-edge input; clean disconnect on window close.
- [ ] **Level 2:** 100% encrypted traffic in Wireshark; 5% packet loss degrades video briefly without freezing input; untrusted keys rejected immediately; cable pull triggers clean disconnect + key wipe in <= 3 s.
- [ ] **Level 3:** BLE discovery in <= 3 s without manual IP; rotating hash only (no PII/MAC/name); simultaneous internet + Wi-Fi Direct; automatic LAN fallback; verified on >= 2 Wi-Fi chipsets logged in `docs/CHIPSET_MATRIX.md`.
- [ ] **Level 4:** Cancelled biometric blocks startup 100%; dark screen reliably turns off/restores; exported JSON logs free of secrets/clipboard text; `./gradlew lint` and `cargo clippy -- -D warnings` pass.
- [ ] **Level 5:** Tagged release builds APK + desktop installers automatically with matching `SHA-256` checksums; fresh install pairs end-to-end using only `README.md`; zero secrets in Git history.

## User Stories

### As a Windows + Android user
- I want to pair once with Google Sign-In (OAuth 2.0) and device public keys so that subsequent connections happen automatically over BLE + Wi-Fi Direct without typing IP addresses.
- I want to control my mirrored Android screen with mouse clicks, drags, scrolling, and keyboard input without video packet drops freezing my input.
- I want my physical phone screen to optionally go dark while mirroring and turn back on instantly when I disconnect or press power.
- I want every session gated by biometrics so nobody can mirror my phone silently.

### As a developer / beta tester
- I want structured, sanitized diagnostic JSON logs with one-click export so I can debug connectivity issues without leaking secrets.
- I want clear setup docs for Shizuku / Wireless Debugging and automated release builds with `SHA-256` checksums.

## Technical Requirements

| Requirement | Priority | Notes |
|-------------|----------|-------|
| FlatBuffers schemas (`Handshake`, `VideoFrame`, `InputEvent`, `Heartbeat`) | Must-have | `protocol-spec/*.fbs`; `InputEvent` < 64 B |
| Hardware H.264/HEVC capture & input injection via Shizuku/ADB | Must-have | `mirror-helper/`; CBR, zero B-frames, low-latency |
| Tauri + Rust desktop client with GPU decoding (`ffmpeg-next`, `wgpu`) | Must-have | `desktop-app/`; 1-frame decode queue |
| Split-lane QUIC + TLS 1.3 (`quinn`, `rustls`) | Must-have | Unreliable datagrams (video) + reliable stream (input/heartbeat) |
| BLE rotating-hash discovery & channel-matched Wi-Fi Direct | Must-have | `BluetoothLeAdvertiser`, `WifiP2pManager`, `btleplug`, LAN fallback |
| Biometric session gate & dark screen mode | Must-have | `BiometricPrompt`, Windows Hello / Touch ID, unlock abort toggle |
| Rotating sanitized JSON logs + export | Should-have | `tracing` (Rust), file logger (Android) |
| Opt-in text-only clipboard sync | Should-have | Level 4 |
| GitHub Actions CI/CD, signing & SHA-256 checksums | Must-have | Level 5 |

---

*Last updated: 2026-12-19*
