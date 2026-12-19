---
milestone: Modorid v1.0 Beta
updated: 2026-12-19
---

# Requirements

## Overview

Requirements derived from [SPEC.md](SPEC.md) and [android-mirroring-blueprint.md](../android-mirroring-blueprint.md) for traceability and coverage across Levels 0–5 (Phases 0–5).

---

## Functional Requirements

| ID | Requirement | Source | Phase | Status |
|----|-------------|--------|-------|--------|
| REQ-01 | Monorepo layout scaffolded (`.github/workflows/`, `docs/`, `protocol-spec/`, `android-app/`, `mirror-helper/`, `desktop-app/`, `.gitignore` excluding secrets/build artifacts) | Blueprint §3–4 | 0 | Complete |
| REQ-02 | FlatBuffers schemas (`Handshake`, `VideoFrame`, `InputEvent`, `Heartbeat`) in `protocol-spec/{video,input,control}.fbs` compile cleanly with zero warnings | Blueprint Level 0 | 0 | Complete |
| REQ-03 | `docs/THREAT_MODEL.md` documents assumptions, key rotation, stolen-device, MITM, and BLE tracking mitigations | Blueprint Level 0 | 0 | Complete |
| REQ-04 | `docs/CHIPSET_MATRIX.md` template created with `Device`, `SoC / Wi-Fi Chip`, `Android Ver`, `STA+P2P Works?`, `MediaCodec Latency` columns | Blueprint Level 0 | 0 | Complete |
| REQ-05 | `mirror-helper/` integrates Shizuku API (with ADB dev fallback), captures screen via `SurfaceControl` into hardware `MediaCodec` (H.264, CBR, zero B-frames, low-latency), and injects touch/key events via `InputManager` | Blueprint Level 1 | 1 | Complete (Code; ⏳ HW) |
| REQ-06 | `desktop-app/` scaffolds Tauri + Rust receiver (`ffmpeg-next`, `wgpu`), decodes H.264 on GPU with a 1-frame queue, and sends mouse/drag/scroll/keyboard events | Blueprint Level 1 | 1 | Complete (Code; ⏳ HW/FFmpeg) |
| REQ-07 | Shared transport core uses `quinn` + `rustls` (TLS 1.3): Lane A unreliable QUIC datagrams for video (drop stale + IDR request on loss), Lane B reliable stream for input + heartbeat | Blueprint Level 2 | 2 | Complete (Code; ⏳ HW) |
| REQ-08 | Pinned Ed25519/X25519 public-key verification rejects untrusted peers immediately; 2-second heartbeat timeout triggers clean disconnect and ephemeral key zeroing | Blueprint Level 2 | 2 | Complete (Code; ⏳ HW) |
| REQ-09 | `android-app/` implements Google Sign-In via Credential Manager (OAuth 2.0 token only), BLE rotating truncated-hash beacon (`BluetoothLeAdvertiser`), channel-matched Wi-Fi Direct (`WifiP2pManager` + `setGroupOperatingFrequency`), and automatic LAN fallback | Blueprint Level 3 | 3 | Complete (Code; ⏳ HW) |
| REQ-10 | `desktop-app/` scans BLE via `btleplug`, matches paired hash, shows Connect button, and connects over link-local IPv6 Wi-Fi Direct | Blueprint Level 3 | 3 | Complete (Code; ⏳ HW) |
| REQ-11 | Per-session biometric gate (`BiometricPrompt` Keystore-backed and/or Windows Hello / Touch ID); cancelling blocks startup 100% | Blueprint Level 4 | 4 | Complete (Code; ⏳ HW) |
| REQ-12 | Dark Screen Mode turns physical display off during streaming and restores immediately on disconnect/power button; configurable abort on physical phone unlock | Blueprint Level 4 | 4 | Complete (Code; ⏳ HW) |
| REQ-13 | Rotating structured JSON logs (`tracing` + Android file logger) with one-click Export Logs button, plus opt-in text-only clipboard sync | Blueprint Level 4 | 4 | Complete (Code; ⏳ HW) |
| REQ-14 | `.github/workflows/ci.yml` runs tests, lint, Android APK build, and Tauri desktop installer builds on `v*` tags with `SHA-256` checksums and GitHub Secrets signing | Blueprint Level 5 | 5 | Pending |
| REQ-15 | First-run onboarding guide in `README.md` covers Shizuku / Wireless Debugging setup end-to-end | Blueprint Level 5 | 5 | Pending |

---

## Non-Functional Requirements

| ID | Requirement | Category | Phase | Status |
|----|-------------|----------|-------|--------|
| NFR-01 | `InputEvent` serializes to strictly < 64 bytes per event | Wire Efficiency | 0 | Complete |
| NFR-02 | Sustained 1080p @ 60 fps for 10+ minutes without crashes or memory leaks | Stability | 1 | Pending |
| NFR-03 | Glass-to-glass latency < 50 ms (USB) and < 80 ms (5 GHz LAN) | Performance | 1 | Pending |
| NFR-04 | 100% encrypted traffic on wire (zero plaintext headers or video frames) | Security | 2 | Pending |
| NFR-05 | 5% packet loss degrades video briefly without freezing mouse/keyboard input | Resilience | 2 | Pending |
| NFR-06 | Cable/network pull triggers clean disconnect + key wipe within <= 3 seconds | Security | 2 | Pending |
| NFR-07 | Desktop detects paired phone over BLE within <= 3 seconds without manual IP | UX | 3 | Pending |
| NFR-08 | Verified STA+P2P on >= 2 Wi-Fi chipsets (e.g., Qualcomm + MediaTek) | Compatibility | 3 | Pending |
| NFR-09 | Exported diagnostic logs contain zero OAuth tokens, keys, IP-sensitive payloads, or clipboard text | Privacy | 4 | Pending |
| NFR-10 | Passes `./gradlew lint` and `cargo clippy -- -D warnings` with zero errors | Quality | 4 | Pending |
| NFR-11 | Zero keys/tokens in Git history; release binaries match published `SHA-256` checksums | Supply Chain | 5 | Pending |

---

## Constraints

| ID | Constraint | Source | Impact |
|----|------------|--------|--------|
| CON-01 | Never prompt for or store Google passwords or phone PIN/passcode | SPEC / Blueprint §2 | Phases 0, 3, 4 |
| CON-02 | No raw email, name, or static MAC in BLE broadcasts or wire schemas | SPEC / Blueprint §2 | Phases 0, 3 |
| CON-03 | Hardware-backed key storage (`AndroidKeyStore` TEE/StrongBox; OS Credential Vault) | SPEC / Blueprint §2 | Phases 2, 3, 4 |
| CON-04 | Zero plaintext fallback on LAN or Wi-Fi Direct | SPEC / Blueprint §2 | Phases 2, 3 |
| CON-05 | Every new feature/level developed on a dedicated branch; merge to `main` only after verification | User Rule / `.gemini/GEMINI.md` | All Phases |
| CON-06 | Sequential level gate: complete every checkbox of Level N before starting Level N+1 | Blueprint §5 | All Phases |

---

## Traceability Matrix

| Requirement | Plans | Tests / Proof | Status |
|-------------|-------|---------------|--------|
| REQ-01 | 0.1 | Monorepo dir & `.gitignore` check | Complete |
| REQ-02, NFR-01 | 0.2 | `flatc` compile + serialized size assertion (< 64 B) | Complete |
| REQ-03 | 0.3 | Threat model completeness review | Complete |
| REQ-04 | 0.3 | Chipset matrix schema verification | Complete |
| REQ-05, REQ-06, NFR-02, NFR-03 | 1.1–1.8 | 49 Rust + 8 Tauri + 132 Java tests, clippy, DEX verified; HW soak/latency open in `docs/LEVEL1_CHECKLIST.md` | Code Verified (⏳ HW) |
| REQ-07, REQ-08, NFR-04, NFR-05, NFR-06 | 2.1–2.5 | `quinn`+`rustls` TLS 1.3-only (`ring`), UDP proxy/5%-loss/cutoff/zeroize tests + `--smoke-quic-loopback`; external Wireshark/cable-pull open in `docs/LEVEL2_CHECKLIST.md` | Code Verified (⏳ HW) |
| REQ-09, REQ-10, NFR-07, NFR-08 | 3.1–3.5 | `android-app/` DEX, `modorid-discovery`, Java↔Rust HKDF BLE interop, Connect UI strict-CSP; RF/OAuth/chipset checks open in `docs/LEVEL3_CHECKLIST.md` | Code Verified (⏳ HW) |
| REQ-11, REQ-12, REQ-13, NFR-09, NFR-10 | 4.1–4.5 | `modorid-logging`, `DarkScreenController`, `BiometricSessionGate`, `ClipboardSyncPolicy`, Security UI, `clippy -D warnings`; HW/Gradle lint open in `docs/LEVEL4_CHECKLIST.md` | Code Verified (⏳ HW) |
| REQ-14, REQ-15, NFR-11 | Phase 5 (TBD) | GitHub Actions tag run + SHA-256 verify + clean install onboarding | Pending |

---

## Status Definitions

| Status | Meaning |
|--------|---------|
| Pending | Not yet started |
| In Progress | Being implemented |
| Complete | Implemented and verified |
| Blocked | Cannot proceed |
| Deferred | Moved to later milestone |
