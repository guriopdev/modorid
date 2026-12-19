# Level 2 Verification Checklist — Encrypted Split-Lane Transport (QUIC / TLS 1.3)

> **Status:** Host-side automated checks passed; **live Wireshark capture, real-network 5% loss, physical hardware cable-pull, OS Vault/TEE adapters, and Rust-to-Android QUIC bridge checks remain pending**.
> **Rule:** Never mark a `[ ]` checkbox `[x]` without captured empirical evidence from the target machine, packet capture, or physical Android handset.
> **Related Docs:** [docs/LEVEL1_CHECKLIST.md](LEVEL1_CHECKLIST.md) · [docs/THREAT_MODEL.md](THREAT_MODEL.md) · [protocol-spec/FRAMING.md](../protocol-spec/FRAMING.md)

---

## 1. Automated Host-Verified Checks

Host toolchain recorded on this machine:
- `rustc` / `cargo` `1.100.1` (`stable-x86_64-pc-windows-gnu`, `clippy` + `rustfmt`, linked via MSYS2 UCRT64 `gcc`) at `$env:USERPROFILE\.cargo\bin`
- `flatc` `25.12.19` (WinGet `Google.FlatBuffers`) and Python `3.14.2` (`C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe`)
- JDK `26.0.1` (`javac --release 17 -Xlint:all -Werror`), Android SDK `platforms/android-34/android.jar`, `build-tools/36.0.0/d8.bat`
- Physical Android device / Wireshark Npcap live capture: **not run / not attached**

### TLS 1.3 & QUIC Crypto Backend
- [x] **Verified TLS 1.3-only `quinn` + `rustls` crypto provider on `stable-x86_64-pc-windows-gnu`** (`095daf0`, `desktop-app/crates/modorid-transport/src/crypto.rs`)
  - Backend: `quinn 0.11.12` (`quinn-proto 0.11.19`, `quinn-udp 0.5.16`) + `rustls 0.23.49` + `rustls-webpki 0.103.17` + `ring 0.17.14` (`rustls::crypto::ring::default_provider()`, avoiding `aws-lc-rs`/MSVC), `rcgen 0.14.12`, `x25519-dalek 3.0.0`, `zeroize 1.9.2`.
  - Protocol hardening: TLS 1.2 disabled via `.with_protocol_versions(&[&rustls::version::TLS13])` and cipher suites filtered strictly to `SupportedCipherSuite::Tls13(_)`; ALPN locked to `modorid/1`; SNI locked to non-PII `modorid.local` (`CON-02`).

### Rust Transport Unit & Loopback Security/Resilience Suites (`desktop-app/crates/modorid-transport/`)
- [x] **`modorid-transport` unit & TCP loopback suites** (`095daf0`, `0437d99`, re-run in Plan 2.5 workspace test)
  - `cargo test --manifest-path desktop-app/Cargo.toml --workspace`:
    - `modorid-transport` unit tests (`crypto`, `vault`, `datagram`, `heartbeat`, `tcp`, `adb`, `quic`): `26 passed; 0 failed; finished in 0.03s`
    - `tests/loopback.rs` (Phase 1 TCP carrier regression): `4 passed; 0 failed; finished in 0.00s`
- [x] **Mutual pinning, revocation, downgrade & loopback wire-capture zero-plaintext test (`tests/quic_security.rs`, `62358e1`, `NFR-04`, `REQ-08`, `T-02`)**
  - Command:
    ```powershell
    $env:Path = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:Path
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-transport --test quic_security -- --nocapture
    ```
  - Result: `6 passed; 0 failed; 0 ignored; finished in 0.20s`:
    - `untrusted_server_key_rejected_immediately`: rejected in `15 ms` (`handshake failed: client TLS handshake failed: the cryptographic handshake failed: error 48: invalid peer certificate: UnknownIssuer`)
    - `untrusted_client_key_rejected_immediately`: rejected in `19 ms`
    - `revoked_pinned_key_rejected_immediately`: rejected in `19 ms`
    - `clean_disconnect_wipes_ephemeral_keys`: client+server wiped in `1 ms`
    - `handshake_version_mismatch_and_empty_pin_rejected`: empty pin failed closed and v99 returned `PROTOCOL_MISMATCH`
    - `wire_capture_has_zero_plaintext_headers_magic_or_payloads`: `main_pkts=32 (8957 B c2s, 9081 B s2c), hs_pkts=28 (8523 B c2s, 6218 B s2c), total_pkts=60, total_bytes=32779` — **0 occurrences** of `MVID`, `MINP`, `MCTL`, `[0x02, 0x00, 0x00, 0x00, 0x30]`, frame sentinel (`MODORID_SECRET_FRAME_PAYLOAD_MARKER_9876543210`), `rotating_ble_hash` (`BLEHASH!`), and handshake nonce (`NONCE_SECRET_123`).
- [x] **5% UDP loss resilience, cable-pull disconnect + key wipe (`<= 3 s`), and heartbeat replay rejection (`tests/quic_resilience.rs`, `62358e1`, `NFR-05`, `NFR-06`, `T-03`)**
  - Command:
    ```powershell
    $env:Path = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:Path
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-transport --test quic_resilience -- --nocapture
    ```
  - Result: `3 passed; 0 failed; 0 ignored; finished in 6.09s`:
    - `five_percent_packet_loss_degrades_video_without_freezing_input` (`NFR-05`, loopback SplitMix64 proxy): `frame_len=2500 B, dgrams_sent=243, dgrams_recv=224, dropped_c2s=10, dropped_s2c=19, frames_completed=90 (burst=89), frames_dropped=31, kf_req_sent=14, kf_req_recv=14, idr_sent=14, idr_recv=14, inputs=30/30, max_input_latency_ms=47, client_closed=false, server_closed=false`
    - `cable_pull_triggers_disconnect_and_zeroize_within_3s` (`NFR-06`, silent UDP blackhole proxy): `client_elapsed_ms=2349, server_elapsed_ms=2349, client_reason=Some(HEARTBEAT_TIMEOUT), server_reason=Some(HEARTBEAT_TIMEOUT)` (strictly `<= 3000 ms`)
    - `heartbeat_replay_terminates_session_and_wipes_keys` (`T-03`): `elapsed_ms=15, reason=Some(AUTH_FAILED)`

### Desktop Receiver Integration, Full Workspace Gate & Schema Regression (Plan 2.5)
- [x] **`modorid-desktop --smoke-quic-loopback` end-to-end encrypted streaming & zeroize teardown**
  - Command:
    ```powershell
    $env:Path = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:Path
    cargo run --manifest-path desktop-app/Cargo.toml -p modorid-desktop -- --smoke-quic-loopback
    ```
  - Result: exit `0`; `smoke-quic-loopback passed: ReceiverStats { frames_received: 5, frames_decoded: 4, frames_dropped: 0, input_sent: 9, bytes_received: 2968, clean_disconnect: true, ephemeral_secrets_wiped: true }` (includes multi-fragment `2,560 B` Lane A Annex-B frame and all 9 edge-to-edge Lane B inputs).
- [x] **Phase 1 `--smoke-loopback` preserved unchanged**
  - Command:
    ```powershell
    $env:Path = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:Path
    cargo run --manifest-path desktop-app/Cargo.toml -p modorid-desktop -- --smoke-loopback
    ```
  - Result: exit `0`; `smoke-loopback passed: ReceiverStats { frames_received: 4, frames_decoded: 3, frames_dropped: 0, input_sent: 9, bytes_received: 336, clean_disconnect: true, ephemeral_secrets_wiped: false }`.
- [x] **Fail-closed `--mode quic` refusal without `--pinned-key-hex` (`CON-04`, `T-02`)**
  - Command:
    ```powershell
    $env:Path = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:Path
    cargo run --manifest-path desktop-app/Cargo.toml -p modorid-desktop -- --mode quic --host 127.0.0.1
    ```
  - Result: exit `2`; `error: invalid arguments: --mode quic requires --pinned-key-hex <64-hex-char Ed25519 public key> (CON-04, T-02)`.
- [x] **Full Rust workspace test suite (`cargo test --workspace`)**
  - Command:
    ```powershell
    $env:Path = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:Path
    cargo test --manifest-path desktop-app/Cargo.toml --workspace
    ```
  - Result: **79 passed; 0 failed; 0 ignored**:
    - `modorid-core`: `22 passed` (`finished in 0.03s`)
    - `modorid-desktop` (`tests/quic_smoke_e2e.rs`): `3 passed` (`finished in 0.20s`)
    - `modorid-desktop` (`tests/smoke_e2e.rs`): `4 passed` (`finished in 0.20s`)
    - `modorid-protocol`: `11 passed` (`finished in 0.00s`)
    - `modorid-transport` unit tests: `26 passed` (`finished in 0.03s`)
    - `modorid-transport` (`tests/loopback.rs`): `4 passed` (`finished in 0.00s`)
    - `modorid-transport` (`tests/quic_resilience.rs`): `3 passed` (`finished in 5.72s`)
    - `modorid-transport` (`tests/quic_security.rs`): `6 passed` (`finished in 0.16s`)
- [x] **Workspace Clippy `-D warnings`**
  - Command:
    ```powershell
    $env:Path = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:Path
    cargo clippy --manifest-path desktop-app/Cargo.toml --workspace --all-targets -- -D warnings
    ```
  - Result: exit `0`, zero Clippy warnings/errors across all targets (3 pre-existing unused workspace dependency warnings in `desktop-app/Cargo.toml` for `bytes`, `serde`, `serde_json`, reserved for later phases).
- [x] **Phase 0 FlatBuffers schema regression gate (`protocol-spec/verify_schemas.py`)**
  - Command:
    ```powershell
    & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" protocol-spec/verify_schemas.py
    ```
  - Result: exit `0`; `flatc version 25.12.19`; all 3 schemas zero-warning; all 5 `InputPacket` variants `48 B (< 64 B)`; `VideoFrame` (`88 B`), `Handshake` (`208 B`), `Heartbeat` (`72 B`) round-trips passed; 17 definitions / 38 fields inspected, zero PII/credential fields; `ALL CHECKS PASSED`.

### Android Helper (`mirror-helper/`, JVM & DEX Verified in Plan 2.2 `6901926`)
- [x] **Security transport contracts, JCA `Ed25519` pinning, key zeroing & 2 s heartbeat watchdog (`6901926`)**
  - Compiled with `javac --release 17 -Xlint:all -Werror` (zero warnings) and verified in `.gsd/phases/2/2-SUMMARY.md`:
    - `SecurityTransportTest`: `PASS: SecurityTransportTest (9 checks passed; heartbeat timeout teardown=2015 ms)` (covers `CON-04`, RFC 8410 Ed25519 SPKI/signature/pin/revocation/fingerprint, key wipe, replay rejection `AUTH_FAILED`, and real-time `2015 ms` timeout teardown + key wipe).
    - `CoreLogicTest`: `PASS: CoreLogicTest (108 checks passed)`.
    - `MirrorSessionTest`: `PASS: MirrorSessionTest (11 checks passed)`.
  - DEX packaging (`d8.bat --min-api 26`, 70 unique classes, `classes.dex` present) confirmed on disk: `mirror-helper/build/mirror-helper-jvm.jar` (`96,966` bytes), `mirror-helper/build/mirror-helper.jar` (`87,065` bytes).
  - Note: `WireFramingTest` (13 checks) was verified in Phase 1 (`4bcb05c`) and not re-run in Plan 2.2.

---

## 2. Pending Hardware, Wireshark & Cross-Language Interop Gates (Must Remain `[ ]` Until Executed)

> All checks below require **live packet capture (Wireshark/Npcap)**, **real RF/network impairment**, **physical Android devices**, **OS-backed secret storage**, or the **Android QUIC transport bridge**. Do not mark any box `[x]` until real output is captured.

### Phase 2 Level Check Exit Gates (from `.gsd/ROADMAP.md` & `.gsd/REQUIREMENTS.md`)
- [ ] **`NFR-04` — Live Wireshark / Npcap packet capture over real 5 GHz LAN & Wi-Fi Direct**
  - Capture live UDP traffic on the active 5 GHz WLAN / P2P interface while mirroring between desktop and phone over QUIC/TLS 1.3.
  - Confirm 100% of session packets dissect as QUIC Protected Payload / TLS 1.3 Initial/Handshake/1-RTT with zero plaintext `MVID`/`MINP`/`MCTL` headers, Annex-B NALs, input payloads, or nonces.
  - Save sanitized capture evidence (summary screenshot or `tshark` statistics without keys/PII).
- [ ] **`NFR-05` — Real RF/network 5% packet-loss resilience during live 1080p60 mirroring**
  - Inject 5% UDP packet loss on the real link (e.g., Windows `clumsy` or Linux `tc netem loss 5%`) during active 1080p60 phone mirroring.
  - Confirm video degrades briefly and recovers on IDR keyframe requests while mouse, drag, scroll, and keyboard input on Lane B remain responsive without freezing.
- [ ] **`REQ-08` / `T-02` — Physical untrusted-device pairing rejection test**
  - Attempt connection from a second unpaired phone or PC (or with a revoked/mismatched Ed25519 key) against the live listener.
  - Confirm immediate TLS 1.3 handshake rejection before any `VideoFrame` or `InputPacket` is processed.
- [ ] **`NFR-06` — Physical cable-pull / Wi-Fi toggle disconnect & key-wipe timer (`<= 3 s`)**
  - Physically unplug USB/Ethernet or toggle Wi-Fi off mid-session and time teardown on both peers.
  - Confirm clean disconnect and `ephemeral_secrets_wiped: true` / `isEphemeralKeysWiped() == true` in `<= 3 s` (dark-screen restore integrates in Phase 4 / Level 4).

### Cross-Language Interop & Persistent Key Vault Adapters (Phases 3–4)
- [ ] **Live desktop Rust `quinn` <-> Android QUIC wire interoperability**
  - Provision the Android QUIC transport bridge (e.g., cross-compiling Rust `modorid-transport` via JNI/UniFFI or integrating a Gradle QUIC library such as Kwik) implementing `SplitLaneTransport` (`TransportContracts.java`).
  - Bundle a JCA `Ed25519` provider (e.g., Conscrypt, BouncyCastle, or Tink) for Android API 26–32 (native JCA `Ed25519` starts at API 33 / Android 13+).
  - Verify cross-language `ED25519_SPKI_PREFIX` and `keyIdFingerprint` parity plus live QUIC/TLS 1.3 mutual-pin handshake between `modorid-desktop` and `mirror-helper` / `android-app`.
- [ ] **OS Credential Vault & `AndroidKeyStore` TEE/StrongBox adapters (`CON-03`)**
  - Replace ephemeral CLI `DeviceIdentity::generate()` and `InMemoryKeyVault` with persistent hardware-backed adapters: Windows DPAPI / Credential Manager, macOS Keychain, Linux Secret Service, and `AndroidKeyStore` TEE/StrongBox implementing `PeerKeyStore`.
