---
phase: 2
plan: 5
wave: 4
depends_on:
  - 2
  - 3
  - 4
gap_closure: false
files_modified:
  - desktop-app/crates/modorid-desktop/src/lib.rs
  - desktop-app/crates/modorid-desktop/src/main.rs
  - desktop-app/crates/modorid-desktop/tests/quic_smoke_e2e.rs
  - docs/LEVEL2_CHECKLIST.md
autonomous: true
must_haves:
  truths:
    - "`modorid-desktop` supports `--mode quic --pinned-key-hex <64-hex>` and `--smoke-quic-loopback` over encrypted split-lane QUIC/TLS 1.3 while preserving all Phase 1 `--mode usb`, `--mode lan-dev`, and `--smoke-loopback` behavior untouched."
    - "`--mode quic` fails closed when `--pinned-key-hex` is missing or invalid (`CON-04`, `T-02`) and reports `ephemeral_secrets_wiped` in `ReceiverStats`."
    - "`cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and `protocol-spec/verify_schemas.py` all pass with zero failures/warnings."
    - "`docs/LEVEL2_CHECKLIST.md` clearly separates host-verified automated proofs (with real measured numbers) from pending hardware/Wireshark/cross-language-Android checks (all honestly `[ ]`)."
  artifacts:
    - "desktop-app/crates/modorid-desktop/src/lib.rs"
    - "desktop-app/crates/modorid-desktop/src/main.rs"
    - "desktop-app/crates/modorid-desktop/tests/quic_smoke_e2e.rs"
    - "docs/LEVEL2_CHECKLIST.md"
  key_links:
    - "`modorid-desktop::run_quic_session` and `run_smoke_quic_loopback` wire `QuicSession` (Plan 2.3) directly into `LatestFrameQueue` + `SpsPpsCache` + `VideoDecoder` (Phase 1)."
    - "`docs/LEVEL2_CHECKLIST.md` maps every Phase 2 Level Check item (`NFR-04`, `NFR-05`, `NFR-06`, untrusted key rejection) to exact commands and honest status."
---

# Plan 2.5: `modorid-desktop` QUIC CLI Integration, Full Workspace Gate & Honest `docs/LEVEL2_CHECKLIST.md`

## Objective
Integrate encrypted split-lane QUIC/TLS 1.3 into the `modorid-desktop` receiver binary (`--mode quic`, `--pinned-key-hex`, `--smoke-quic-loopback`), verify end-to-end encrypted streaming + clean `zeroize` teardown alongside all Phase 1 tests and Clippy `-D warnings`, and publish an honest `docs/LEVEL2_CHECKLIST.md` distinguishing automated host proofs from pending Wireshark, hardware cable-pull, and Android QUIC stack checks.

## Context
Load these files for context:
- `.gsd/ROADMAP.md` (Phase 2 Level Check)
- `.gsd/REQUIREMENTS.md` (`REQ-07`, `REQ-08`, `NFR-04`, `NFR-05`, `NFR-06`, `CON-03`, `CON-04`)
- `docs/LEVEL1_CHECKLIST.md` (follow its exact honest two-section format!)
- `desktop-app/crates/modorid-desktop/src/lib.rs`
- `desktop-app/crates/modorid-desktop/src/main.rs`
- `desktop-app/crates/modorid-desktop/tests/smoke_e2e.rs`
- `desktop-app/crates/modorid-transport/src/quic.rs`

Toolchain notes:
- Do NOT break any existing Phase 1 test in `smoke_e2e.rs` or CLI flag semantics.
- Do NOT run `git commit` or `git branch`.

## Tasks

<task type="auto">
  <name>Add `RunMode::Quic`, `--pinned-key-hex`, `run_quic_session`, and `--smoke-quic-loopback` to `modorid-desktop`</name>
  <files>
    desktop-app/crates/modorid-desktop/src/lib.rs
    desktop-app/crates/modorid-desktop/src/main.rs
  </files>
  <action>
    1. Update `desktop-app/crates/modorid-desktop/src/lib.rs` (preserving existing `run_session` and `run_smoke_loopback` APIs intact for `smoke_e2e.rs`!):
       - Extend `RunMode` with `Quic`.
       - Extend `CliConfig` with `pub pinned_key_hex: Option<String>` and `pub smoke_quic_loopback: bool`.
       - Update `usage_text()` and `parse_args()` to support `--mode quic`, `--pinned-key-hex <64 hex chars>`, and `--smoke-quic-loopback` (validate `--pinned-key-hex` via `modorid_transport::crypto::decode_ed25519_hex` right when building QUIC config; reject `--mode quic` without `--pinned-key-hex`!).
       - Keep `build_transport_config` behavior unchanged for `Usb`/`LanDev`; add `build_quic_pin_set(cli: &CliConfig) -> Result<PeerPinSet, DesktopError>` failing closed if `pinned_key_hex` is missing or malformed (`CON-04`, `T-02`).
       - Add `pub ephemeral_secrets_wiped: bool`? WAIT — check if `smoke_e2e.rs` matches struct fields exhaustively! `smoke_e2e.rs` only accesses individual fields (`stats.frames_received`, etc.), so adding `pub ephemeral_secrets_wiped: bool` (default `false` in TCP `run_session`, real `session.ephemeral_secrets_wiped()` in QUIC `run_quic_session`!) is completely backwards-compatible — verify with `cargo test`.
       - Implement `pub async fn run_quic_session(session: Arc<QuicSession>, decoder: Box<dyn VideoDecoder>, queue: Arc<LatestFrameQueue<EncodedFrame>>, shutdown_rx: watch::Receiver<bool>) -> Result<ReceiverStats, DesktopError>`:
         - Reuses the exact same `LatestFrameQueue` + `SpsPpsCache` + blocking `VideoDecoder` worker logic (extract a small shared helper `spawn_decoder_worker` so TCP and QUIC sessions share zero-duplication decode logic!).
         - Reads reassembled video frames from `session.video_receiver()` (Lane A unreliable datagrams!), tracks `frames_received`/`bytes_received`, forwards `shutdown_rx` to `session.disconnect(DisconnectReason::USER_CLOSED)`, awaits decoder thread drain, and populates `ephemeral_secrets_wiped: session.ephemeral_secrets_wiped()` and `clean_disconnect`!
       - Implement `pub async fn run_smoke_quic_loopback() -> Result<ReceiverStats, DesktopError>`:
         - Generates real server & client `DeviceIdentity` (Ed25519), cross-pins both keys mutually, binds `QuicServer` on `127.0.0.1:0`, connects real `QuicSession` client, streams synthetic SPS/PPS + IDR + P-frame Annex-B `VideoFrame`s over Lane A datagrams (including a multi-fragment `> 2 KiB` frame!), sends edge `InputMapper` `InputPacket`s over Lane B, triggers clean shutdown (`USER_CLOSED`), verifies server received all edge inputs and `DisconnectNotice(USER_CLOSED)`, verifies `session.ephemeral_secrets_wiped() == true` and `server.ephemeral_secrets_wiped() == true`, and returns `ReceiverStats`.
    2. Update `desktop-app/crates/modorid-desktop/src/main.rs`:
       - Handle `--smoke-quic-loopback` printing `smoke-quic-loopback passed: {stats:?}`.
       - Handle `RunMode::Quic`: validate `--host` IP + `--port` + `--pinned-key-hex` via `build_quic_pin_set`, connect `QuicSession::connect` (generating a session ephemeral `DeviceIdentity` with a clear stderr notice that Phase 4 persists long-term identity in OS Credential Vault!), wire `tokio::signal::ctrl_c()` to shutdown channel, run `run_quic_session`, and print final `ReceiverStats` confirming `ephemeral_secrets_wiped: true`.
       - Refuse `--mode quic` + missing `--pinned-key-hex` with exit code `2`!

    AVOID: Duplicating the decoder worker thread between TCP and QUIC, silently falling back from QUIC to TCP on error (`CON-04`), or breaking `--smoke-loopback`.
    USE: Shared `spawn_decoder_worker` helper, strict fail-closed `--pinned-key-hex` enforcement, and explicit `ephemeral_secrets_wiped` reporting.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo run --manifest-path desktop-app/Cargo.toml -p modorid-desktop -- --smoke-quic-loopback
    if ($LASTEXITCODE -ne 0) { throw "smoke-quic-loopback failed" }
    cargo run --manifest-path desktop-app/Cargo.toml -p modorid-desktop -- --mode quic --host 127.0.0.1
    if ($LASTEXITCODE -eq 0) { throw "expected refusal without --pinned-key-hex" }
  </verify>
  <done>`--smoke-quic-loopback` exits 0 printing `clean_disconnect: true, ephemeral_secrets_wiped: true`, and `--mode quic` without `--pinned-key-hex` fails closed with exit code `2`.</done>
</task>

<task type="auto">
  <name>Add `tests/quic_smoke_e2e.rs` and run full workspace tests, Clippy & schema regression gate</name>
  <files>
    desktop-app/crates/modorid-desktop/tests/quic_smoke_e2e.rs
  </files>
  <action>
    1. Write `desktop-app/crates/modorid-desktop/tests/quic_smoke_e2e.rs`:
       - `smoke_quic_loopback_end_to_end`: asserts `run_smoke_quic_loopback()` returns `frames_received >= 3`, `frames_decoded >= 1`, `input_sent >= 5`, `clean_disconnect == true`, and `ephemeral_secrets_wiped == true`.
       - `cli_quic_requires_valid_pinned_key_hex`: verifies `--mode quic` without `--pinned-key-hex` errors, short hex errors, non-hex errors, and valid 64-char hex succeeds producing a non-empty `PeerPinSet`.
       - `smoke_quic_loopback_rejects_plaintext_fallback`: verifies `parse_args(["--mode", "quic", "--host", "192.168.1.42", "--insecure-lan-dev-only"])` still fails `build_quic_pin_set` without a valid pin (no plaintext fallback!).
    2. Run full workspace test suite, Clippy `-D warnings`, and Phase 0 `verify_schemas.py` check (capturing exact pass counts!).
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    $py = "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe"
    cargo test --manifest-path desktop-app/Cargo.toml --workspace
    if ($LASTEXITCODE -ne 0) { throw "workspace tests failed" }
    cargo clippy --manifest-path desktop-app/Cargo.toml --workspace --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw "clippy failed" }
    & $py protocol-spec/verify_schemas.py
    if ($LASTEXITCODE -ne 0) { throw "verify_schemas failed" }
  </verify>
  <done>`cargo test --workspace` (Phase 1 + Phase 2 suites), `cargo clippy --workspace --all-targets -- -D warnings`, and `verify_schemas.py` all pass with zero errors/warnings.</done>
</task>

<task type="auto">
  <name>Author honest `docs/LEVEL2_CHECKLIST.md` separating host proofs from pending hardware/Wireshark gates</name>
  <files>
    docs/LEVEL2_CHECKLIST.md
  </files>
  <action>
    Create `docs/LEVEL2_CHECKLIST.md` mirroring the clear two-section structure of `docs/LEVEL1_CHECKLIST.md`:
    1. **Section 1: Automated Host-Verified Checks (`[x]` ONLY for empirically run checks with exact observed output!)**
       - Verified TLS 1.3 / QUIC crypto backend on `stable-x86_64-pc-windows-gnu` (exact provider + TLS 1.2 disabled + ALPN `modorid/1`).
       - `modorid-transport` unit tests (`crypto`, `vault`, `datagram`, `heartbeat`, `tcp`, `adb`).
       - `quic_security.rs`: untrusted client/server/revoked key rejection + exact captured UDP packet/byte counts showing **0 occurrences** of `MVID`/`MINP`/`MCTL`, `[0x02, 0x00, 0x00, 0x00, 0x30]`, frame sentinel, nonce, and `rotating_ble_hash` (`NFR-04`).
       - `quic_resilience.rs`: exact deterministic 5% UDP drop counts, IDR requests sent/received, video frames recovered, 30/30 Lane B inputs intact + max delivery latency ms (`NFR-05`), exact cable-pull disconnect + `zeroize` `elapsed_ms` (`<= 3000 ms`, `NFR-06`), and `Heartbeat` replay rejection (`T-03`).
       - `modorid-desktop --smoke-quic-loopback` + fail-closed `--mode quic` refusal + full `cargo test --workspace` count + `cargo clippy --workspace --all-targets -- -D warnings`.
       - `mirror-helper` JVM checks (`SecurityTransportTest` including JCA `Ed25519` pinning + real-time 2 s timeout + key wipe, `CoreLogicTest`, `MirrorSessionTest`) + `d8.bat` `mirror-helper.jar` DEX rebuild.
       - Phase 0 `verify_schemas.py` regression pass.
    2. **Section 2: Pending Hardware, Wireshark & Cross-Language Interop Gates (ALL `[ ]` until physically executed!)**
       - Live Wireshark/Npcap capture over real 5 GHz LAN & Wi-Fi Direct confirming 100% QUIC/TLS 1.3 encrypted packets and zero plaintext headers/frames (`NFR-04`).
       - Real RF/network 5% packet-loss test (e.g., Windows `clumsy` / Linux `tc netem`) during live 1080p60 phone mirroring verifying smooth video degradation without input freeze (`NFR-05`).
       - Physical untrusted-device pairing rejection test on a second phone/PC (`REQ-08`, `T-02`).
       - Physical Ethernet/USB cable-pull & Wi-Fi toggle timer confirming clean disconnect + ephemeral key wipe `<= 3 s` (`NFR-06`, plus dark-screen restore in Level 4).
       - Live desktop Rust `quinn` <-> Android QUIC wire interoperability (requires provisioning the Android QUIC transport bridge — e.g., Rust `modorid-transport` via JNI/UniFFI or Gradle QUIC library like Kwik — and JCA `Ed25519` provider for Android API 26–32 in Phase 3/4!).
       - OS Credential Vault (`Windows DPAPI` / macOS Keychain / Linux Secret Service) & `AndroidKeyStore` TEE/StrongBox adapter wiring (`CON-03`, Phase 3/4).

    AVOID: Marking any hardware, Wireshark, live-device, or Rust-to-Android QUIC interop checkbox `[x]` without empirical execution evidence.
    USE: Exact observed counts/timings copied from test outputs in this run (re-run `--nocapture` if needed so every single number is verified firsthand!).
  </action>
  <verify>
    Test-Path docs/LEVEL2_CHECKLIST.md
    Select-String -Path docs/LEVEL2_CHECKLIST.md -Pattern "NFR-04"
    Select-String -Path docs/LEVEL2_CHECKLIST.md -Pattern "NFR-05"
    Select-String -Path docs/LEVEL2_CHECKLIST.md -Pattern "NFR-06"
    Select-String -Path docs/LEVEL2_CHECKLIST.md -Pattern "Wireshark"
    Select-String -Path docs/LEVEL2_CHECKLIST.md -Pattern "Pending Hardware"
  </verify>
  <done>`docs/LEVEL2_CHECKLIST.md` exists with exact verified host test metrics and all hardware/Wireshark/Android-QUIC-bridge checks honestly left `[ ]`.</done>
</task>

## Must-Haves
- [ ] `modorid-desktop --smoke-quic-loopback` passes end-to-end with `clean_disconnect: true` and `ephemeral_secrets_wiped: true`.
- [ ] `--mode quic` fails closed without a valid 64-hex-char `--pinned-key-hex`.
- [ ] `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and `verify_schemas.py` all pass.
- [ ] `docs/LEVEL2_CHECKLIST.md` honestly separates automated host proofs from pending Wireshark/hardware/cross-language gates.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Zero fabricated Wireshark captures or hardware cable-pull timings anywhere in docs
