---
phase: 2
plan: 4
wave: 3
depends_on:
  - 3
gap_closure: false
files_modified:
  - desktop-app/crates/modorid-transport/tests/common/mod.rs
  - desktop-app/crates/modorid-transport/tests/quic_security.rs
  - desktop-app/crates/modorid-transport/tests/quic_resilience.rs
autonomous: true
must_haves:
  truths:
    - "A real user-space UDP forwarding/capture proxy routes `quinn` QUIC/TLS 1.3 traffic on `127.0.0.1:0` with byte capture, deterministic seeded packet loss (5%), and silent cable-pull cutoff."
    - "Untrusted client keys, untrusted server keys, revoked pinned keys, and downgraded `Handshake.protocol_version` are all rejected immediately over real TLS 1.3 handshakes (`REQ-08`, `T-02`, `T-03`)."
    - "Byte inspection of EVERY captured UDP datagram proves **0 occurrences** of `MVID`, `MINP`, `MCTL`, plaintext 5-byte `INPUT` headers (`[0x02, 0x00, 0x00, 0x00, 0x30]`), distinctive video payload markers, handshake nonces, and `rotating_ble_hash` (`NFR-04`)."
    - "Under deterministic 5% UDP packet loss (with non-zero verified drops), Lane A drops incomplete/stale video frames, sends `KeyframeRequest` on Lane B, resumes on a fresh IDR keyframe, while ALL 30+ Lane B `InputPacket`s arrive intact without freezing and heartbeat stays alive (`NFR-05`, `T-05`)."
    - "Simulated silent cable pull triggers clean disconnect + real byte-checked `zeroize` wipe strictly within `<= 3.0 s` (`NFR-06`, `T-07`), and replayed `Heartbeat` sequence numbers terminate the session cleanly (`T-03`)."
  artifacts:
    - "desktop-app/crates/modorid-transport/tests/common/mod.rs"
    - "desktop-app/crates/modorid-transport/tests/quic_security.rs"
    - "desktop-app/crates/modorid-transport/tests/quic_resilience.rs"
  key_links:
    - "Both integration test binaries exercise real `quinn` UDP sockets routed through `tests/common/mod.rs` (zero mocks of TLS/QUIC)."
---

# Plan 2.4: Adversarial QUIC/TLS 1.3 Loopback Tests (Pinning, Wire Capture, 5% Loss & Cable Pull `<= 3 s`)

## Objective
Empirically prove all Phase 2 Level Check security and resilience invariants on this host (no physical Android device or Wireshark hardware capture attached) using a real user-space UDP capture/loss/cutoff proxy routing authentic `quinn` + `rustls` TLS 1.3 traffic over loopback sockets.

## Context
Load these files for context:
- `.gsd/ROADMAP.md` (Phase 2 Level Check)
- `.gsd/REQUIREMENTS.md` (`REQ-07`, `REQ-08`, `NFR-04`, `NFR-05`, `NFR-06`)
- `docs/THREAT_MODEL.md` (`T-02`, `T-03`, `T-05`, `T-07`)
- `desktop-app/crates/modorid-transport/src/quic.rs`
- `desktop-app/crates/modorid-transport/src/crypto.rs`
- `desktop-app/crates/modorid-transport/src/datagram.rs`
- `desktop-app/crates/modorid-transport/src/heartbeat.rs`

Toolchain notes:
- Do NOT require admin privileges, WinDivert, Npcap, or Wireshark to run these automated tests — the `tokio::net::UdpSocket` proxy captures real encrypted UDP wire bytes and injects deterministic 5% loss entirely in user space!
- Use deterministic xorshift64/splitmix64 PRNG seed inside the proxy so 5% packet loss is 100% reproducible across every run (zero flaky tests!).
- Print concise measured stats (`--nocapture`) so Plan 2.5 can record exact observed counts and timings honestly into `docs/LEVEL2_CHECKLIST.md`.

## Tasks

<task type="auto">
  <name>Build reusable loopback UDP capture, 5% loss & cable-pull proxy (`tests/common/mod.rs`)</name>
  <files>
    desktop-app/crates/modorid-transport/tests/common/mod.rs
  </files>
  <action>
    Create `desktop-app/crates/modorid-transport/tests/common/mod.rs` (`#[allow(dead_code)]` scoped strictly to shared helpers across the two integration test binaries if needed):
    - `UdpProxyConfig`: `upstream: SocketAddr`, `capture_bytes: bool`, `drop_percent: u8` (`0..=100`), `skip_initial_packets: u64` (so TLS 1.3 handshake packets can complete before mid-session 5% loss starts!), `seed: u64`.
    - `UdpProxyStats`: `client_to_server_packets`, `server_to_client_packets`, `client_to_server_bytes`, `server_to_client_bytes`, `dropped_c2s`, `dropped_s2c`.
    - `UdpProxyHandle`:
      - `listen_addr() -> SocketAddr` (bound to `127.0.0.1:0`).
      - `cut_link()` (sets `AtomicBool` `cut = true` simulating instant cable pull — silently stops forwarding packets in BOTH directions with zero ICMP/RST/`DisconnectNotice`!).
      - `set_drop_percent(percent: u8)` (`AtomicU8` so tests can warm up QUIC RTT cleanly first, then flip on exact 5% loss mid-session!).
      - `captured_packets() -> Vec<Vec<u8>>` (returns all raw UDP datagram payloads observed in both directions!).
      - `stats() -> UdpProxyStats`.
      - `shutdown()`.
    - Deterministic `SplitMix64` / `xorshift64` helper (5 lines, zero extra RNG dependency!).
    - Handle bidirectional forwarding cleanly: remember the first client `SocketAddr` sending to `listen_addr()`, forward client -> upstream and upstream -> client continuously until shutdown.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo check --manifest-path desktop-app/Cargo.toml -p modorid-transport --tests
  </verify>
  <done>`tests/common/mod.rs` compiles cleanly as part of `modorid-transport` test targets.</done>
</task>

<task type="auto">
  <name>Write pinning rejection & zero-plaintext wire-capture tests (`tests/quic_security.rs`)</name>
  <files>
    desktop-app/crates/modorid-transport/tests/quic_security.rs
  </files>
  <action>
    Write `desktop-app/crates/modorid-transport/tests/quic_security.rs` importing `mod common;`:
    1. `untrusted_client_key_rejected_immediately`:
       - Server pins `trusted_client`; `rogue_client` connects trusting `server`.
       - Assert `server.accept_session()` fails (TLS 1.3 handshake rejected!) AND `QuicSession::connect` fails (returns `Err`) within `3 s`, with zero Lane B messages accepted!
    2. `untrusted_server_key_rejected_immediately`:
       - Client pins `trusted_server`; `rogue_server` binds accepting `client`.
       - Assert `QuicSession::connect` fails immediately with TLS/untrusted certificate error!
    3. `revoked_pinned_key_rejected_immediately`:
       - Server initially pins `client`, calls `pins.revoke(&client.public_key_bytes())`, then binds.
       - Assert handshake fails immediately!
    4. `wire_capture_has_zero_plaintext_headers_magic_or_payloads` (`NFR-04`):
       - Route a real `QuicSession` client <-> `QuicServer` session through `UdpProxyHandle` with `capture_bytes: true`, `drop_percent: 0`.
       - Use distinctive marker secrets/payloads in the session:
         - Distinctive `VideoFrame` payload containing `b"MODORID_SECRET_FRAME_PAYLOAD_MARKER_9876543210"` (multi-fragment ~2.5 KiB frame!).
         - All 5 `InputEventType` packets (`TOUCH_DOWN`, `TOUCH_MOVE`, `TOUCH_UP`, `SCROLL`, `KEY` -> 48 B each, whose plaintext 5-byte framing header is `[0x02, 0x00, 0x00, 0x00, 0x30]`).
         - Distinctive `Handshake` `rotating_ble_hash` (`b"BLEHASH!"`) and `nonce` (`b"NONCE_SECRET_123"`).
       - Wait for server to receive all 5 `InputPacket`s, client to receive the reassembled `VideoFrame` matching the sentinel marker byte-for-byte (proving decrypted transport worked!), then cleanly `disconnect(DisconnectReason::USER_CLOSED)`.
       - Scan **every single captured UDP datagram** in both directions (printing packet count + total bytes captured) and assert **0 occurrences** of:
         - `b"MVID"`, `b"MINP"`, `b"MCTL"`
         - `[0x02, 0x00, 0x00, 0x00, 0x30]`
         - `b"MODORID_SECRET_FRAME_PAYLOAD_MARKER_9876543210"`
         - `b"BLEHASH!"`, `b"NONCE_SECRET_123"`
       - Assert `captured_packets().len() >= 6` and `captured_bytes > 2_500`.
    5. `clean_disconnect_wipes_ephemeral_keys`:
       - Verify `session.ephemeral_secrets_wiped() == false` while streaming and `== true` (all secret bytes `0x00`) immediately after `disconnect(USER_CLOSED)` (`< 500 ms`).
    6. `handshake_version_mismatch_and_empty_pin_rejected`:
       - Empty `PeerPinSet` fails closed on both `QuicServer::bind` and `QuicSession::connect`.
       - Connect a raw `quinn::Endpoint` (configured with `build_quic_client_config`) to `QuicServer`, open a bidi stream, and send `encode_control_handshake(99, ...)` framed on `Channel::Control`; assert `server.accept_session()` returns `Err(TransportError::ProtocolMismatch { expected: 1, actual: 99 })` AND the raw client reads back `DisconnectNotice(PROTOCOL_MISMATCH)`!
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-transport --test quic_security -- --nocapture
  </verify>
  <done>All tests in `quic_security.rs` pass 100%, printing captured UDP packet/byte counts confirming zero plaintext headers/magic bytes/payloads and immediate rejection of untrusted/revoked peers.</done>
</task>

<task type="auto">
  <name>Write 5% loss resilience, cable-pull `<= 3 s` zeroize & replay tests (`tests/quic_resilience.rs`)</name>
  <files>
    desktop-app/crates/modorid-transport/tests/quic_resilience.rs
  </files>
  <action>
    Write `desktop-app/crates/modorid-transport/tests/quic_resilience.rs` importing `mod common;`:
    1. `five_percent_packet_loss_degrades_video_without_freezing_input` (`NFR-05`, `T-05`):
       - Connect real `QuicSession` client <-> `QuicServer` through `UdpProxyHandle` starting at `drop_percent = 0`.
       - Exchange 1 warm-up frame + 2 warm-up input packets so QUIC RTT converges cleanly on loopback.
       - Flip `proxy.set_drop_percent(5)` (deterministic seed)!
       - Server streams **120 video frames** (`~2,500 B` each -> 3 datagrams per frame, `~16 ms` interval = ~2 s burst; whenever server receives a `KeyframeRequest` on Lane B, its next frame is flagged `is_keyframe = true` and carries an IDR sentinel + SPS/PPS!).
       - Concurrently, client sends **30 `InputPacket`s** (~60 ms spacing across the entire 5% loss burst, timestamped with `Instant::now()`).
       - Record proxy drop counts, video `frames_completed`, `frames_dropped`, `keyframe_requests_sent`, server `keyframe_requests_received`, input packets delivered (`30/30`), max input delivery latency (`ms`), and confirm zero heartbeat timeout!
       - Assert:
         - `dropped_s2c + dropped_c2s > 0` (loss genuinely occurred!).
         - `keyframe_requests_sent >= 1` AND `keyframe_requests_received >= 1` AND video recovered (`frames_completed >= 20`)!
         - ALL `30` Lane B `InputPacket`s arrived intact and in order!
         - Max Lane B input delivery latency `< 1_000 ms` (well below 2 s heartbeat timeout — zero freeze!).
         - Session remained alive (`!client.is_closed() && !server.is_closed()`) until explicit clean disconnect!
    2. `cable_pull_triggers_disconnect_and_zeroize_within_3s` (`NFR-06`, `T-07`):
       - Connect client <-> server through `UdpProxyHandle` (`drop_percent = 0`).
       - Wait for >= 1 successful heartbeat exchange (confirming `client.ephemeral_secrets_wiped() == false` and `!client.is_closed()`).
       - Record `let cut_at = Instant::now(); proxy.cut_link();` (silent cutoff — zero FIN/RST/`DisconnectNotice`!).
       - Poll every `25 ms` (bounded at `4 s` test guard) until `client.is_closed() && client.ephemeral_secrets_wiped()`.
       - Record and print exact `elapsed_ms`!
       - Assert `elapsed >= Duration::from_millis(1_800)` (proves genuine ~2 s heartbeat watchdog, not premature failure!) AND **`elapsed <= Duration::from_secs(3)`** (strict `NFR-06` gate!).
       - Assert `client.stats().disconnect_reason == Some(DisconnectReason::HEARTBEAT_TIMEOUT)` and verify `server` also disconnects + wipes its ephemeral keys cleanly within `<= 3 s`!
    3. `heartbeat_replay_terminates_session_and_wipes_keys` (`T-03`):
       - Connect client <-> server directly on `127.0.0.1:0`.
       - Client sends `encode_control_heartbeat(500, ...)` (valid, jumps seq to 500), waits briefly, then replays `encode_control_heartbeat(500, ...)` (duplicate sequence!).
       - Assert server detects `ReplayDetected`, closes session with `DisconnectReason::AUTH_FAILED`, and wipes ephemeral secrets (`server.ephemeral_secrets_wiped() == true`) within `<= 1 s`!
    4. Run both integration suites with `--nocapture` and `cargo clippy -p modorid-transport --all-targets -- -D warnings`.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-transport --test quic_resilience -- --nocapture
    cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-transport --all-targets -- -D warnings
  </verify>
  <done>All tests in `quic_resilience.rs` pass deterministically (`5%` loss triggers IDR recovery while 30/30 Lane B inputs stay responsive, cable pull closes + zeroizes in `<= 3.0 s`, replay closes + wipes), and `cargo clippy -p modorid-transport --all-targets -- -D warnings` exits 0.</done>
</task>

## Must-Haves
- [ ] Real UDP capture proxy proves **0 plaintext occurrences** of `MVID`/`MINP`/`MCTL`, 5-byte `INPUT` header, distinctive video marker, nonce, and `rotating_ble_hash`.
- [ ] Untrusted client, untrusted server, revoked pinned key, and empty pin set all fail closed.
- [ ] Deterministic 5% UDP loss triggers stale-frame drop + `KeyframeRequest` + IDR recovery while all 30 Lane B inputs remain responsive.
- [ ] Silent cable pull completes clean disconnect + real byte-checked `zeroize` within `<= 3.0 s`.
- [ ] Replayed `Heartbeat` sequence terminates the session and wipes keys.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Record exact printed wire-capture counts, 5% loss metrics, max input latency, and cable-pull `elapsed_ms` in execution summary for Plan 2.5
