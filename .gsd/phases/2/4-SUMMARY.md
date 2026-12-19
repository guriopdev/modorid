---
phase: 2
plan: 4
completed_at: 2026-12-19
status: complete
---

# Summary: Plan 2.4 — Adversarial QUIC/TLS 1.3 Loopback Tests (Pinning, Wire Capture, 5% Loss & Cable Pull `<= 3 s`)

## Results
- 3/3 tasks completed and verified on `stable-x86_64-pc-windows-gnu` (`rustc 1.100.1`, `cargo 1.100.1`, MSYS2 UCRT64 `gcc`).
- No `git add` or `git commit` run (per orchestrator git rule — files left ready for orchestrator commits).
- `mirror-helper/`, `.gsd/STATE.md`, `.gsd/ROADMAP.md`, and workspace/crate `Cargo.toml` files untouched.

## Tasks Completed
| Task | Description | Commit | Status |
|------|-------------|--------|--------|
| 1 | Build reusable loopback UDP capture, 5% loss & cable-pull proxy (`tests/common/mod.rs`) | Pending orchestrator commit | ✅ |
| 2 | Write pinning rejection & zero-plaintext wire-capture tests (`tests/quic_security.rs`) | Pending orchestrator commit | ✅ |
| 3 | Write 5% loss resilience, cable-pull `<= 3 s` zeroize & replay tests (`tests/quic_resilience.rs`) | Pending orchestrator commit | ✅ |

## Deviations Applied
- `[Rule 2 - Missing Critical]` In `wire_capture_has_zero_plaintext_headers_magic_or_payloads` (`quic_security.rs`), used **two** captured TLS 1.3 connections through `UdpProxyHandle`: (1) real `QuicSession` <-> `QuicServer` exchanging the 2,560-byte multi-fragment `VideoFrame` (with embedded `MODORID_SECRET_FRAME_PAYLOAD_MARKER_9876543210`) plus all 5 `InputEventType` packets (`[0x02, 0x00, 0x00, 0x00, 0x30]`), and (2) real `quinn::Endpoint` (`build_quic_client_config`) <-> `QuicServer` transmitting literal `b"BLEHASH!"` and `b"NONCE_SECRET_123"` in `Handshake`, because `QuicSession::connect` generates random CSPRNG nonces/`ble_hash` internally. Added positive pre-send checks confirming markers exist in plaintext buffers prior to encryption.
- `[Rule 2 - Missing Critical]` In `tests/common/mod.rs`, when `cut_link()` is active, both UDP sockets remain open and silently drain/discard packets rather than closing, preventing Windows loopback ICMP Port Unreachable (`WSAECONNRESET`) from preempting the 2 s heartbeat watchdog.
- `[Rule 2 - Missing Critical]` In `heartbeat_replay_terminates_session_and_wipes_keys` (`quic_resilience.rs`), waited for the initial watchdog heartbeat (`seq = 1`) before sending valid `seq = 500` and replaying `seq = 500`, ensuring the duplicate `seq = 500` unambiguously triggers `ReplayDetected` before the next 500 ms watchdog tick (`seq = 2`).
- `[Rule 1 - Bug]` Removed redundant `let server_ref = &server; let _ = server_ref;` binding inside `quic_security.rs` and re-ran both `clippy` and `quic_security` to verify the final file.

## Observations / Notes for Plan 2.5 (`docs/LEVEL2_CHECKLIST.md`)
- `five_percent_packet_loss_degrades_video_without_freezing_input` sent `2,500 B` payloads yielding `dgrams_sent = 243` across 1 warm-up + 120 burst frames (warm-up frame 1 fragmented into 3 datagrams at initial 1200 B MTU; subsequent frames fragmented into 2 datagrams once `quinn` loopback MTU discovery raised payload capacity above 1250 B). Deterministic SplitMix64 5% loss dropped `12` c2s + `16` s2c = `28` real UDP datagrams, triggered `11` `KeyframeRequest`s and `10` IDR recoveries, completed `93` frames (`92` burst), delivered `30/30` Lane B inputs in order with `47 ms` max latency, and kept both sessions open.
- Pre-existing workspace-manifest warnings (`bytes`, `serde`, `serde_json` unused when targeting `-p modorid-transport` alone) are unchanged from Plan 2.1.

## Files Changed
- `desktop-app/crates/modorid-transport/tests/common/mod.rs` — New shared test helper: `SplitMix64` PRNG, `UdpProxyConfig`, `UdpProxyStats`, and `UdpProxyHandle` (bidirectional `127.0.0.1:0` UDP forwarding, byte capture, dynamic `drop_percent`, `skip_initial_packets`, silent `cut_link()`, clean `Drop` shutdown).
- `desktop-app/crates/modorid-transport/tests/quic_security.rs` — New integration test suite (6 tests): untrusted client rejection, untrusted server rejection, revoked pinned key rejection, full UDP wire capture zero-plaintext verification (`MVID`, `MINP`, `MCTL`, `[0x02, 0x00, 0x00, 0x00, 0x30]`, video marker, `BLEHASH!`, `NONCE_SECRET_123`), clean disconnect `zeroize` verification, and empty `PeerPinSet` + protocol version `99` mismatch rejection (`DisconnectNotice(PROTOCOL_MISMATCH)`).
- `desktop-app/crates/modorid-transport/tests/quic_resilience.rs` — New integration test suite (3 tests): deterministic 5% UDP loss with IDR recovery and 30/30 Lane B input delivery, silent cable-pull disconnect + `zeroize` strictly within `1.8 s..=3.0 s`, and `Heartbeat` replay termination (`AUTH_FAILED` + `zeroize` within `<= 1 s`).
- `.gsd/phases/2/4-SUMMARY.md` — Execution summary.

## Verification
- `cargo check --manifest-path desktop-app/Cargo.toml -p modorid-transport --tests`: ✅ Exit 0 (`Finished dev profile in 2.57s`).
- `cargo test --manifest-path desktop-app/Cargo.toml -p modorid-transport --test quic_security -- --nocapture` (final post-cleanup run): ✅ Exit 0 (`6 passed; 0 failed; finished in 0.16s`):
  - `untrusted_server_key_rejected_immediately: rejected in 8 ms (handshake failed: client TLS handshake failed: the cryptographic handshake failed: error 48: invalid peer certificate: UnknownIssuer)`
  - `revoked_pinned_key_rejected_immediately: rejected in 10 ms`
  - `untrusted_client_key_rejected_immediately: rejected in 11 ms`
  - `clean_disconnect_wipes_ephemeral_keys: client+server wiped in 1 ms`
  - `handshake_version_mismatch_and_empty_pin_rejected: empty pin failed closed and v99 returned PROTOCOL_MISMATCH`
  - `wire_capture_has_zero_plaintext_headers_magic_or_payloads: main_pkts=35 (8988 B c2s, 9122 B s2c), hs_pkts=29 (8549 B c2s, 6218 B s2c), total_pkts=64, total_bytes=32877`
- `cargo test --manifest-path desktop-app/Cargo.toml -p modorid-transport --test quic_resilience -- --nocapture`: ✅ Exit 0 (`3 passed; 0 failed; finished in 5.62s`):
  - `heartbeat_replay_terminates_session_and_wipes_keys: elapsed_ms=15, reason=Some(AUTH_FAILED)`
  - `cable_pull_triggers_disconnect_and_zeroize_within_3s: client_elapsed_ms=2142, server_elapsed_ms=2142, client_reason=Some(HEARTBEAT_TIMEOUT), server_reason=Some(HEARTBEAT_TIMEOUT)`
  - `five_percent_packet_loss: frame_len=2500 B, dgrams_sent=243, dgrams_recv=229, dropped_c2s=12, dropped_s2c=16, frames_completed=93 (burst=92), frames_dropped=28, kf_req_sent=11, kf_req_recv=11, idr_sent=10, idr_recv=10, inputs=30/30, max_input_latency_ms=47, client_closed=false, server_closed=false`
- `cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-transport --all-targets -- -D warnings`: ✅ Exit 0 (`Finished dev profile in 0.96s`, 0 crate warnings/errors; 3 pre-existing workspace warnings for `bytes`, `serde`, `serde_json`).
- `git status --short`: ✅ Only untracked `tests/common/`, `tests/quic_security.rs`, `tests/quic_resilience.rs` (plus pre-existing untracked `.gsd/phases/2/` and `android-mirroring-blueprint.md`).

## Suggested Commit Messages
1. `test(phase-2): add loopback UDP capture, loss, and cable-pull proxy`
   - Files: `desktop-app/crates/modorid-transport/tests/common/mod.rs`
2. `test(phase-2): add QUIC pinning, downgrade, and zero-plaintext wire capture tests`
   - Files: `desktop-app/crates/modorid-transport/tests/quic_security.rs`
3. `test(phase-2): add QUIC 5% loss, cable-pull zeroize, and heartbeat replay tests`
   - Files: `desktop-app/crates/modorid-transport/tests/quic_resilience.rs`, `.gsd/phases/2/4-SUMMARY.md`
