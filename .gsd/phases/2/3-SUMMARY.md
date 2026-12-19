---
phase: 2
plan: 3
completed_at: 2026-12-19
status: complete
---

# Summary: Plan 2.3 — Split-Lane QUIC (`quinn` + `rustls` TLS 1.3): Lane A Datagrams, Lane B Heartbeat & `QuicSession`

## Results
- 3/3 tasks completed and verified on `stable-x86_64-pc-windows-gnu` (`rustc 1.100.1`, `cargo 1.100.1`, MSYS2 UCRT64 `gcc`).
- No `git add` or `git commit` run (per orchestrator git rule — files left ready for orchestrator commits).
- `desktop-app/Cargo.toml`, `desktop-app/crates/modorid-transport/Cargo.toml`, `mirror-helper/`, `.gsd/STATE.md`, and `.gsd/ROADMAP.md` untouched.

## Tasks Completed
| Task | Description | Commit | Status |
|------|-------------|--------|--------|
| 1 | Implement Lane A datagram fragmenter and bounded single-slot `VideoReassembler` (`datagram.rs`) | Pending orchestrator commit | ✅ |
| 2 | Implement Lane B replay-resistant `HeartbeatWatchdog` (`heartbeat.rs`) | Pending orchestrator commit | ✅ |
| 3 | Implement `QuicServer`, `QuicSession`, and `QuicVideoReceiver` (`quic.rs`) and export modules in `lib.rs` | Pending orchestrator commit | ✅ |

## Deviations Applied
- `[Rule 1 - Bug]` Removed `Eq` from `#[derive(Debug, Clone, Copy, PartialEq)]` on `VideoFrameMeta` and `#[derive(Debug, Clone, PartialEq)]` on `ReassemblyEvent` in `datagram.rs` because generated `modorid_protocol::VideoFlags` implements `PartialEq` only.
- `[Rule 1 - Bug]` Simplified `tokio::spawn(async move { client_fut.await })` to `tokio::spawn(QuicSession::connect(...))` in `quic.rs` unit test to clear `clippy::redundant_async_block` under `-D warnings`.
- `[Rule 2 - Missing Critical]` Added explicit ALPN verification (`verify_negotiated_alpn` asserting `protocol == Some(b"modorid/1")`), `Weak<QuicSession>` references inside Lane B pump and heartbeat background tasks (preventing reference-cycle leaks), immediate `*shutdown.borrow()` checks prior to `watch::Receiver::changed().await`, `Drop` wipe/close fail-safe on `QuicSession`, `pending_frame_deadline()` on `VideoReassembler` for precise timer wakeup, and `Option<u64>` tracking for `last_delivered_frame_id` so `frame_id = 0` delivers cleanly.
- `[Rule 2 - Missing Critical]` Added a 2-test unit/loopback smoke suite inside `quic.rs` covering `validate_peer_handshake` (version mismatch, short nonce, fingerprint mismatch) and end-to-end mutual-TLS 1.3 loopback handshake, untrusted peer rejection, dynamic Lane A fragmentation/reassembly, Lane B input delivery, and `zeroize` wipe on disconnect (exercising `build_quic_client_config` / `build_quic_server_config` deferred from Plan 2.1).

## Deferred / Follow-Up Notes
- Full Level 2 integration test matrix (heartbeat replay teardown, 2 s silence timeout / <= 3 s teardown timer, protocol downgrade rejection over live QUIC, 5% packet-loss isolation, Wireshark zero-plaintext check) belongs in Plan 2.4 (`tests/quic_loopback.rs` or equivalent).
- `QuicSession::video_receiver()` relies on caller convention of a single active video consumer per session (documented on the method). If stricter single-consumer enforcement is desired later, it can switch to an `AtomicBool`-guarded `take_video_receiver()`.
- Pre-existing workspace-manifest warnings (`bytes`, `serde`, `serde_json` unused when targeting `-p modorid-transport` alone) are unchanged from Plan 2.1.

## Files Changed
- `desktop-app/crates/modorid-transport/src/datagram.rs` — New module: Lane A constants, `VideoFrameMeta`, `max_fragment_payload_len`, `fragment_video_frame` (no 5-byte stream header, dynamic step-down ensuring `<= max_datagram_bytes`), `ReassemblyEvent`, `ReassemblerStats`, bounded single-slot `VideoReassembler` (stale eviction, metadata consistency check, `MAX_VIDEO_PAYLOAD` enforcement, `awaiting_keyframe` recovery, 100 ms IDR cooldown, `CONFIG` passthrough, `flush_expired`, `pending_frame_deadline`), and 5 unit tests.
- `desktop-app/crates/modorid-transport/src/heartbeat.rs` — New module: `HEARTBEAT_INTERVAL` (`500 ms`), `HEARTBEAT_TIMEOUT` (`2 s`), `TEARDOWN_DEADLINE` (`3 s`), replay-resistant `HeartbeatWatchdog` rejecting `seq == 0` and `seq <= last_peer_seq` with `ReplayDetected` without refreshing `last_peer_seen`, and 3 unit tests.
- `desktop-app/crates/modorid-transport/src/quic.rs` — New module: `QuicSessionStats`, `QuicServer`, `QuicSession` (`InputSender`, `ControlChannel`, `TransportSession` with `TransportSecurityMode::Tls13Pinned`), `QuicVideoReceiver` (`VideoReceiver`), ALPN & peer cert fingerprint validation, post-TLS `Handshake` verification + X25519 DH/HKDF derivation, independent Lane B pump & heartbeat watchdog tasks (`Weak<QuicSession>`), bounded `250 ms` disconnect notice + `25 ms` flush wait, poison-safe `zeroize` wipe on teardown and `Drop`, and 2 tests.
- `desktop-app/crates/modorid-transport/src/lib.rs` — Exported `datagram`, `heartbeat`, `quic` modules and public re-exports.
- `.gsd/phases/2/3-SUMMARY.md` — Execution summary.

## Verification
- `cargo test --manifest-path desktop-app/Cargo.toml -p modorid-transport --lib -- datagram`: ✅ Exit 0 (`5 passed; 0 failed`).
- `cargo test --manifest-path desktop-app/Cargo.toml -p modorid-transport --lib -- heartbeat`: ✅ Exit 0 (`3 passed; 0 failed`).
- `cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-transport --all-targets -- -D warnings`: ✅ Exit 0 (`Finished dev profile in 2.26s`, 0 crate warnings/errors; 3 pre-existing workspace warnings for `bytes`, `serde`, `serde_json`).
- `cargo test --manifest-path desktop-app/Cargo.toml -p modorid-transport` (post-clippy final run): ✅ Exit 0 (`Finished test profile in 3.93s`):
  - Unit tests (`src\lib.rs`): `26 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s` (includes `adb::tests::*`, `tcp::tests::*`, `crypto::tests::*`, `vault::tests::*`, `datagram::tests::*`, `heartbeat::tests::*`, and `quic::tests::*` including `quic_loopback_mutual_pin_split_lane_and_untrusted_rejection`).
  - Integration tests (`tests\loopback.rs`): `4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s` (zero Phase 1 regressions).
  - Doc-tests: `0 passed; 0 failed`.
- `Select-String -Path desktop-app/crates/modorid-transport/src/{datagram,heartbeat,quic}.rs -Pattern '\bunsafe\b'`: ✅ 0 matches.
- `git status --short`: ✅ Only `M desktop-app/crates/modorid-transport/src/lib.rs` and untracked `datagram.rs`, `heartbeat.rs`, `quic.rs` (plus pre-existing untracked `.gsd/phases/2/` and `android-mirroring-blueprint.md`).

## Suggested Commit Messages
1. `feat(phase-2): implement Lane A datagram fragmenter and VideoReassembler`
   - Files: `desktop-app/crates/modorid-transport/src/datagram.rs`
2. `feat(phase-2): implement Lane B replay-resistant HeartbeatWatchdog`
   - Files: `desktop-app/crates/modorid-transport/src/heartbeat.rs`
3. `feat(phase-2): implement split-lane QuicServer, QuicSession, and lib exports`
   - Files: `desktop-app/crates/modorid-transport/src/quic.rs`, `desktop-app/crates/modorid-transport/src/lib.rs`, `.gsd/phases/2/3-SUMMARY.md`
