---
phase: 1
plan: 7
completed_at: 2026-12-19T01:12:00Z
duration_minutes: 8
---

# Summary: Plan 1.7 — `modorid-desktop` Receiver Binary, E2E Smoke Test & Level 1 Checklist

## Results
- 3/3 tasks completed and verified cleanly on host toolchain (`rustc`/`cargo 1.100.1`, `stable-x86_64-pc-windows-gnu`).
- `modorid-desktop --smoke-loopback` passes end-to-end TCP loopback (`Handshake`, SPS/PPS + IDR + P-frame decoding via `LatestFrameQueue` + `NullTestDecoder`, 9 edge/clamp/scroll/Enter `InputPacket`s, and server-verified `DisconnectNotice(USER_CLOSED)`).
- Non-loopback LAN targets fail closed with exit code `2` unless `--mode lan-dev --insecure-lan-dev-only` is explicitly supplied (`CON-04`).
- `cargo test --workspace` passed **49 passed; 0 failed; 0 ignored** (including the synthetic 6,000-frame 1080p60 queue soak and an idle-gap decoder regression test).
- `cargo clippy --workspace --all-targets -- -D warnings` passed with zero Clippy warnings/errors.
- `protocol-spec/verify_schemas.py` passed with `flatc 25.12.19` zero warnings and zero PII/credential fields.
- `docs/LEVEL1_CHECKLIST.md` cleanly separates host-verified automated checks from unchecked hardware / optional-dependency (`ffmpeg-hw`, `wgpu-renderer`, physical Android device, `NFR-02`, `NFR-03`) gates — zero fake passes.
- No `git add` or `git commit` executed (deferred to orchestrator per instructions).

## Tasks Completed
| Task | Description | Status | Suggested Commit |
|------|-------------|--------|------------------|
| 1 | Implement `modorid-desktop` library and CLI binary (`--smoke-loopback`, USB/LAN policy, clean shutdown) | ✅ Verified | `feat(phase-1): implement modorid-desktop receiver library and CLI` |
| 2 | Add `tests/smoke_e2e.rs` (including 6,000-frame queue soak & idle-gap regression) and run full workspace checks | ✅ Verified | `test(phase-1): add modorid-desktop E2E smoke and 6000-frame queue soak tests` |
| 3 | Author honest `docs/LEVEL1_CHECKLIST.md` (host-verified vs pending hardware/FFmpeg gates) | ✅ Verified | `docs(phase-1): add honest Level 1 verification checklist` |

## Deviations Applied
- `[Rule 1 - Bug]` **Fixed decoder worker thread premature exit on `pop_timeout`:**
  `run_session` initially used `while let Some(frame) = consumer_queue.pop_timeout(CONSUMER_POLL_TIMEOUT)` (25 ms), which exited the decoder thread on any brief idle gap instead of checking `consumer_queue.is_closed()`. This caused `smoke_loopback_end_to_end` to stall for the full 5 s `SMOKE_TIMEOUT` (`finished in 5.05s`) with 1 frame left unconsumed (`frames_decoded: 2, frames_dropped: 1`). Fixed to loop continuously until `consumer_queue.is_closed()`, dropping `smoke_e2e.rs` runtime to `0.18s` (`frames_received: 4, frames_decoded: 3, frames_dropped: 0`). Added regression test `session_decoder_survives_idle_gap_between_frames`.
- `[Rule 1 - Bug]` **Relaxed `run_smoke_loopback` queue wait predicate for drop-oldest safety:**
  Replaced `q_stats.delivered >= 3` with `q_stats.delivered >= 1 && q_stats.delivered + q_stats.dropped >= q_stats.enqueued` so the loopback smoke test never stalls for 5 s if OS scheduling evicts a frame under load.

## Files Changed
- `desktop-app/crates/modorid-desktop/Cargo.toml` (new) — Wires `modorid-core`, `modorid-protocol`, `modorid-transport`, `tokio` (adding `signal`), `thiserror`, `tracing`; forwards optional `ffmpeg-hw` and `wgpu-renderer` features.
- `desktop-app/crates/modorid-desktop/src/lib.rs` (new) — `RunMode`, `CliConfig`, hand-parsed `parse_args`, fail-closed `build_transport_config` (`CON-04`, also rejecting non-loopback in `usb` mode even if `--insecure-lan-dev-only` is passed), `ReceiverStats`, `EncodedFrame`, `run_session` (SPS/PPS caching attached to keyframes/config changes, 1-frame `LatestFrameQueue`, blocking decoder worker surviving idle gaps, clean `DisconnectNotice(USER_CLOSED)` teardown), and `run_smoke_loopback`.
- `desktop-app/crates/modorid-desktop/src/main.rs` (new) — CLI entrypoint supporting `--mode`, `--host`, `--port`, `--adb-serial` (with `AdbForwardGuard` setup & cleanup), `--insecure-lan-dev-only`, `--smoke-loopback`, `--help`, and `Ctrl-C` shutdown wiring.
- `desktop-app/crates/modorid-desktop/tests/smoke_e2e.rs` (new) — 4 tests: `smoke_loopback_end_to_end`, `session_decoder_survives_idle_gap_between_frames`, `synthetic_6000_frame_queue_soak_bounded`, and `cli_refuses_insecure_lan_by_default`.
- `desktop-app/Cargo.lock` (updated by Cargo) — Added `modorid-desktop` and `tokio/signal` transitive crates (`errno v0.3.15`, `signal-hook-registry v1.4.9`).
- `docs/LEVEL1_CHECKLIST.md` (new) — Separates empirically host-verified automated checks (`[x]`) from pending FFmpeg/`wgpu`/physical-device Level 1 gates (`[ ]`) with exact PowerShell/ADB commands.

## Verification
- **CLI `--smoke-loopback`:** ✅ Passed (exit `0`)
  ```text
  smoke-loopback passed: ReceiverStats { frames_received: 4, frames_decoded: 3, frames_dropped: 0, input_sent: 9, bytes_received: 336, clean_disconnect: true }
  ```
- **CLI fail-closed `CON-04` (`--mode lan-dev --host 192.168.1.99`):** ✅ Passed refusal check (`EXIT_CODE=2`)
  ```text
  error: refusing plaintext non-loopback address 192.168.1.99:27183; Level 2 QUIC/TLS 1.3 required (CON-04)
  ```
- **Workspace tests (`cargo test --manifest-path desktop-app/Cargo.toml --workspace`):** ✅ Passed (exit `0`)
  - `modorid-core`: `22 passed; 0 failed` (`0.04s`)
  - `modorid-desktop` unit (`lib.rs`, `main.rs`): `0 passed; 0 failed`
  - `modorid-desktop` integration (`tests/smoke_e2e.rs`): `4 passed; 0 failed` (`0.18s`)
  - `modorid-protocol`: `11 passed; 0 failed` (`0.00s`)
  - `modorid-transport`: `8 unit + 4 loopback passed; 0 failed` (`0.01s`)
  - Doc-tests: `0 passed; 0 failed`
  - Total: **49 passed; 0 failed; 0 ignored**
- **Workspace Clippy (`cargo clippy --manifest-path desktop-app/Cargo.toml --workspace --all-targets -- -D warnings`):** ✅ Passed (exit `0`, zero Clippy warnings/errors)
- **Phase 0 schema regression (`protocol-spec/verify_schemas.py` with WinGet `flatc 25.12.19` prepended to `PATH`):** ✅ Passed (`ALL CHECKS PASSED`)
- **`docs/LEVEL1_CHECKLIST.md` content check:** ✅ Passed (`Test-Path` = `True`; matched `NFR-02`, `NFR-03`, `ffmpeg-hw`, `mirror-helper.jar`).

## Scope Check
- Untouched as required: `desktop-app/Cargo.toml`, `desktop-app/src-tauri/`, `mirror-helper/`, `.gsd/STATE.md`, `.gsd/ROADMAP.md`.
- Note: `git status --short` showed pre-existing untracked `desktop-app/src-tauri/`, `.gsd/phases/1/`, and `android-mirroring-blueprint.md` (not modified by this plan).

## Deferred
- Pre-existing Cargo manifest warnings for unused workspace dependencies `bytes`, `serde`, and `serde_json` in `desktop-app/Cargo.toml` (left untouched per scope guard; expected to be consumed by later Tauri/logging crates or pruned).
- `flatc` was not on the default subshell `PATH` (`verify_schemas.py` initially exited `1` until WinGet's `Google.flatbuffers` directory was prepended); documented in `docs/LEVEL1_CHECKLIST.md`.
- Optional `ffmpeg-hw` / `wgpu-renderer` compilation checks and all physical Android device gates (`NFR-02` 10-min 1080p60 soak, `NFR-03` glass-to-glass latency, edge-to-edge physical input, clean physical window-close disconnect, `SurfaceControl`/`MediaCodec`/`Shizuku` live checks, and `docs/CHIPSET_MATRIX.md` measurements) remain honestly `[ ]` pending in `docs/LEVEL1_CHECKLIST.md`.

## Suggested Commit Sequence (for Orchestrator)
1. `git add desktop-app/Cargo.lock desktop-app/crates/modorid-desktop/Cargo.toml desktop-app/crates/modorid-desktop/src/lib.rs desktop-app/crates/modorid-desktop/src/main.rs` -> `git commit -m "feat(phase-1): implement modorid-desktop receiver library and CLI"`
2. `git add desktop-app/crates/modorid-desktop/tests/smoke_e2e.rs` -> `git commit -m "test(phase-1): add modorid-desktop E2E smoke and 6000-frame queue soak tests"`
3. `git add docs/LEVEL1_CHECKLIST.md` -> `git commit -m "docs(phase-1): add honest Level 1 verification checklist"`
