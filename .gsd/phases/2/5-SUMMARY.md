---
phase: 2
plan: 5
completed_at: 2026-12-19
status: complete
---

# Summary: Plan 2.5 — `modorid-desktop` QUIC CLI Integration, Full Workspace Gate & Honest `docs/LEVEL2_CHECKLIST.md`

## Results
- 3/3 tasks completed and verified on `stable-x86_64-pc-windows-gnu` (`rustc 1.100.1`, `cargo 1.100.1`, MSYS2 UCRT64 `gcc`).
- No `git add` or `git commit` executed (per orchestrator git rule — verified files left ready for orchestrator commits).
- `mirror-helper/`, `.gsd/phases/3/`, `.gsd/STATE.md`, `.gsd/ROADMAP.md`, and workspace/crate `Cargo.toml` files untouched.

## Tasks Completed
| Task | Description | Commit | Status |
|------|-------------|--------|--------|
| 1 | Add `RunMode::Quic`, `--pinned-key-hex`, `build_quic_pin_set`, `build_quic_target_addr`, shared `spawn_decoder_worker`/`enqueue_video_frame`, `run_quic_session`, and `--smoke-quic-loopback` to `modorid-desktop` (`src/lib.rs`, `src/main.rs`) | Pending orchestrator commit | ✅ |
| 2 | Add `tests/quic_smoke_e2e.rs` and pass full `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and `protocol-spec/verify_schemas.py` | Pending orchestrator commit | ✅ |
| 3 | Author honest two-section `docs/LEVEL2_CHECKLIST.md` with exact empirically captured host metrics and all hardware/Wireshark/Android-QUIC-bridge gates left `[ ]` | Pending orchestrator commit | ✅ |

## Deviations Applied
- `[Rule 2 - Missing Critical]` Added `build_quic_target_addr(cli)` in `modorid-desktop/src/lib.rs` (reused by `main.rs` and tested in `quic_smoke_e2e.rs`), made `build_transport_config` explicitly refuse `RunMode::Quic` so QUIC can never build a plaintext TCP config, and checked `parse_args(["--mode", "quic", "--pinned-key-hex", ""])` rejects empty pin values.
- `[Rule 2 - Missing Critical]` Added a bounded wait loop (up to `50 ms`, only entered when `session.is_closed() && !session.ephemeral_secrets_wiped()`) inside `run_quic_session` and in the mock server task of `run_smoke_quic_loopback` to avoid a microsecond shutdown race where `shutdown_tx` fires immediately before `secrets.wipe()` executes on the Lane B pump task.
- `[Rule 2 - Missing Critical]` In `run_smoke_quic_loopback()`, added a 5th `2,560 B` Annex-B P-frame and asserted `datagrams_sent > expected_frames`, proving multi-fragment Lane A datagram splitting/reassembly actually executed, and verified `ephemeral_secrets_wiped == true` on both client and server.

## Files Changed
- `desktop-app/crates/modorid-desktop/src/lib.rs` — Added `RunMode::Quic`, `CliConfig::{pinned_key_hex, smoke_quic_loopback}`, `ReceiverStats::ephemeral_secrets_wiped`, `build_quic_target_addr`, `build_quic_pin_set`, shared `spawn_decoder_worker` & `enqueue_video_frame` helpers, `run_quic_session`, and `run_smoke_quic_loopback`; refused `RunMode::Quic` inside `build_transport_config`; preserved all Phase 1 TCP APIs and behavior unchanged.
- `desktop-app/crates/modorid-desktop/src/main.rs` — Handled `--smoke-quic-loopback` and `RunMode::Quic` (fail-closed exit code `2` on missing/invalid `--pinned-key-hex` or host/port; ephemeral session `DeviceIdentity` with stderr notice referencing Phase 4 OS Credential Vault; IPv4/IPv6 wildcard bind; `ctrl_c` clean shutdown; prints `ReceiverStats` including `ephemeral_secrets_wiped`).
- `desktop-app/crates/modorid-desktop/tests/quic_smoke_e2e.rs` — New integration suite (3 tests): `smoke_quic_loopback_end_to_end`, `cli_quic_requires_valid_pinned_key_hex`, and `smoke_quic_loopback_rejects_plaintext_fallback`.
- `docs/LEVEL2_CHECKLIST.md` — Honest two-section Phase 2 checklist recording verified host metrics (`ring 0.17.14`, `quinn 0.11.12`, `rustls 0.23.49`, exact UDP capture/loss/timeout/replay outputs, `79` Rust tests, Clippy, `verify_schemas.py`, Plan 2.2 JVM/DEX summary) and leaving all live Wireshark, real 5% loss, physical untrusted-device, physical cable-pull, Android QUIC bridge, and OS Vault/TEE gates `[ ]`.
- `.gsd/phases/2/5-SUMMARY.md` — Execution summary.

## Verification
- `cargo run --manifest-path desktop-app/Cargo.toml -p modorid-desktop -- --smoke-quic-loopback`: ✅ Exit `0`:
  - `smoke-quic-loopback passed: ReceiverStats { frames_received: 5, frames_decoded: 4, frames_dropped: 0, input_sent: 9, bytes_received: 2968, clean_disconnect: true, ephemeral_secrets_wiped: true }`
- `cargo run --manifest-path desktop-app/Cargo.toml -p modorid-desktop -- --mode quic --host 127.0.0.1`: ✅ Exit `2` (`EXIT_CODE=2`):
  - `error: invalid arguments: --mode quic requires --pinned-key-hex <64-hex-char Ed25519 public key> (CON-04, T-02)`
- `cargo run --manifest-path desktop-app/Cargo.toml -p modorid-desktop -- --smoke-loopback`: ✅ Exit `0` (Phase 1 regression intact):
  - `smoke-loopback passed: ReceiverStats { frames_received: 4, frames_decoded: 3, frames_dropped: 0, input_sent: 9, bytes_received: 336, clean_disconnect: true, ephemeral_secrets_wiped: false }`
- `cargo test --manifest-path desktop-app/Cargo.toml --workspace`: ✅ Exit `0` (**79 passed; 0 failed; 0 ignored**):
  - `modorid-core`: `22 passed` (`0.03s`)
  - `modorid-desktop` (`tests/quic_smoke_e2e.rs`): `3 passed` (`0.20s`)
  - `modorid-desktop` (`tests/smoke_e2e.rs`): `4 passed` (`0.20s`)
  - `modorid-protocol`: `11 passed` (`0.00s`)
  - `modorid-transport` unit tests: `26 passed` (`0.03s`)
  - `modorid-transport` (`tests/loopback.rs`): `4 passed` (`0.00s`)
  - `modorid-transport` (`tests/quic_resilience.rs`): `3 passed` (`5.72s`)
  - `modorid-transport` (`tests/quic_security.rs`): `6 passed` (`0.16s`)
- `cargo clippy --manifest-path desktop-app/Cargo.toml --workspace --all-targets -- -D warnings`: ✅ Exit `0` (`Finished dev profile in 17.07s`, 0 Clippy warnings/errors; 3 pre-existing unused workspace dependency warnings for `bytes`, `serde`, `serde_json`).
- `C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe protocol-spec/verify_schemas.py`: ✅ Exit `0` (`flatc 25.12.19`, all 3 schemas zero-warning, 5/5 `InputPacket` `48 B < 64 B`, 17 definitions / 38 fields zero PII, `ALL CHECKS PASSED`).
- `cargo test --manifest-path desktop-app/Cargo.toml -p modorid-transport --test quic_security -- --nocapture`: ✅ Exit `0` (`6 passed; 0 failed; 0.20s`; `main_pkts=32 (8957 B c2s, 9081 B s2c), hs_pkts=28 (8523 B c2s, 6218 B s2c), total_pkts=60, total_bytes=32779`).
- `cargo test --manifest-path desktop-app/Cargo.toml -p modorid-transport --test quic_resilience -- --nocapture`: ✅ Exit `0` (`3 passed; 0 failed; 6.09s`; 5% loss: `dgrams_sent=243, dgrams_recv=224, dropped_c2s=10, dropped_s2c=19, frames_completed=90 (burst=89), frames_dropped=31, kf_req_sent=14, kf_req_recv=14, idr_sent=14, idr_recv=14, inputs=30/30, max_input_latency_ms=47`; cable pull: `client_elapsed_ms=2349, server_elapsed_ms=2349, HEARTBEAT_TIMEOUT`; replay: `elapsed_ms=15, AUTH_FAILED`).
- `Select-String` checks on `docs/LEVEL2_CHECKLIST.md`: ✅ `True`; `NFR-04`, `NFR-05`, `NFR-06`, `Wireshark`, and `Pending Hardware` all present.
- `git status --short`: Only `modorid-desktop/src/{lib,main}.rs`, `modorid-desktop/tests/quic_smoke_e2e.rs`, `docs/LEVEL2_CHECKLIST.md` changed/created by Plan 2.5 (plus pre-existing untracked `.gsd/phases/2/`, `.gsd/phases/3/`, `android-mirroring-blueprint.md`).

## Deferred / Pending External Gates
- Live Wireshark/Npcap capture over real 5 GHz LAN & Wi-Fi Direct (`NFR-04`).
- Real RF/network 5% packet-loss simulation during live 1080p60 phone mirroring (`NFR-05`).
- Physical untrusted-device rejection (`REQ-08`, `T-02`) and physical cable-pull / Wi-Fi toggle timer (`NFR-06`).
- Android QUIC transport bridge (Rust `modorid-transport` via JNI/UniFFI or Gradle QUIC lib) and JCA `Ed25519` provider for Android API 26–32 (Phases 3–4).
- OS Credential Vault (`Windows DPAPI` / macOS Keychain / Linux Secret Service) & `AndroidKeyStore` TEE/StrongBox adapters (`CON-03`, Phases 3–4).

## Suggested Commit Messages
1. `feat(phase-2): add QUIC mode, pinned-key enforcement, and smoke-quic-loopback to modorid-desktop`
   - Files: `desktop-app/crates/modorid-desktop/src/lib.rs`, `desktop-app/crates/modorid-desktop/src/main.rs`
2. `test(phase-2): add modorid-desktop QUIC loopback and fail-closed CLI tests`
   - Files: `desktop-app/crates/modorid-desktop/tests/quic_smoke_e2e.rs`
3. `docs(phase-2): add honest LEVEL2_CHECKLIST.md and Plan 2.5 summary`
   - Files: `docs/LEVEL2_CHECKLIST.md`, `.gsd/phases/2/5-SUMMARY.md`
