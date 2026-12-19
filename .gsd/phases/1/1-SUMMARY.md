---
phase: 1
plan: 1
completed_at: 2026-12-19T00:53:00Z
---

# Summary: Plan 1.1 — Wire Framing Spec, `.gitignore` Hygiene & `modorid-protocol` Crate

## Results
- 3/3 tasks completed
- All verifications passed (`verify_schemas.py`, `git check-ignore`, `cargo test -p modorid-protocol`, `cargo clippy -p modorid-protocol --all-targets -- -D warnings`)
- Phase 0 `protocol-spec/{video,input,control}.fbs` untouched
- No `git add` / `git commit` executed (deferred to orchestrator per Wave 1 instructions)

## Tasks Completed
| Task | Description | Commit | Status |
|------|-------------|--------|--------|
| 1 | Update `.gitignore` and lock `protocol-spec/FRAMING.md` | pending-orchestrator-commit | ✅ |
| 2 | Scaffold `desktop-app/` Cargo workspace and generate `flatc --rust` bindings | pending-orchestrator-commit | ✅ |
| 3 | Implement `framing.rs`, verified codec builders in `modorid-protocol`, and exhaustive unit tests | pending-orchestrator-commit | ✅ |

## Suggested Orchestrator Commit Messages
1. `docs(phase-1): lock 5-byte stream frame envelope and ignore build artifacts`
   - `.gitignore`, `protocol-spec/FRAMING.md`
2. `chore(phase-1): scaffold desktop-app cargo workspace and flatc rust bindings`
   - `desktop-app/.gitkeep` (deleted), `desktop-app/Cargo.toml`, `desktop-app/Cargo.lock`, `desktop-app/crates/modorid-protocol/Cargo.toml`, `desktop-app/crates/modorid-protocol/src/generated/{mod,video_generated,input_generated,control_generated}.rs`
3. `feat(phase-1): implement framing and verified modorid-protocol codec with tests`
   - `desktop-app/crates/modorid-protocol/src/framing.rs`, `desktop-app/crates/modorid-protocol/src/lib.rs`

## Files Changed
- `.gitignore` — Added `mirror-helper/.gradle/`, `mirror-helper/out/`, and `desktop-app/target/`; kept `desktop-app/Cargo.lock` tracked.
- `protocol-spec/FRAMING.md` — Locked exact 5-byte big-endian envelope (`[1B channel_id][4B BE payload_len][unprefixed payload]`), channel IDs (`0x01`/`0x02`/`0x03`), hard pre-allocation bounds (`4 MiB` / `63 B` / `4 KiB`), fail-closed validation rules (including Java signed-`int` check and `< 8` B guard), `PROTOCOL_VERSION = 1`, Phase 2 QUIC split-lane continuity, and Level 1 `127.0.0.1` loopback security note (`CON-04`).
- `desktop-app/.gitkeep` — Removed placeholder file.
- `desktop-app/Cargo.toml` — Added pure-Rust Cargo workspace (`resolver = "2"`, `members = ["crates/*"]`, `exclude = ["src-tauri"]`), `[workspace.package]`, and `[workspace.dependencies]` pinning `flatbuffers = "25.12.19"` to match `flatc 25.12.19`.
- `desktop-app/Cargo.lock` — Generated lockfile (10 packages, pure Rust, zero C/FFmpeg dependencies) building cleanly on `stable-x86_64-pc-windows-gnu`.
- `desktop-app/crates/modorid-protocol/Cargo.toml` — Lean protocol crate depending only on `flatbuffers` and `thiserror`.
- `desktop-app/crates/modorid-protocol/src/generated/video_generated.rs` — Generated via `flatc --rust` (`25.12.19`).
- `desktop-app/crates/modorid-protocol/src/generated/input_generated.rs` — Generated via `flatc --rust` (`25.12.19`).
- `desktop-app/crates/modorid-protocol/src/generated/control_generated.rs` — Generated via `flatc --rust` (`25.12.19`).
- `desktop-app/crates/modorid-protocol/src/generated/mod.rs` — Scoped `#![allow(unused_imports, dead_code, non_snake_case, non_camel_case_types, clippy::all)]` strictly to generated modules.
- `desktop-app/crates/modorid-protocol/src/framing.rs` — Implemented `Channel`, `FrameHeader`, `FramingError`, `encode_frame`, `read_frame_sync` (header bounds verified before allocation), constants, and 5 unit tests.
- `desktop-app/crates/modorid-protocol/src/lib.rs` — Implemented `ProtocolError`, `VideoFrameInput`, `DeviceCaps`, verified `encode_*`/`decode_*` helpers with `VerifierOptions` + `file_identifier` checks + explicit union discriminant check, and 6 unit tests (including embedded 48-byte golden `flatc --binary` `KEY` vector generated in `%TEMP%` and cleaned up).

## Deviations Applied
- **[Rule 1 - Bug]** Added `MIN_FLATBUFFER_LEN = 8` guard before calling `*_buffer_has_identifier(bytes)` in `decode_video_frame`, `decode_input_packet`, and `decode_control_message`. Empirical test caught a panic in `flatbuffers-25.12.19` (`src/table.rs:92:9`) when passed `< 8`-byte slices. Added a 7-byte truncation case alongside the 3-byte case.
- **[Rule 1 - Test Alignment]** Updated `ControlMessage` negative test after empirical run showed `flatbuffers` generated verifier already rejects `ControlPayload::NONE` with `InvalidFlatBuffer`. Retained the explicit discriminant match guard in `decode_control_message` and added a test with unknown discriminant `ControlPayload(99)` (which slips past the generated `_ => Ok(())` arm) proving `MissingRequiredPayload` rejects it.
- **[Rule 3 - Clippy]** Converted `verifier_opts` from `Default::default()` + field assignment to struct literal with `..Default::default()` to pass `clippy::field_reassign_with_default` under `-D warnings`.
- **[API Ergonomics / Safety]** Used `VideoFrameInput<'a>` and `Result<Vec<u8>, ProtocolError>` for `encode_video_frame` (and `Result` for `encode_control_*`) so oversized payloads fail closed without panicking and zero `clippy::too_many_arguments` allows are needed. Added `FramingError::Io(#[from] io::Error)` alongside the 5 named variants for non-EOF I/O errors in `read_frame_sync`.
- **[Toolchain]** `verify_schemas.py` required prepending `C:\Users\Acer\AppData\Local\Microsoft\WinGet\Packages\Google.flatbuffers_Microsoft.Winget.Source_8wekyb3d8bbwe` to `$env:PATH`.

## Deferred / Notes for Later Waves
- **Cargo 1.100.1 `unused_workspace_dependencies` warnings:** `desktop-app/Cargo.toml` triggers 5 manifest warnings for `bytes`, `serde`, `serde_json`, `tokio`, and `tracing` because Wave 2 crates (`modorid-core`, `modorid-transport`) do not exist yet. Retained intentionally so Wave 2 executors can run in parallel without editing `desktop-app/Cargo.toml`; these warnings will clear as Wave 2 crates inherit them.
- **Note on `desktop-app/target/` `*.bin` files:** Incremental rustc cache creates `*.bin` files inside gitignored `desktop-app/target/debug/incremental/`. Zero `*.bin` files exist outside `desktop-app/target/`.

## Verification Evidence

### Task 1
- `flatc` version: `flatc version 25.12.19`
- `protocol-spec/verify_schemas.py` (exit 0):
  - `OK: PII detector self-check passed (6 flagged, 3 allowed)`
  - `OK: compiled all 3 schemas individually (--schema --binary, --jsonschema) and together (--rust) with zero warnings`
  - `TOUCH_DOWN/TOUCH_MOVE/TOUCH_UP/SCROLL/KEY: unprefixed=48 B, size_prefixed=48 B (< 64 B)`
  - `OK: VideoFrame round-trip verified (size=88 B)`
  - `OK: ControlMessage(Handshake) round-trip verified (size=208 B)`
  - `OK: ControlMessage(Heartbeat) round-trip verified (size=72 B)`
  - `OK: parsed all 9 required definitions (17 total definitions, 38 fields inspected); zero PII/credential fields`
  - `ALL CHECKS PASSED`
- `git check-ignore -v desktop-app/target/x.rlib mirror-helper/.gradle/x mirror-helper/out/x` (exit 0):
  - `.gitignore:27:desktop-app/target/	desktop-app/target/x.rlib`
  - `.gitignore:21:mirror-helper/.gradle/	mirror-helper/.gradle/x`
  - `.gitignore:22:mirror-helper/out/	mirror-helper/out/x`
- `Test-Path protocol-spec/FRAMING.md` → `True`

### Task 2
- `rustc -vV`: `rustc 1.100.1 (20ddd0171 2026-11-25)`, host `x86_64-pc-windows-gnu`, LLVM `23.1.5`
- `cargo --version`: `cargo 1.100.1 (3acc79c0c 2026-11-05)`
- `flatc --rust -o desktop-app/crates/modorid-protocol/src/generated protocol-spec/video.fbs protocol-spec/input.fbs protocol-spec/control.fbs` → exit 0
- `desktop-app/.gitkeep` exists → `False`; `{video,input,control}_generated.rs` exist → `True,True,True`
- `desktop-app/Cargo.lock` exists → `True`

### Task 3
- Golden `flatc 25.12.19 --binary` `InputPacket(KEY)` vector generated in temp dir (cleaned up): `48` bytes, bytes `4..8` = `[77, 73, 78, 80]` (`"MINP"`), decoded cleanly in Rust.
- `cargo test --manifest-path desktop-app/Cargo.toml -p modorid-protocol -- --nocapture` (exit 0):
  - `InputPacket(TOUCH_DOWN): 48 bytes`
  - `InputPacket(TOUCH_MOVE): 48 bytes`
  - `InputPacket(TOUCH_UP): 48 bytes`
  - `InputPacket(SCROLL): 48 bytes`
  - `InputPacket(KEY): 48 bytes`
  - `test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s`
  - `Doc-tests modorid_protocol: 0 passed; 0 failed`
- `cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-protocol --all-targets -- -D warnings` (exit 0):
  - Zero warnings/errors in `modorid-protocol` (only the 5 deferred `cargo::unused_workspace_dependencies` manifest warnings in `desktop-app/Cargo.toml`).
- `git status --short`: Only plan-scoped files modified/created by this executor (plus concurrent Wave 1 `mirror-helper/` files untouched by this executor, and pre-existing untracked `android-mirroring-blueprint.md`). `.gsd/STATE.md`, `.gsd/ROADMAP.md`, and `protocol-spec/*.fbs` untouched.
