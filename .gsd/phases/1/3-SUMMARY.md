---
phase: 1
plan: 3
completed_at: 2026-12-19T01:00:00Z
duration_minutes: 6
---

# Summary: `modorid-core` — H.264 Parser, 1-Frame Queue, `VideoDecoder`, `InputMapper` & `wgpu` Shader

## Results
- 3/3 tasks completed and verified cleanly.
- 22/22 unit tests in `modorid-core` passed (default features, zero FFmpeg dev libraries required).
- `cargo clippy -p modorid-core --all-targets -- -D warnings` exited 0 (both default features and `--features wgpu-renderer`).
- Diagnostic `cargo check -p modorid-core --features wgpu-renderer` exited 0 cleanly on `stable-x86_64-pc-windows-gnu`.
- `ffmpeg-next` remains strictly optional behind `--features ffmpeg-hw` (not compiled on this machine because FFmpeg dev headers/libs and `libclang` are absent).
- No `git add` or `git commit` run (per orchestrator git rule); orchestrator commits verified files.

## Tasks Completed
| Task | Description | Commit | Status |
|------|-------------|--------|--------|
| 1 | Create `modorid-core` crate with H.264 Annex-B parser (`h264.rs`) and 1-frame queue (`queue.rs`) | pending (orchestrator) | ✅ |
| 2 | Implement `VideoDecoder` trait, `NullTestDecoder`, and feature-gated `ffmpeg-hw` adapter (`decoder.rs`) | pending (orchestrator) | ✅ |
| 3 | Implement edge-accurate `InputMapper` (`input.rs`), NV12 WGSL shader, and `wgpu` pipeline config (`renderer.rs`) | pending (orchestrator) | ✅ |

## Files Changed
- `desktop-app/crates/modorid-core/Cargo.toml` — New crate manifest depending on `modorid-protocol`, `thiserror`, `naga = "31.0.1"` (`wgsl-in`), with optional `ffmpeg-hw` (`ffmpeg-next = "9.1.0"`) and `wgpu-renderer` (`wgpu = "31.0.1"`).
- `desktop-app/crates/modorid-core/src/lib.rs` — Re-exports `decoder`, `h264`, `input`, `queue`, and `renderer`.
- `desktop-app/crates/modorid-core/src/h264.rs` — `NalUnitType`, `NalUnit`, `split_annex_b` (3/4-byte start codes, leading zeros, consecutive start codes, truncated input safety), and `SpsPpsCache` (`is_ready`, `update_from_annex_b`, `contains_idr`, `build_config_annex_b`).
- `desktop-app/crates/modorid-core/src/queue.rs` — `LatestFrameQueue<T>` (hard 1-frame drop-oldest cap, `push`, `try_pop`, `pop_timeout`, `close` wake-all + drop unread slot, `stats`) with 6,000-frame conservation and wake-on-close tests.
- `desktop-app/crates/modorid-core/src/decoder.rs` — `PixelFormat`, `DecoderConfig`, `DecodedFrame` with overflow-safe `validate()`, `DecoderError`, `VideoDecoder` trait, pure-Rust `NullTestDecoder`, and `#[cfg(feature = "ffmpeg-hw")] pub mod ffmpeg` (`FfmpegDecoder` with `D3D11VA/DXVA2`, `VAAPI`, `VideoToolbox` preference and explicit `allow_software_fallback`).
- `desktop-app/crates/modorid-core/src/input.rs` — `Rect`, `ViewportMapper::fit`, `KeyCode` mapped to Android `KeyEvent` codes, `InputEventSpec`, and `InputMapper` (letterbox exclusion, 4-corner `[0.0, 1.0]` mapping, active-drag clamping and release outside window bounds, scroll `NaN`/spike clamping, `to_flatbuffers_bytes` emitting 48 B `< 64 B` `InputPacket`).
- `desktop-app/crates/modorid-core/src/shaders/nv12_to_rgba.wgsl` — Fullscreen CCW triangle vertex shader and ITU-R BT.709 limited-to-full-range NV12 (`R8Unorm` Y + `Rg8Unorm` UV) fragment shader.
- `desktop-app/crates/modorid-core/src/renderer.rs` — `PresentModePref`, `TargetFormat`, `RendererConfig::low_latency_default()`, `NV12_WGSL_SOURCE`, headless `naga` `validate_nv12_shader()`, and `#[cfg(feature = "wgpu-renderer")] pub mod gpu` (`select_present_mode`, `surface_config_for`, `create_nv12_shader_module`, `build_nv12_pipeline_layout`).
- `desktop-app/Cargo.lock` — Updated automatically by Cargo when locking `modorid-core` dependencies (`desktop-app/Cargo.toml` was left untouched).

## Deviations Applied
- [Rule 1 - Bug / Lint] `cargo clippy -- -D warnings` on Rust 1.100.1 flagged `clippy::collapsible_match` in `h264.rs` (`SpsPpsCache::update_from_annex_b`) and `clippy::manual_is_multiple_of` in `queue.rs` (test loop). Collapsed both `Sps`/`Pps` arms with match guards and switched `count % 50 == 0` to `count.is_multiple_of(50)`.
- [Rule 3 - API Adaptation] Inspected downloaded `wgpu 31.0.1` crate signatures before writing `renderer.rs::gpu`: used `bind_group_layouts: &[Option<&BindGroupLayout>]` and `immediate_size: 0` on `PipelineLayoutDescriptor`, plus `color_space: wgpu::SurfaceColorSpace::Auto` on `SurfaceConfiguration`.
- [Environment Note] `#[cfg(feature = "ffmpeg-hw")]` (`FfmpegDecoder`) was NOT compile-checked because FFmpeg dev libraries and `libclang` are not installed on this machine; hardware device context probing remains deferred to the FFmpeg-enabled build environment.

## Deferred / Out-of-Scope Notes
- Workspace manifest `desktop-app/Cargo.toml` emits 5 pre-existing `cargo::unused_workspace_dependencies` warnings (`bytes`, `serde`, `serde_json`, `tokio`, `tracing`) — untouched per scope guard.
- Full runtime FFmpeg hardware device context probing (`AV_HWDEVICE_TYPE_*` for `D3D11VA`/`DXVA2`/`VAAPI`/`VideoToolbox`) inside `FfmpegDecoder` is left for a machine with FFmpeg dev libraries + `libclang`.

## Verification
All commands executed on `stable-x86_64-pc-windows-gnu` (`rustc 1.100.1`, `cargo 1.100.1`):

1. **Task 1 — `cargo test --manifest-path desktop-app/Cargo.toml -p modorid-core --lib -- h264 queue`**
   - Result: ✅ Exit 0 — `10 passed; 0 failed; 0 ignored; finished in 0.04s` (all 6 `h264` tests + all 4 `queue` tests).
2. **Task 2 — `cargo test --manifest-path desktop-app/Cargo.toml -p modorid-core --lib -- decoder`**
   - Result: ✅ Exit 0 — `4 passed; 0 failed; 0 ignored; 10 filtered out; finished in 0.00s`.
3. **Task 3 — `cargo test --manifest-path desktop-app/Cargo.toml -p modorid-core` (re-run after clippy fixes)**
   - Result: ✅ Exit 0 — `22 passed; 0 failed; 0 ignored; finished in 0.04s` (`0` doc-tests).
4. **Clippy (default features) — `cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-core --all-targets -- -D warnings`**
   - Result: ✅ Exit 0 — `Finished dev profile [unoptimized + debuginfo] target(s) in 0.59s` (zero warnings in `modorid-core`; only the 5 pre-existing workspace manifest unused-dependency warnings).
5. **Diagnostic `wgpu-renderer` check — `cargo check --manifest-path desktop-app/Cargo.toml -p modorid-core --features wgpu-renderer`**
   - Result: ✅ Exit 0 — `Finished dev profile [unoptimized + debuginfo] target(s) in 1m 07s` (compiled cleanly against `wgpu 31.0.1` + `windows 0.62.2` on Windows GNU with zero extra SDK/driver libs required).
6. **Clippy (`wgpu-renderer` feature) — `cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-core --all-targets --features wgpu-renderer -- -D warnings`**
   - Result: ✅ Exit 0 — `Finished dev profile [unoptimized + debuginfo] target(s) in 0.99s`.
7. **Scope guard — `git status --short`**
   - Result: ✅ Only `desktop-app/Cargo.lock` (modified) and `desktop-app/crates/modorid-core/` (untracked) touched in repo sources; `mirror-helper/`, `modorid-protocol/`, `modorid-transport/`, `desktop-app/Cargo.toml`, `.gsd/STATE.md`, and `.gsd/ROADMAP.md` were NOT modified.

## Suggested Commit Messages
- Single plan commit:
  - `feat(phase-1): add modorid-core h264 parser, 1-frame queue, decoder, input mapper, and wgpu nv12 shader`
- Or per-task commits (if splitting):
  - `feat(phase-1): add modorid-core h264 annex-b parser and 1-frame drop-oldest queue`
  - `feat(phase-1): add VideoDecoder trait, NullTestDecoder, and optional ffmpeg-hw adapter`
  - `feat(phase-1): add edge-accurate InputMapper, naga-validated NV12 WGSL shader, and optional wgpu pipeline`
