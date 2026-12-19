---
phase: 1
plan: 3
wave: 2
depends_on:
  - 1
gap_closure: false
files_modified:
  - desktop-app/crates/modorid-core/Cargo.toml
  - desktop-app/crates/modorid-core/src/lib.rs
  - desktop-app/crates/modorid-core/src/h264.rs
  - desktop-app/crates/modorid-core/src/queue.rs
  - desktop-app/crates/modorid-core/src/decoder.rs
  - desktop-app/crates/modorid-core/src/input.rs
  - desktop-app/crates/modorid-core/src/renderer.rs
  - desktop-app/crates/modorid-core/src/shaders/nv12_to_rgba.wgsl
autonomous: true
must_haves:
  truths:
    - "`modorid-core` builds and tests cleanly with zero FFmpeg dev libraries installed; `ffmpeg-next` is strictly gated behind optional Cargo feature `ffmpeg-hw`."
    - "H.264 Annex-B parser splits 3-byte and 4-byte start codes, classifies SPS/PPS/IDR/non-IDR/SEI/AUD NALs, and caches active SPS/PPS config safely."
    - "`LatestFrameQueue` enforces a strict 1-frame drop-oldest cap, reports exact dropped/delivered counts, and stays memory-bounded across thousands of simulated 1080p60 frames."
    - "`InputMapper` maps desktop viewport pixels (including letterbox bars and all 4 edges/corners) to clamped normalized `[0.0, 1.0]` coordinates, ignores `TOUCH_DOWN` in letterbox margins, clamps active drags ending outside bounds to prevent stuck pointers, and maps scroll/keyboard/modifiers."
    - "NV12->RGBA WGSL shader (`nv12_to_rgba.wgsl`) is validated empirically with `naga` (pure Rust, headless, no GPU required), and `wgpu` surface/pipeline config compiles behind feature `wgpu-renderer`."
  artifacts:
    - "desktop-app/crates/modorid-core/Cargo.toml"
    - "desktop-app/crates/modorid-core/src/h264.rs"
    - "desktop-app/crates/modorid-core/src/queue.rs"
    - "desktop-app/crates/modorid-core/src/decoder.rs"
    - "desktop-app/crates/modorid-core/src/input.rs"
    - "desktop-app/crates/modorid-core/src/renderer.rs"
    - "desktop-app/crates/modorid-core/src/shaders/nv12_to_rgba.wgsl"
  key_links:
    - "`modorid-core::input` constructs `modorid_protocol` `InputEvent` values directly (reusing `InputEventType` and `InputModifier`)."
    - "`modorid-core::decoder::VideoDecoder` cleanly decouples `NullTestDecoder`, optional `ffmpeg-hw` `FfmpegDecoder`, and future hardware backends."
---

# Plan 1.3: `modorid-core` — H.264 Parser, 1-Frame Queue, `VideoDecoder`, `InputMapper` & `wgpu` Shader

## Objective
Build the reusable `desktop-app/crates/modorid-core` library containing the H.264 Annex-B NAL parser, bounded 1-frame drop-oldest queue, `VideoDecoder` trait (with `NullTestDecoder` default and optional `ffmpeg-hw` feature gate), edge-accurate desktop `InputMapper`, and `wgpu` renderer pipeline config with a `naga`-validated NV12-to-RGBA WGSL shader.

## Context
Load these files for context:
- `.gsd/SPEC.md`
- `.gsd/ROADMAP.md`
- `desktop-app/Cargo.toml`
- `desktop-app/crates/modorid-protocol/src/lib.rs`
- `protocol-spec/input.fbs`

Toolchain notes:
- FFmpeg dev headers/libs and `libclang` are NOT installed on this machine; `ffmpeg-next` MUST be behind optional Cargo feature `ffmpeg-hw` (default off!).
- Keep default `cargo test` and `cargo clippy` fast and 100% pure Rust on Windows GNU (`x86_64-pc-windows-gnu`).
- `naga` (pure Rust shader compiler used by `wgpu`) validates `nv12_to_rgba.wgsl` headless with zero GPU needed. Put `wgpu` behind optional feature `wgpu-renderer` (and test type-checking `cargo check --features wgpu-renderer` if compatible on Windows GNU; document honestly if `wgpu` requires an extra Windows SDK/driver lib).
- Do NOT modify `desktop-app/Cargo.toml` (glob `members = ["crates/*"]` discovers this crate automatically!).

## Tasks

<task type="auto">
  <name>Create `modorid-core` crate with H.264 Annex-B parser (`h264.rs`) and 1-frame queue (`queue.rs`)</name>
  <files>
    desktop-app/crates/modorid-core/Cargo.toml
    desktop-app/crates/modorid-core/src/lib.rs
    desktop-app/crates/modorid-core/src/h264.rs
    desktop-app/crates/modorid-core/src/queue.rs
  </files>
  <action>
    1. Create `desktop-app/crates/modorid-core/Cargo.toml`:
       - Dependencies: `modorid-protocol = { path = "../modorid-protocol" }`, `thiserror`, `naga` (with `wgsl-in` feature for headless WGSL validation in tests/config).
       - Optional features:
         - `ffmpeg-hw = ["dep:ffmpeg-next"]` (default OFF; `ffmpeg-next` marked `optional = true`).
         - `wgpu-renderer = ["dep:wgpu"]` (default OFF; `wgpu` marked `optional = true`).
       - Verify crate versions resolve cleanly against crates.io with `cargo check`.
    2. Create `desktop-app/crates/modorid-core/src/h264.rs`:
       - `NalUnitType` enum: `NonIdrSlice(1)`, `IdrSlice(5)`, `Sei(6)`, `Sps(7)`, `Pps(8)`, `Aud(9)`, `Other(u8)` parsed via `header & 0x1F`.
       - `NalUnit<'a> { nal_type: NalUnitType, raw: &'a [u8] }` (`raw` excludes start code bytes).
       - `split_annex_b(data: &[u8]) -> Vec<NalUnit<'_>>`: handles both `00 00 01` and `00 00 00 01` start codes, ignores trailing empty segments, never panics on short/malformed slices (e.g., `[0, 0]`, `[0, 0, 1]`, or data without start codes returns empty vec).
       - `SpsPpsCache`: tracks latest SPS and PPS bytes, `is_ready() -> bool`, `update_from_annex_b(&mut self, data: &[u8]) -> bool` (returns true when config changed), `contains_idr(data: &[u8]) -> bool`, `build_config_annex_b() -> Option<Vec<u8>>` emitting `[0,0,0,1] + sps + [0,0,0,1] + pps`.
       - Unit tests covering mixed 3/4-byte start codes, consecutive start codes, truncated input, SPS/PPS caching, and IDR detection.
    3. Create `desktop-app/crates/modorid-core/src/queue.rs`:
       - `LatestFrameQueue<T>` backed by `Mutex<Inner<T>>` + `Condvar` (capacity hard-fixed to **1 frame** for low-latency mirroring!).
       - `push(&self, item: T) -> bool` (returns `true` if an older unread frame was evicted/dropped; increments `dropped_frames`).
       - `try_pop(&self) -> Option<T>` and `pop_timeout(&self, timeout: Duration) -> Option<T>` (returns `None` when closed or timed out).
       - `close(&self)` waking waiting consumers cleanly so window close never deadlocks!
       - `stats(&self) -> QueueStats { enqueued, delivered, dropped, closed }`.
       - Unit tests covering drop-oldest replacement (push A, B, C -> pop gets C, dropped == 2), concurrent producer/consumer wake, `close()` unblocking `pop_timeout`, and high-volume burst (6,000 synthetic frames verifying queue depth never exceeds 1 and `delivered + dropped == enqueued`).
    4. Create `desktop-app/crates/modorid-core/src/lib.rs` re-exporting `h264`, `queue`, `decoder`, `input`, `renderer`.

    AVOID: Unbounded `mpsc` channels or >1 frame buffers because stale frames destroy glass-to-glass latency (`NFR-03`) and grow RAM during stalls (`NFR-02`).
    USE: Explicit 1-slot drop-oldest `LatestFrameQueue<T>` with wake-on-close semantics.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-core --lib -- h264 queue
  </verify>
  <done>`h264` and `queue` modules compile and all unit tests (including 6,000-frame drop-oldest invariant and wake-on-close) pass.</done>
</task>

<task type="auto">
  <name>Implement `VideoDecoder` trait, `NullTestDecoder`, and feature-gated `ffmpeg-hw` adapter (`decoder.rs`)</name>
  <files>
    desktop-app/crates/modorid-core/src/decoder.rs
  </files>
  <action>
    Create `desktop-app/crates/modorid-core/src/decoder.rs`:
    - `PixelFormat`: `Nv12`, `Yuv420p`, `Rgba8`.
    - `DecoderConfig { codec: CodecId, width: u32, height: u32, prefer_hardware: bool }`.
    - `DecodedFrame { width: u32, height: u32, timestamp_us: u64, format: PixelFormat, planes: Vec<Vec<u8>>, strides: Vec<usize> }` with `validate()` checking buffer sizes match format/dimensions.
    - `DecoderError` (`thiserror::Error`): `NotConfigured`, `UnsupportedCodec`, `InvalidBitstream(String)`, `Backend(String)`, `HardwareUnavailable(String)`.
    - `pub trait VideoDecoder: Send`:
      - `fn backend_name(&self) -> &'static str;`
      - `fn configure(&mut self, config: &DecoderConfig, sps_pps: Option<&[u8]>) -> Result<(), DecoderError>;`
      - `fn decode(&mut self, annex_b: &[u8], timestamp_us: u64, is_keyframe: bool) -> Result<Option<DecodedFrame>, DecoderError>;`
      - `fn flush(&mut self) -> Result<(), DecoderError>;`
    - `NullTestDecoder`: default headless implementation requiring zero native libs; tracks configured dimensions, parses Annex-B via `h264::split_annex_b` (updates `SpsPpsCache`, rejects empty payloads cleanly), and emits deterministic synthetic `Nv12` `DecodedFrame` buffers when an IDR/slice arrives (tagged with caller `timestamp_us` so pipeline latency telemetry tests work end-to-end!).
    - `#[cfg(feature = "ffmpeg-hw")] pub mod ffmpeg`: `FfmpegDecoder` implementing `VideoDecoder` using `ffmpeg-next` hardware device context preference (`DXVA2`/`D3D11VA` on Windows, `VAAPI` on Linux, `VideoToolbox` on macOS, with explicit software H.264 fallback flag documented), clearly marked to compile once FFmpeg dev libraries + `libclang` are installed.
    - Unit tests: unconfigured decode returns `Err(NotConfigured)`, empty Annex-B rejected, SPS+PPS+IDR produces valid `Nv12` `DecodedFrame` preserving `timestamp_us`, `flush()` resets cleanly.

    AVOID: Calling `todo!()`/`unimplemented!()` or requiring `ffmpeg-next` in default features.
    USE: Clean `VideoDecoder` trait + working `NullTestDecoder` + cleanly isolated `#[cfg(feature = "ffmpeg-hw")]` module.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-core --lib -- decoder
  </verify>
  <done>`decoder.rs` compiles without FFmpeg installed and all `NullTestDecoder` unit tests pass.</done>
</task>

<task type="auto">
  <name>Implement edge-accurate `InputMapper` (`input.rs`), NV12 WGSL shader, and `wgpu` pipeline config (`renderer.rs`)</name>
  <files>
    desktop-app/crates/modorid-core/src/input.rs
    desktop-app/crates/modorid-core/src/renderer.rs
    desktop-app/crates/modorid-core/src/shaders/nv12_to_rgba.wgsl
  </files>
  <action>
    1. Create `desktop-app/crates/modorid-core/src/input.rs`:
       - `Rect { x: f32, y: f32, width: f32, height: f32 }`.
       - `ViewportMapper::fit(window_w: f32, window_h: f32, video_w: f32, video_h: f32) -> Rect` computing centered aspect-ratio-preserving destination rect (handles portrait phone inside landscape desktop window and vice versa; guards zero/NaN dimensions safely).
       - `InputMapper` holding active `ViewportMapper` rect + `active_drag_pointer: Option<u8>`:
         - `map_pointer_down(x, y, pointer_id, mods, ts_us) -> Option<InputEventSpec>`: returns `None` if `(x, y)` lies outside the mirrored video rect (letterbox bar clicks ignored!); otherwise maps exact edges (`rect.x` -> `0.0`, `rect.x + rect.width - 1.0` -> `1.0`, handling tiny `width == 1` safely) and tracks active pointer.
         - `map_pointer_move(x, y, pointer_id, mods, ts_us) -> Option<InputEventSpec>`: while dragging, **clamps** to `[0.0, 1.0]` even past window edges so edge drags register cleanly; returns `None` when no drag is active (optional hover ignored in Level 1).
         - `map_pointer_up(x, y, pointer_id, mods, ts_us) -> Option<InputEventSpec>`: always emits `TOUCH_UP` clamped to `[0.0, 1.0]` if that pointer is active, clearing active pointer so drags never get stuck!
         - `map_scroll(dx, dy, mods, ts_us) -> Option<InputEventSpec>`: guards `NaN`/infinity, clamps spike deltas to `[-100.0, 100.0]`, ignores `(0.0, 0.0)`.
         - `map_key(key: KeyCode, mods, ts_us) -> Option<InputEventSpec>`: clean portable `KeyCode` enum (`Enter`, `Backspace`, `Escape`, `Tab`, `Home`, `Back`, `ArrowUp/Down/Left/Right`, `Delete`, `Space`, `AsciiChar(char)` / `Android(u32)`) mapped to real Android `KeyEvent` keycodes (`KEYCODE_ENTER = 66`, `KEYCODE_DEL = 67`, `KEYCODE_BACK = 4`, `KEYCODE_HOME = 3`, `KEYCODE_DPAD_*`, `KEYCODE_A = 29..54`, `KEYCODE_0 = 7..16`, etc.) with `InputModifier` flags (`SHIFT`, `CTRL`, `ALT`, `META`, `CAPS_LOCK`).
         - `to_flatbuffers_bytes(&self, ev: &InputEventSpec) -> Result<Vec<u8>, ProtocolError>` calling `modorid_protocol::encode_input_packet`.
       - Exhaustive unit tests: portrait 1080x1920 in 1920x1080 landscape window (verifies left/right letterbox click returns `None`), exact 4-corner coordinates `(0,0)`, `(1,0)`, `(0,1)`, `(1,1)` on video edges, drag starting inside and ending outside window clamped to edge + `TOUCH_UP` released, scroll `NaN`/spike guard, keyboard + modifiers mapping, and `to_flatbuffers_bytes` length `== 48 < 64`!
    2. Create `desktop-app/crates/modorid-core/src/shaders/nv12_to_rgba.wgsl`:
       - Fullscreen triangle vertex shader (3 vertices from `@builtin(vertex_index)`, no vertex buffer needed) + fragment shader sampling `y_tex: texture_2d<f32>` (R8Unorm) and `uv_tex: texture_2d<f32>` (Rg8Unorm) using BT.709 limited-to-full-range conversion returning `vec4<f32>(rgb, 1.0)`.
    3. Create `desktop-app/crates/modorid-core/src/renderer.rs`:
       - `RendererConfig { vsync: bool, present_mode_preference: PresentModePref, target_format: TargetFormat, clear_color: [f64; 4] }` with `low_latency_default()` (`vsync: false` / `Mailbox` or `Immediate` fallback to `Fifo`).
       - `pub const NV12_WGSL_SOURCE: &str = include_str!("shaders/nv12_to_rgba.wgsl");`
       - `validate_nv12_shader() -> Result<(), String>` parsing and validating `NV12_WGSL_SOURCE` with `naga::front::wgsl::parse_str` + `naga::valid::Validator`.
       - `#[cfg(feature = "wgpu-renderer")] pub mod gpu`: real `wgpu` surface/pipeline descriptor builder (`build_nv12_pipeline_layout`, `surface_config_for`, `create_nv12_shader_module`) targeting DX12/Vulkan/Metal/GL without requiring a live window during compile check.
       - Run `cargo check --manifest-path desktop-app/Cargo.toml -p modorid-core --features wgpu-renderer` as a diagnostic check after default tests pass and record its exact outcome honestly in the execution summary.
       - Unit tests verifying `validate_nv12_shader().is_ok()` and `RendererConfig::low_latency_default()`.

    AVOID: Ignoring `TOUCH_UP` when cursor leaves the video rect during a drag (causes stuck touches on Android).
    USE: Clamp active drag `TOUCH_MOVE` / `TOUCH_UP` to `[0.0, 1.0]`, and validate `nv12_to_rgba.wgsl` directly via `naga`.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-core
    cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-core --all-targets -- -D warnings
  </verify>
  <done>`cargo test -p modorid-core` passes (H.264 parser, 1-frame queue, `NullTestDecoder`, edge-accurate `InputMapper`, and `naga` WGSL shader validation), and `cargo clippy -p modorid-core --all-targets -- -D warnings` exits 0.</done>
</task>

## Must-Haves
- [ ] `ffmpeg-next` is strictly optional behind `ffmpeg-hw`; default builds require zero FFmpeg dev libs.
- [ ] `h264::split_annex_b` and `SpsPpsCache` handle 3/4-byte start codes, SPS/PPS, IDR, and malformed buffers safely.
- [ ] `LatestFrameQueue` strictly caps buffered frames at 1 and wakes consumers cleanly on close.
- [ ] `InputMapper` passes 4-corner, letterbox, active-drag clamp, scroll, and Android keycode mapping tests (producing 48 B `< 64 B` `InputPacket` bytes).
- [ ] `nv12_to_rgba.wgsl` passes real `naga` validation, and `wgpu` surface/pipeline config sits cleanly behind `wgpu-renderer`.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] `cargo clippy -p modorid-core --all-targets -- -D warnings` passes with zero warnings
- [ ] Note explicitly in summary if `cargo check -p modorid-core --features wgpu-renderer` was run and its real outcome
