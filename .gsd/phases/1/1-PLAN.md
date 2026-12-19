---
phase: 1
plan: 1
wave: 1
depends_on: []
gap_closure: false
files_modified:
  - .gitignore
  - protocol-spec/FRAMING.md
  - desktop-app/.gitkeep
  - desktop-app/Cargo.toml
  - desktop-app/crates/modorid-protocol/Cargo.toml
  - desktop-app/crates/modorid-protocol/src/lib.rs
  - desktop-app/crates/modorid-protocol/src/framing.rs
  - desktop-app/crates/modorid-protocol/src/generated/mod.rs
autonomous: true
must_haves:
  truths:
    - "Cross-language 5-byte wire frame envelope (`[1B channel][4B BE len][payload]`) is locked in `protocol-spec/FRAMING.md` without modifying Phase 0 `.fbs` schemas."
    - "`desktop-app/` is a valid Cargo workspace using `members = [\"crates/*\"]` and `exclude = [\"src-tauri\"]`, building cleanly with zero C/FFmpeg dependencies on Windows GNU or MSVC."
    - "`modorid-protocol` compiles real `flatc --rust` generated bindings from `protocol-spec/{video,input,control}.fbs` with zero warnings in handwritten code."
    - "Every `InputEventType` variant serializes as `InputPacket` to strictly `< 64` bytes (expected 48 B) and round-trips through strict FlatBuffers verification."
    - "Framing and decoder functions reject unknown channel IDs, zero-length payloads, wrong `file_identifier`, malformed buffers, and oversized messages (`INPUT >= 64 B`, `CONTROL > 4096 B`, `VIDEO > 4 MiB`) before allocating."
    - "`.gitignore` excludes `desktop-app/target/`, `mirror-helper/.gradle/`, and `mirror-helper/out/`."
  artifacts:
    - "protocol-spec/FRAMING.md"
    - "desktop-app/Cargo.toml"
    - "desktop-app/crates/modorid-protocol/Cargo.toml"
    - "desktop-app/crates/modorid-protocol/src/framing.rs"
    - "desktop-app/crates/modorid-protocol/src/lib.rs"
    - "desktop-app/crates/modorid-protocol/src/generated/video_generated.rs"
    - "desktop-app/crates/modorid-protocol/src/generated/input_generated.rs"
    - "desktop-app/crates/modorid-protocol/src/generated/control_generated.rs"
  key_links:
    - "`protocol-spec/verify_schemas.py` still passes untouched after adding `protocol-spec/FRAMING.md`."
    - "`modorid-protocol` validates `MVID`, `MINP`, and `MCTL` file identifiers matching `protocol-spec/*.fbs`."
---

# Plan 1.1: Wire Framing Spec, `.gitignore` Hygiene & `modorid-protocol` Crate

## Objective
Lock the canonical 5-byte cross-language stream frame envelope shared by Rust (`desktop-app/`) and Java (`mirror-helper/`), update `.gitignore` for the new Cargo workspace and Gradle artifacts, scaffold the `desktop-app/` Cargo workspace (`members = ["crates/*"]`), and build the reusable `modorid-protocol` crate wrapping real `flatc --rust` generated bindings with strict verification and framing bounds checks.

## Context
Load these files for context:
- `.gsd/SPEC.md`
- `.gsd/ROADMAP.md`
- `.gitignore`
- `protocol-spec/video.fbs`
- `protocol-spec/input.fbs`
- `protocol-spec/control.fbs`
- `docs/THREAT_MODEL.md` (sections 3.4 & 5 — strict bounds verification `T-06`)

Toolchain notes:
- `flatc 25.12.19` is at `C:\Users\Acer\AppData\Local\Microsoft\WinGet\Packages\Google.flatbuffers_Microsoft.Winget.Source_8wekyb3d8bbwe\flatc.exe`.
- `Python 3.14.2` is at `C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe` (bare `python` hits the Store alias stub).
- `rustc` / `cargo` may need `$env:USERPROFILE\.cargo\bin` and `C:\msys64\ucrt64\bin` appended if the subshell inherited a stale `PATH`; NO MSVC `cl.exe` is installed, so keep default dependencies 100% pure Rust (no C build scripts, no `ffmpeg-next`).
- Do NOT run `git commit` or `git branch`; the orchestrator manages branch `feat/level-1-core-mvp` and commits.

## Tasks

<task type="auto">
  <name>Update `.gitignore` and lock `protocol-spec/FRAMING.md`</name>
  <files>
    .gitignore
    protocol-spec/FRAMING.md
  </files>
  <action>
    1. Append the following entries to `.gitignore` (preserving all existing lines and secret exclusions):
       - `desktop-app/target/`
       - `mirror-helper/.gradle/`
       - `mirror-helper/out/`
       - `desktop-app/Cargo.lock`? NO — keep `Cargo.lock` trackable for reproducible desktop app builds.
    2. Create `protocol-spec/FRAMING.md` defining the exact Level 1 stream envelope used identically by Rust (`modorid-protocol`) and Java (`mirror-helper`):
       - Header: fixed 5 bytes = `[1 byte channel_id] [4 bytes big-endian unsigned payload_len] [payload_len bytes unprefixed FlatBuffers buffer]`.
       - Channel assignments and hard maximum payload limits (enforced BEFORE allocating payload buffer):
         - `0x01` (`VIDEO`): `Modorid.Protocol.VideoFrame` (`file_identifier "MVID"`), max payload `4_194_304` bytes (4 MiB).
         - `0x02` (`INPUT`): `Modorid.Protocol.InputPacket` (`file_identifier "MINP"`), max payload `63` bytes (strictly `< 64` bytes per `NFR-01` & `T-06`).
         - `0x03` (`CONTROL`): `Modorid.Protocol.ControlMessage` (`file_identifier "MCTL"`), max payload `4_096` bytes (4 KiB).
       - Note explicitly that buffers inside the envelope are **unprefixed** FlatBuffers root tables (no redundant FlatBuffers `--size-prefix`), and receivers must reject: unknown `channel_id`, `payload_len == 0`, `payload_len > max_for_channel`, missing/wrong 4-byte `file_identifier`, or FlatBuffers verifier failures.
       - Note Phase 2 continuity: Lane A (QUIC datagrams) drops the 5-byte TCP header for `VideoFrame` fragments while Lane B (reliable QUIC stream) reuses the exact same `INPUT`/`CONTROL` framing.
       - Record the Level 1 default transport security note (`CON-04`): bind `127.0.0.1` loopback by default (USB `adb forward`); non-loopback LAN binds require explicit `--insecure-lan-dev-only` dev flag until Level 2 replaces the carrier with `quinn` + `rustls` TLS 1.3.

    AVOID: Modifying `protocol-spec/{video,input,control}.fbs` because Phase 0 locked those schemas.
    USE: Exact byte offsets, big-endian integer order, and max-length constants so Rust and Java match byte-for-byte.
  </action>
  <verify>
    $py = "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe"
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User")
    & $py protocol-spec/verify_schemas.py
    git check-ignore -q desktop-app/target/x.rlib; if ($LASTEXITCODE -ne 0) { throw "target not ignored" }
    git check-ignore -q mirror-helper/.gradle/x; if ($LASTEXITCODE -ne 0) { throw ".gradle not ignored" }
    git check-ignore -q mirror-helper/out/x; if ($LASTEXITCODE -ne 0) { throw "out not ignored" }
    Test-Path protocol-spec/FRAMING.md
  </verify>
  <done>`verify_schemas.py` exits 0 (`ALL CHECKS PASSED`), `.gitignore` ignores `desktop-app/target/`, `mirror-helper/.gradle/`, and `mirror-helper/out/`, and `protocol-spec/FRAMING.md` documents the exact 5-byte envelope and channel bounds.</done>
</task>

<task type="auto">
  <name>Scaffold `desktop-app/` Cargo workspace and generate `flatc --rust` bindings</name>
  <files>
    desktop-app/.gitkeep
    desktop-app/Cargo.toml
    desktop-app/crates/modorid-protocol/Cargo.toml
    desktop-app/crates/modorid-protocol/src/generated/mod.rs
    desktop-app/crates/modorid-protocol/src/generated/video_generated.rs
    desktop-app/crates/modorid-protocol/src/generated/input_generated.rs
    desktop-app/crates/modorid-protocol/src/generated/control_generated.rs
  </files>
  <action>
    1. Delete `desktop-app/.gitkeep` now that `desktop-app/` contains workspace files.
    2. Create `desktop-app/Cargo.toml`:
       - `[workspace]` with `resolver = "2"`, `members = ["crates/*"]`, `exclude = ["src-tauri"]`. (Using `crates/*` allows Wave 2 crates `modorid-core` and `modorid-transport` to be added in parallel without editing this file!)
       - Define `[workspace.package]` (`edition = "2021"`, `version = "0.1.0"`, `license = "MIT OR Apache-2.0"` — or omit license if unspecified in repo) and shared `[workspace.dependencies]` for pure-Rust crates (`thiserror`, `bytes`, `tokio`, `serde`, `serde_json`, `tracing`, `flatbuffers`).
       - Check the latest `flatbuffers` crate version compatible with `flatc 25.12.19` on crates.io (e.g. `25.12.19` or latest `25.x`/`24.x` whose API compiles cleanly with generated `*_generated.rs`). Pin exact compatible major/minor version.
    3. Create `desktop-app/crates/modorid-protocol/Cargo.toml` depending only on `flatbuffers` and `thiserror` (zero C dependencies, zero Tokio dependency so protocol crate stays ultra-lean and sync/async agnostic!).
    4. Run `flatc --rust --gen-mutable -o desktop-app/crates/modorid-protocol/src/generated protocol-spec/video.fbs protocol-spec/input.fbs protocol-spec/control.fbs` (check if `--gen-mutable` is useful or plain `--rust` is cleaner; plain `--rust` matches Phase 0's `verify_schemas.py` check cleanly — prefer plain `--rust`).
    5. Create `desktop-app/crates/modorid-protocol/src/generated/mod.rs` exposing `pub mod video_generated; pub mod input_generated; pub mod control_generated;` with `#![allow(unused_imports, dead_code, non_snake_case, non_camel_case_types, clippy::all)]` scoped strictly to generated code only (never in handwritten modules!).

    AVOID: Adding `ffmpeg-next`, `tauri`, or any C-compiled crate to `desktop-app/Cargo.toml` default dependencies because MSVC `cl.exe` and FFmpeg dev libs are absent.
    USE: Pure-Rust `flatbuffers` + `thiserror` and `members = ["crates/*"]` glob workspace discovery.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    rustc -vV
    cargo --version
    Test-Path desktop-app/crates/modorid-protocol/src/generated/video_generated.rs
    Test-Path desktop-app/crates/modorid-protocol/src/generated/input_generated.rs
    Test-Path desktop-app/crates/modorid-protocol/src/generated/control_generated.rs
  </verify>
  <done>All three `*_generated.rs` files exist under `desktop-app/crates/modorid-protocol/src/generated/`, `desktop-app/.gitkeep` is removed, and `desktop-app/Cargo.toml` is a valid glob workspace excluding `src-tauri`.</done>
</task>

<task type="auto">
  <name>Implement `framing.rs`, verified codec builders in `modorid-protocol`, and exhaustive unit tests</name>
  <files>
    desktop-app/crates/modorid-protocol/src/framing.rs
    desktop-app/crates/modorid-protocol/src/lib.rs
  </files>
  <action>
    1. Create `desktop-app/crates/modorid-protocol/src/framing.rs`:
       - Constants matching `protocol-spec/FRAMING.md`: `HEADER_LEN = 5`, `MAX_VIDEO_PAYLOAD = 4 * 1024 * 1024`, `MAX_INPUT_PAYLOAD = 63`, `MAX_CONTROL_PAYLOAD = 4 * 1024`, `PROTOCOL_VERSION = 1`.
       - `#[repr(u8)] pub enum Channel { Video = 0x01, Input = 0x02, Control = 0x03 }` with `TryFrom<u8>` and `pub const fn max_payload_len(self) -> usize`.
       - `FrameHeader { channel: Channel, payload_len: u32 }` with `encode(&self) -> [u8; 5]`, `decode(header: [u8; 5]) -> Result<Self, FramingError>`, and `encode_frame(channel: Channel, payload: &[u8]) -> Result<Vec<u8>, FramingError>`.
       - `FramingError` (`thiserror::Error`): `UnknownChannel(u8)`, `EmptyPayload`, `PayloadTooLarge { channel, len, max }`, `TruncatedHeader`, `LengthMismatch`.
       - Helper `read_frame_sync<R: std::io::Read>(reader: &mut R) -> Result<(Channel, Vec<u8>), FramingError>` (validates header BEFORE calling `vec![0u8; payload_len]`!).
    2. Create `desktop-app/crates/modorid-protocol/src/lib.rs`:
       - Export `pub mod framing;`, `pub mod generated;`, and `ProtocolError` (`InvalidFileIdentifier`, `InvalidFlatBuffer(flatbuffers::InvalidFlatbuffer)`, `InputTooLarge(usize)`, `MissingRequiredPayload`, `Framing(FramingError)`).
       - Export clean owned Rust structs/enums (`VideoPacket`, `InputData`, `ControlEvent`, `DisconnectReason`, `ScreenState`, `CodecKind`, `InputKind`, `InputModifiers`, `DeviceCaps`, `HandshakeData`, `HeartbeatData`, `KeyframeReqData`) OR thin safe builders + verified zero-copy readers — keep builders super clean returning `Vec<u8>`:
         - `encode_video_frame(...) -> Vec<u8>` (sets file_id `MVID`)
         - `decode_video_frame(bytes: &[u8]) -> Result<VideoFrame<'_>, ProtocolError>` (checks `bytes.len() <= MAX_VIDEO_PAYLOAD`, verifies `MVID` identifier via `video_frame_buffer_has_identifier` / `buffer_has_identifier`, then `root_as_video_frame_with_opts` with `VerifierOptions`)
         - `encode_input_packet(event: &generated::input_generated::modorid::protocol::InputEvent) -> Result<Vec<u8>, ProtocolError>` (using plain `--rust` generated `InputEvent` struct — NOT `--gen-object-api`; sets file_id `MINP`, asserts `< 64` B)
         - `decode_input_packet(bytes: &[u8]) -> Result<InputPacket<'_>, ProtocolError>` (rejects `bytes.len() >= 64` BEFORE FlatBuffers verification per `T-06`, checks `MINP` via `input_packet_buffer_has_identifier`, verifies via `root_as_input_packet_with_opts`)
         - `encode_control_handshake`, `encode_control_heartbeat`, `encode_control_keyframe_request`, `encode_control_disconnect` (set file_id `MCTL`)
         - `decode_control_message(bytes: &[u8]) -> Result<ControlMessage<'_>, ProtocolError>` (checks `<= MAX_CONTROL_PAYLOAD`, `MCTL`, verifies root, rejects missing/NONE union payload)
       - Remember: NEVER log raw keystrokes, coordinates, or payloads in `Display`/`Debug` error messages!
    3. Write thorough `#[cfg(test)]` unit tests inside `framing.rs` and `lib.rs` covering:
       - All 5 `InputEventType` variants (`TOUCH_DOWN`, `TOUCH_MOVE`, `TOUCH_UP`, `SCROLL`, `KEY`) with worst-case populated fields: serialized `InputPacket` length strictly `< 64` bytes (print/assert exact `== 48`), round-trip field equality.
       - `VideoFrame` (with `CONFIG` flag, `is_keyframe = true`, `fragment_index`/`fragment_count`) round-trip.
       - `ControlMessage` all 4 union variants (`Handshake`, `Heartbeat`, `KeyframeRequest`, `DisconnectNotice`) round-trip.
       - Header round-trip (`0x01`/`0x02`/`0x03`), unknown channel `0xFF`, `len == 0`, `INPUT` len `64` rejected, `CONTROL` len `4097` rejected, `VIDEO` len `4_194_305` rejected.
       - Wrong `file_identifier` (`MINP` fed to `decode_video_frame`), truncated 3-byte slice, and corrupted byte flip rejected cleanly without panicking.
       - Optional interop vector assertion: check a golden `flatc --binary` JSON->BIN vector generated into `$env:TEMP` (or embed the verified 48-byte `KEY` header hex from Phase 0 verification: `MINP` at offset 4..8!) and confirm `decode_input_packet` succeeds on real `flatc --binary` bytes!

    AVOID: Calling `*_unchecked` FlatBuffers accessors anywhere in `lib.rs` because untrusted/malformed buffers could trigger UB or panics (`T-06`).
    USE: `flatbuffers::root_with_opts` + `buffer_has_identifier` on every decoded message.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-protocol -- --nocapture
    cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-protocol --all-targets -- -D warnings
  </verify>
  <done>`cargo test -p modorid-protocol` passes 100% (including all 5 `InputEventType` `< 64 B` checks, `ControlMessage` x4, `VideoFrame`, and invalid/oversized rejections), and `cargo clippy -p modorid-protocol --all-targets -- -D warnings` exits 0 with zero warnings.</done>
</task>

## Must-Haves
- [ ] `protocol-spec/FRAMING.md` locks the 5-byte envelope (`[1B channel][4B BE len][payload]`), unprefixed FlatBuffers payloads, and channel bounds.
- [ ] `.gitignore` ignores `desktop-app/target/`, `mirror-helper/.gradle/`, and `mirror-helper/out/`.
- [ ] `desktop-app/Cargo.toml` uses `members = ["crates/*"]` and excludes `src-tauri`.
- [ ] `modorid-protocol` wraps real `flatc --rust` bindings (`video_generated.rs`, `input_generated.rs`, `control_generated.rs`) with zero C dependencies.
- [ ] `cargo test -p modorid-protocol` and `cargo clippy -p modorid-protocol --all-targets -- -D warnings` pass cleanly.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Phase 0 `protocol-spec/verify_schemas.py` still prints `ALL CHECKS PASSED`
- [ ] No secrets or `*.bin` files left in the working tree
