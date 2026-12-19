---
phase: 1
plan: 7
wave: 3
depends_on:
  - 1
  - 3
  - 4
gap_closure: false
files_modified:
  - desktop-app/crates/modorid-desktop/Cargo.toml
  - desktop-app/crates/modorid-desktop/src/lib.rs
  - desktop-app/crates/modorid-desktop/src/main.rs
  - desktop-app/crates/modorid-desktop/tests/smoke_e2e.rs
  - docs/LEVEL1_CHECKLIST.md
autonomous: true
must_haves:
  truths:
    - "`modorid-desktop` wires `modorid-protocol`, `modorid-transport`, and `modorid-core` into a working receiver binary supporting `--mode usb|lan-dev`, `--host`, `--port`, `--adb-serial`, `--insecure-lan-dev-only`, and `--smoke-loopback`."
    - "Non-loopback targets fail closed unless `--insecure-lan-dev-only` is passed (`CON-04`)."
    - "`--smoke-loopback` runs a real TCP loopback session, decodes synthetic H.264 Annex-B SPS/PPS/IDR frames through `LatestFrameQueue` + `VideoDecoder`, sends edge `InputPacket` events, and sends `DisconnectNotice(USER_CLOSED)` on shutdown."
    - "Synthetic 6,000-frame 1080p60 burst test confirms `LatestFrameQueue` depth never exceeds 1 and `delivered + dropped == enqueued` with zero panics."
    - "`cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` pass cleanly across all crates in `desktop-app/`."
    - "`docs/LEVEL1_CHECKLIST.md` clearly separates host-verified automated checks from pending hardware/FFmpeg verification items (zero fake passes)."
  artifacts:
    - "desktop-app/crates/modorid-desktop/Cargo.toml"
    - "desktop-app/crates/modorid-desktop/src/lib.rs"
    - "desktop-app/crates/modorid-desktop/src/main.rs"
    - "desktop-app/crates/modorid-desktop/tests/smoke_e2e.rs"
    - "docs/LEVEL1_CHECKLIST.md"
  key_links:
    - "`modorid-desktop` consumes `modorid-protocol`, `modorid-transport`, and `modorid-core` end-to-end."
    - "`docs/LEVEL1_CHECKLIST.md` maps every Phase 1 Level Check item (`NFR-02`, `NFR-03`, edge input, clean disconnect) to exact verification commands."
---

# Plan 1.7: `modorid-desktop` Receiver Binary, E2E Smoke Test & Level 1 Checklist

## Objective
Assemble the `modorid-desktop` receiver binary connecting `modorid-protocol`, `modorid-transport`, and `modorid-core`, prove end-to-end loopback streaming, edge input delivery, bounded 1-frame queueing, and clean teardown via `smoke_e2e.rs`, run full workspace Clippy/tests, and publish an honest `docs/LEVEL1_CHECKLIST.md` separating host-verified results from pending hardware/FFmpeg checks.

## Context
Load these files for context:
- `.gsd/SPEC.md`
- `.gsd/ROADMAP.md` (Phase 1 Level Check)
- `.gsd/REQUIREMENTS.md` (`REQ-05`, `REQ-06`, `NFR-02`, `NFR-03`)
- `desktop-app/crates/modorid-protocol/src/lib.rs`
- `desktop-app/crates/modorid-transport/src/lib.rs`
- `desktop-app/crates/modorid-core/src/lib.rs`

Toolchain notes:
- Default builds use `NullTestDecoder` (no FFmpeg dev libs installed); expose `ffmpeg-hw = ["modorid-core/ffmpeg-hw"]` and `wgpu-renderer = ["modorid-core/wgpu-renderer"]` pass-through features in `modorid-desktop/Cargo.toml`.
- Do NOT modify `desktop-app/Cargo.toml` (`members = ["crates/*"]` discovers `modorid-desktop` automatically!).
- Do NOT run `git commit` or `git branch`.

## Tasks

<task type="auto">
  <name>Implement `modorid-desktop` library and CLI binary (`--smoke-loopback`, USB/LAN policy, clean shutdown)</name>
  <files>
    desktop-app/crates/modorid-desktop/Cargo.toml
    desktop-app/crates/modorid-desktop/src/lib.rs
    desktop-app/crates/modorid-desktop/src/main.rs
  </files>
  <action>
    1. Create `desktop-app/crates/modorid-desktop/Cargo.toml` depending on `modorid-protocol`, `modorid-transport`, `modorid-core`, `tokio` (with `signal` feature for `Ctrl-C`), `thiserror`, `tracing`; forward optional features `ffmpeg-hw = ["modorid-core/ffmpeg-hw"]` and `wgpu-renderer = ["modorid-core/wgpu-renderer"]`.
    2. Create `desktop-app/crates/modorid-desktop/src/lib.rs`:
       - `CliConfig` struct + zero-heavy-dep hand-parsed `parse_args(args)` (no bulky derive bloat needed): `--mode usb|lan-dev` (default `usb`), `--host` (default `127.0.0.1`), `--port` (default `27183`), `--adb-serial`, `--insecure-lan-dev-only`, `--smoke-loopback`, `--help`.
       - `ReceiverStats { frames_received, frames_decoded, frames_dropped, input_sent, bytes_received, clean_disconnect }`.
       - `run_session(session, decoder, queue, shutdown_rx) -> Result<ReceiverStats, DesktopError>` decoding incoming `CHANNEL_VIDEO` payloads via `modorid_protocol::decode_video_frame`, updating `SpsPpsCache` via `modorid_core::h264`, pushing into `LatestFrameQueue` (strict 1-frame cap!), decoding on a consumer loop, handling `DisconnectNotice` / EOF, and sending `DisconnectNotice(USER_CLOSED)` when `shutdown_rx` fires (window close / Ctrl-C!).
       - `run_smoke_loopback() -> Result<ReceiverStats, DesktopError>`: binds ephemeral `127.0.0.1:0` mock helper server, connects real `TcpSession`, exchanges `Handshake`, streams synthetic SPS/PPS + IDR + P-frame Annex-B `VideoFrame`s, sends edge `InputMapper` events (`(0,0)`, `(1,1)`, drag clamp, scroll, Enter key), triggers clean shutdown, verifies `DisconnectNotice(USER_CLOSED)` received by server, and returns verified `ReceiverStats`.
    3. Create `desktop-app/crates/modorid-desktop/src/main.rs`:
       - Parses args (printing clear usage on `--help` or error exit code `2`), runs `run_smoke_loopback()` when `--smoke-loopback` is passed, else validates `TcpTransportConfig` (refusing non-loopback unless `--insecure-lan-dev-only`), optionally establishes `AdbForwardGuard` in `--mode usb` when `--adb-serial` is provided (cleaning up forward on exit!), and wires `tokio::signal::ctrl_c()` to the clean shutdown channel.

    AVOID: Silently falling back to plaintext LAN or leaving `adb forward` mappings active after exit.
    USE: Fail-closed `CON-04` validation, `AdbForwardGuard` cleanup on exit, and explicit `DisconnectNotice(USER_CLOSED)`.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo run --manifest-path desktop-app/Cargo.toml -p modorid-desktop -- --smoke-loopback
    if ($LASTEXITCODE -ne 0) { throw "smoke-loopback failed" }
    cargo run --manifest-path desktop-app/Cargo.toml -p modorid-desktop -- --mode lan-dev --host 192.168.1.99
    if ($LASTEXITCODE -eq 0) { throw "expected refusal without --insecure-lan-dev-only" }
  </verify>
  <done>`--smoke-loopback` exits 0 printing verified `ReceiverStats` (`clean_disconnect: true`, decoded frames > 0, edge inputs sent), and non-loopback LAN without `--insecure-lan-dev-only` fails closed with non-zero exit.</done>
</task>

<task type="auto">
  <name>Add `tests/smoke_e2e.rs` (including 6,000-frame queue soak) and run full workspace checks</name>
  <files>
    desktop-app/crates/modorid-desktop/tests/smoke_e2e.rs
  </files>
  <action>
    Write `desktop-app/crates/modorid-desktop/tests/smoke_e2e.rs`:
    1. `smoke_loopback_end_to_end`: invokes `modorid_desktop::run_smoke_loopback()` asserting `frames_received >= 3`, `frames_decoded >= 1`, `input_sent >= 5`, `clean_disconnect == true`.
    2. `synthetic_6000_frame_queue_soak_bounded`: feeds 6,000 synthetic 1080p60-tagged Annex-B `VideoFrame` buffers through `LatestFrameQueue` (capacity 1) with a slower consumer thread simulating decoder pressure, asserting `delivered + dropped == 6_000`, `delivered >= 1`, queue depth never exceeds 1, and clean close wake with zero panics.
    3. `cli_refuses_insecure_lan_by_default`: asserts `parse_args` + config validation rejects `192.168.1.25` without `--insecure-lan-dev-only` and accepts it only when explicitly supplied.
    4. Run full workspace tests, Clippy `-D warnings`, and Phase 0 `verify_schemas.py` regression check!
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    $py = "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe"
    cargo test --manifest-path desktop-app/Cargo.toml --workspace
    cargo clippy --manifest-path desktop-app/Cargo.toml --workspace --all-targets -- -D warnings
    & $py protocol-spec/verify_schemas.py
  </verify>
  <done>`cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and `verify_schemas.py` all pass with zero warnings/errors.</done>
</task>

<task type="auto">
  <name>Author honest `docs/LEVEL1_CHECKLIST.md` (host-verified vs pending hardware/FFmpeg gates)</name>
  <files>
    docs/LEVEL1_CHECKLIST.md
  </files>
  <action>
    Create `docs/LEVEL1_CHECKLIST.md` with two clearly separated sections:
    1. **Automated Host-Verified Checks** — exact commands and concise real results recorded on this machine (FlatBuffers schemas + framing, `modorid-protocol` `< 64 B` + verifier, `modorid-core` H.264/1-frame queue/`InputMapper`/WGSL `naga`, `modorid-transport` loopback + `CON-04`, `modorid-desktop --smoke-loopback`, `mirror-helper` JVM tests + `flatc --binary` interop + `d8.bat` DEX packaging). Link to `docs/CHIPSET_MATRIX.md` and `protocol-spec/FRAMING.md`.
    2. **Pending Hardware & Optional-Dependency Verification (Must Remain `[ ]` Until Run on Real Device)** — exact step-by-step PowerShell/ADB commands for:
       - Installing FFmpeg dev libs + `libclang` and verifying `cargo check --features ffmpeg-hw` (and `wgpu-renderer` if not already passed on host).
       - Pushing `mirror-helper/build/mirror-helper.jar` to `/data/local/tmp/`, running `adb forward tcp:27183 tcp:27183`, launching `app_process / dev.modorid.helper.AdbShellMain`, and connecting `modorid-desktop --mode usb --port 27183`.
       - `NFR-02`: 10-minute sustained 1080p @ 60 fps soak test (recording peak RSS/RAM growth, dropped frames, crashes).
       - `NFR-03`: Glass-to-glass latency measurement (`< 50 ms` USB, `< 80 ms` 5 GHz LAN) using high-fps camera/stopwatch or LED photodiode method.
       - Physical edge-to-edge click/drag/scroll/typing accuracy check across all 4 corners and home/back gestures.
       - Physical window-close clean disconnect check (confirming `mirror-helper` stops `MediaCodec` + releases virtual display cleanly).
       - Logging device chipset + encode latency into `docs/CHIPSET_MATRIX.md`.

    AVOID: Marking any hardware-only Level 1 checkbox `[x]` without physical device measurements.
    USE: `[x]` ONLY for checks empirically executed on this host, `[ ]` for every hardware/FFmpeg check pending execution.
  </action>
  <verify>
    Test-Path docs/LEVEL1_CHECKLIST.md
    Select-String -Path docs/LEVEL1_CHECKLIST.md -Pattern "NFR-02"
    Select-String -Path docs/LEVEL1_CHECKLIST.md -Pattern "NFR-03"
    Select-String -Path docs/LEVEL1_CHECKLIST.md -Pattern "ffmpeg-hw"
    Select-String -Path docs/LEVEL1_CHECKLIST.md -Pattern "mirror-helper\.jar"
  </verify>
  <done>`docs/LEVEL1_CHECKLIST.md` clearly documents host-verified checks and leaves all hardware/FFmpeg checks honestly unchecked with exact runnable commands.</done>
</task>

## Must-Haves
- [ ] `modorid-desktop --smoke-loopback` passes end-to-end TCP loopback streaming, edge input, and clean `DisconnectNotice(USER_CLOSED)` teardown.
- [ ] Synthetic 6,000-frame queue soak confirms bounded 1-frame queue behavior.
- [ ] `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` pass.
- [ ] `docs/LEVEL1_CHECKLIST.md` cleanly distinguishes host-verified vs pending hardware/FFmpeg items.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Zero fake hardware metrics or fabricated soak results anywhere in repo docs
