# Level 1 Verification Checklist — Core Mirroring MVP (USB / Local LAN)

> **Status:** Host-side automated checks passed; **hardware, FFmpeg, and live-device Level 1 gates remain pending**.
> **Rule:** Never mark a `[ ]` checkbox `[x]` without captured empirical evidence from the target machine or physical Android handset.
> **Related Docs:** [docs/CHIPSET_MATRIX.md](CHIPSET_MATRIX.md) · [protocol-spec/FRAMING.md](../protocol-spec/FRAMING.md) · [docs/THREAT_MODEL.md](THREAT_MODEL.md)

---

## 1. Automated Host-Verified Checks

Host toolchain recorded on this machine:
- `rustc` / `cargo` `1.100.1` (`stable-x86_64-pc-windows-gnu`, `clippy` + `rustfmt`) at `$env:USERPROFILE\.cargo\bin`
- `flatc` `25.12.19` (WinGet `Google.FlatBuffers`) and `flatc` `25.2.10` (cached under gitignored `.tools/flatc-25.2.10/` for `flatbuffers-java:25.2.10` compatibility)
- JDK `26.0.1` (`javac --release 17 -Xlint:all -Werror`), Android SDK `platforms/android-34/android.jar`, `build-tools/36.0.0/d8.bat`
- FFmpeg dev libraries / `libclang`: **not installed** (default Rust builds use `NullTestDecoder`)
- Physical Android device: **not connected**

### FlatBuffers Schemas & Wire Framing
- [x] **Schema compilation, `< 64 B` `InputPacket`, round-trips & zero-PII audit** (`protocol-spec/verify_schemas.py`, committed in Phase 0; re-verified in Plan 1.7)
  - Command:
    ```powershell
    $env:PATH = "C:\Users\Acer\AppData\Local\Microsoft\WinGet\Packages\Google.flatbuffers_Microsoft.Winget.Source_8wekyb3d8bbwe;" + $env:PATH
    & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" protocol-spec/verify_schemas.py
    ```
  - Result: `flatc version 25.12.19`; all 3 schemas compiled zero-warning (`--binary`, `--jsonschema`, `--rust`); all 5 `InputEventType` variants `48 B (< 64 B)`; `VideoFrame` (`88 B`), `Handshake` (`208 B`), `Heartbeat` (`72 B`) round-trips passed; 17 definitions / 38 fields inspected, zero PII/credential fields; `ALL CHECKS PASSED`.
- [x] **5-byte big-endian stream envelope spec locked** — [protocol-spec/FRAMING.md](../protocol-spec/FRAMING.md) (`VIDEO=0x01`, `INPUT=0x02`, `CONTROL=0x03`, pre-allocation payload limits, `T-06`/`T-08` rules).

### Rust Desktop Workspace (`desktop-app/`)
- [x] **`modorid-protocol` (`a0c9eb2`) — `< 64 B` encoding, golden `flatc --binary` vector, framing & FlatBuffers verifier**
  - Result (`cargo test --manifest-path desktop-app/Cargo.toml --workspace`): `11 passed; 0 failed` (`input_event_struct_is_24_bytes`, all 5 `InputEventType` variants `< 64 B`, `decodes_golden_flatc_binary_key_vector`, `video_frame_round_trip`, `control_message_all_four_variants_round_trip`, rejection of wrong identifiers / oversized buffers / corruption / `ControlPayload::NONE` / unknown discriminant).
- [x] **`modorid-core` (`a1ef16d`) — H.264 Annex-B / SPS+PPS parser, 1-frame `LatestFrameQueue`, `InputMapper`, `NullTestDecoder`, WGSL `naga` validation**
  - Result (`cargo test --manifest-path desktop-app/Cargo.toml --workspace`): `22 passed; 0 failed` (mixed 3/4-byte start codes, SPS/PPS cache, drop-oldest queue, `close()` wake, 6,000-frame queue burst, aspect-ratio letterbox guard, 4-corner accuracy, drag clamp/release, scroll NaN/spike guards, keyboard `48 B` FlatBuffers packets, `nv12_wgsl_shader_validates_with_naga`).
- [x] **`modorid-transport` (`fbae034`) — split-lane traits, loopback TCP carrier, `CON-04` refusal, `adb forward` helper**
  - Result (`cargo test --manifest-path desktop-app/Cargo.toml --workspace`): `8 unit + 4 loopback integration passed; 0 failed` (serial validation against CLI/shell injection, `adb devices` parser, `AdbForwardGuard` cleanup on explicit call and drop, idempotent `disconnect`, oversized/unknown channel rejection, non-loopback refusal without opt-in).
- [x] **`modorid-desktop` end-to-end loopback CLI (`--smoke-loopback`) & fail-closed `CON-04` check** (Plan 1.7)
  - Command:
    ```powershell
    $env:PATH = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:PATH
    cargo run --manifest-path desktop-app/Cargo.toml -p modorid-desktop -- --smoke-loopback
    ```
  - Result: exit `0`; `smoke-loopback passed: ReceiverStats { frames_received: 4, frames_decoded: 3, frames_dropped: 0, input_sent: 9, bytes_received: 336, clean_disconnect: true }`.
  - Refusal check:
    ```powershell
    $env:PATH = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:PATH
    cargo run --manifest-path desktop-app/Cargo.toml -p modorid-desktop -- --mode lan-dev --host 192.168.1.99
    ```
  - Result: exit `2`; `error: refusing plaintext non-loopback address 192.168.1.99:27183; Level 2 QUIC/TLS 1.3 required (CON-04)`.
- [x] **`modorid-desktop` integration suite (`tests/smoke_e2e.rs`) including synthetic 6,000-frame 1080p60 queue soak & idle-gap regression** (Plan 1.7)
  - Command:
    ```powershell
    $env:PATH = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:PATH
    cargo test --manifest-path desktop-app/Cargo.toml --workspace
    ```
  - Result: **49 passed; 0 failed; 0 ignored** across `modorid-core` (22), `modorid-desktop` (4 in `smoke_e2e.rs`, finished in `0.18s`), `modorid-protocol` (11), and `modorid-transport` (8 unit + 4 loopback). `synthetic_6000_frame_queue_soak_bounded` confirmed queue depth never exceeds 1 and `delivered + dropped == 6_000`; `session_decoder_survives_idle_gap_between_frames` confirmed decoder stays alive across >50 ms idle gaps.
- [x] **Workspace Clippy `-D warnings`** (Plan 1.7)
  - Command:
    ```powershell
    $env:PATH = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:PATH
    cargo clippy --manifest-path desktop-app/Cargo.toml --workspace --all-targets -- -D warnings
    ```
  - Result: exit `0`, zero Clippy warnings/errors across all targets (note: Cargo reports 3 pre-existing unused workspace dependency warnings in `desktop-app/Cargo.toml` for `bytes`, `serde`, `serde_json`, reserved for later crates).

### Android Helper (`mirror-helper/`, verified on host JVM & SDK in Plans 1.2 / 1.5 / 1.6)
- [x] **Pure-Java core logic (`09c0dcd`)** — `CoreLogicTest`: `PASS: CoreLogicTest (108 checks passed)` compiled with `javac --release 17 -Xlint:all -Werror` (zero `android.*` imports).
- [x] **Wire framing + `flatc --java` codec + `flatc 25.12.19 --binary` interop (`4bcb05c`)** — `WireFramingTest`: `PASS: WireFramingTest (13 checks passed)`, verifying byte-for-byte `48 B` `InputPacket` interoperability across `flatc 25.12.19` and `flatbuffers-java:25.2.10`.
- [x] **Android session, Shizuku/ADB entrypoints & DEX packaging (`04bf26d`)** — `MirrorSessionTest`: `PASS: MirrorSessionTest (11 checks passed)` over loopback TCP (`127.0.0.1:0`), zero warnings against `platforms/android-34/android.jar`, and `build-tools/36.0.0/d8.bat --min-api 26` produced `mirror-helper/build/mirror-helper.jar` (`81,812` bytes, verified containing `classes.dex`; intermediate `mirror-helper-jvm.jar` `84,774` bytes).

---

## 2. Pending Hardware & Optional-Dependency Verification (Must Remain `[ ]` Until Executed)

> All checks below require **optional native libraries** (`FFmpeg` + `libclang`) or a **physical Android device over USB/LAN**. Do not check any box until real output is captured.

### Optional Desktop Backends (`ffmpeg-hw` & `wgpu-renderer`)
- [ ] **Install FFmpeg dev libs + `libclang` and compile `--features ffmpeg-hw`**
  - Prerequisites: install LLVM (`libclang.dll`) and FFmpeg shared dev headers/libs on Windows (e.g., via `vcpkg` or MSYS2 UCRT64), set `FFMPEG_DIR` and `LIBCLANG_PATH`, then run:
    ```powershell
    $env:PATH = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:PATH
    cargo check --manifest-path desktop-app/Cargo.toml --workspace --features ffmpeg-hw
    ```
  - Also verify the `wgpu` backend builds and links cleanly on the target machine:
    ```powershell
    $env:PATH = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:PATH
    cargo check --manifest-path desktop-app/Cargo.toml --workspace --features wgpu-renderer
    ```
  - Record: FFmpeg version, hardware backend probed (`D3D11VA` / `DXVA2`), and compile/runtime result.

### Live Android Deployment & Runtime Bring-Up
- [ ] **Push `mirror-helper.jar`, forward port, launch `AdbShellMain`, and connect `modorid-desktop`**
  ```powershell
  # 1. Confirm connected device (authorize USB debugging prompt on phone)
  adb devices
  $serial = "<DEVICE_SERIAL>"

  # 2. Push DEXed helper JAR built in Plan 1.6
  adb -s $serial push mirror-helper/build/mirror-helper.jar /data/local/tmp/mirror-helper.jar

  # 3. Forward host TCP 27183 -> device loopback TCP 27183
  adb -s $serial forward tcp:27183 tcp:27183

  # 4. Terminal A — launch ADB shell helper (bound strictly to 127.0.0.1:27183)
  adb -s $serial shell "CLASSPATH=/data/local/tmp/mirror-helper.jar app_process / dev.modorid.helper.AdbShellMain --host 127.0.0.1 --port 27183"

  # 5. Terminal B — connect desktop receiver (or pass --adb-serial $serial to auto-manage forward)
  cargo run --manifest-path desktop-app/Cargo.toml -p modorid-desktop -- --mode usb --host 127.0.0.1 --port 27183
  ```
- [ ] **Verify `SurfaceControl` virtual display, hardware `MediaCodec`, `InputManagerGlobal`/`InputManager`, and `Shizuku.bindUserService`**
  - Confirm `SurfaceControl.createDisplay` (note Android 14 QPR2+/15+ may require `DisplayManager.createVirtualDisplay` fallback if hidden API is removed).
  - Confirm hardware `video/avc` encoder emits SPS/PPS (`BUFFER_FLAG_CODEC_CONFIG`), CBR, zero B-frames, low-latency, and responds to `PARAMETER_KEY_REQUEST_SYNC_FRAME`.
  - Confirm `ShizukuUserService` rejects unauthorized caller UIDs on device (`THREAT_MODEL.md` `T-09`).
  - Clean up port mapping after manual runs:
    ```powershell
    adb -s $serial forward --remove tcp:27183
    ```

### Level 1 Exit Gates (from `.gsd/ROADMAP.md` & `.gsd/REQUIREMENTS.md`)
- [ ] **`NFR-02` — Sustained 1080p @ 60 fps soak test (10+ minutes)**
  - Run `mirror-helper` + `modorid-desktop` (with real `ffmpeg-hw` + `wgpu-renderer` active) continuously for **>= 10 minutes** with active motion on screen.
  - Monitor desktop process memory every 60 s (record start, 5 min, 10 min, and peak RSS/WorkingSet):
    ```powershell
    Get-Process modorid-desktop | Select-Object Id, WorkingSet64, PrivateMemorySize64, CPU
    ```
  - Pass criteria: zero crashes, flat memory profile (no sustained leak), recorded `frames_received`, `frames_decoded`, and `frames_dropped`.
- [ ] **`NFR-03` — Glass-to-glass latency (`< 50 ms` USB, `< 80 ms` 5 GHz LAN)**
  - Display a millisecond stopwatch/LED strobe on the Android phone alongside the mirrored desktop window.
  - Capture >= 10 frames with a high-fps camera (120/240 fps) or LED photodiode rig and compute `desktop_time - phone_time` (median + p95).
  - For 5 GHz LAN benchmarking only (never outside dev testing, `CON-04`), temporarily pass `--mode lan-dev --host <PHONE_LAN_IP> --port 27183 --insecure-lan-dev-only` on both `AdbShellMain` and `modorid-desktop`.
  - Pass criteria: `< 50 ms` over USB and `< 80 ms` over 5 GHz LAN.
- [ ] **Physical edge-to-edge input accuracy**
  - Test single taps at all 4 screen corners `(0,0)`, `(1,0)`, `(0,1)`, `(1,1)` with Android Developer Options **Pointer location** enabled.
  - Test drag-across-edge release (confirm no stuck pointer), vertical/horizontal scrolling, ASCII typing, `Enter`, `Backspace`, `Back`, and `Home` gestures.
- [ ] **Physical window-close clean disconnect**
  - Press `Ctrl-C` (or close the desktop window once Tauri shell is wired) during active mirroring.
  - Confirm `modorid-desktop` transmits `DisconnectNotice(USER_CLOSED)`, removes `adb forward`, and `mirror-helper` stops `MediaCodec`, releases the virtual display, and exits without hanging or leaving an orphaned process:
    ```powershell
    adb -s $serial shell "ps -A | grep app_process"
    adb -s $serial forward --list
    ```
- [ ] **Record chipset & hardware `MediaCodec` encode latency in [docs/CHIPSET_MATRIX.md](CHIPSET_MATRIX.md)**
  - Collect non-identifying SoC/Wi-Fi metadata (`ro.product.model`, `ro.soc.model`, `ro.hardware`, `ro.build.version.release`, `dumpsys wifi`) per the matrix template and log real median/p95 encode latency (distinct from glass-to-glass latency).
