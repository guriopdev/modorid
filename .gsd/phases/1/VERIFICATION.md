---
phase: 1
verified: 2026-12-19
status: passed
score: 11/11 automated/code must-haves verified (8 hardware/optional gates pending hardware)
is_re_verification: false
branch: feat/level-1-core-mvp
head_commit: a25a877
gaps: []
---

# Phase 1 Verification — Core Mirroring MVP (USB / Local LAN, Blueprint Level 1)

## Verdict Summary

- **Automated / Code Must-Haves:** **11 / 11 PASS** (zero failures, zero blocker anti-patterns).
- **Physical-Device / Optional Native-Library Gates:** **PENDING HARDWARE** (no physical Android device connected; FFmpeg dev libs/`libclang` not installed; `wgpu-renderer` and `tauri-app` optional features not built on host).
- **Overall Status:** **`pass`** for automated/code verification on `feat/level-1-core-mvp` (`a25a877`). Level 1 exit gates requiring physical hardware or optional FFmpeg dev libraries remain **strictly open** (`[ ]`) and must be executed before merging Phase 1 Level Check sign-off as hardware-complete.

> Note: Verification did **not** rely on any `*-SUMMARY.md` claims. Every result below comes from commands and source inspections executed directly against the repository during this verification run.

---

## 1. Automated / Code Must-Haves (11/11 PASS)

### Truths Matrix

| ID | Must-Have | Status | Empirical Evidence |
|----|-----------|--------|--------------------|
| M1 | Canonical 5-byte stream envelope locked in `protocol-spec/FRAMING.md` and Phase 0 `.fbs` schemas untouched & passing | PASS | Read `protocol-spec/FRAMING.md` (5-byte `[1B channel][4B BE len][payload]`, `VIDEO=0x01 <= 4 MiB`, `INPUT=0x02 <= 63 B`, `CONTROL=0x03 <= 4096 B`). `git diff ed4260b -- protocol-spec/video.fbs protocol-spec/input.fbs protocol-spec/control.fbs` returned empty. `verify_schemas.py` (`flatc 25.12.19`) exited `0`: all 3 schemas compiled zero-warning, all 5 `InputEventType` variants `48 B (< 64 B)`, `VideoFrame` `88 B`, `Handshake` `208 B`, `Heartbeat` `72 B`, 17 defs / 38 fields zero PII/credentials, `ALL CHECKS PASSED`. |
| M2 | `desktop-app/` Cargo workspace valid (`members = ["crates/*"]`, `exclude = ["src-tauri"]`); `modorid-protocol` wraps `flatc --rust` bindings with strict verifier, identifier checks & pre-allocation framing bounds | PASS | Read `desktop-app/Cargo.toml`, `crates/modorid-protocol/src/framing.rs`, and `crates/modorid-protocol/src/lib.rs`. `cargo test --manifest-path desktop-app/Cargo.toml --workspace` ran `modorid-protocol`: **`11 passed; 0 failed`** (`input_event_struct_is_24_bytes`, all 5 variants `< 64 B`, `decodes_golden_flatc_binary_key_vector`, `header_round_trip_and_big_endian_encoding`, `rejects_unknown_channel_ids`, `rejects_empty_payloads`, `rejects_oversized_and_accepts_boundary_lengths`, `rejects_wrong_identifiers_oversized_buffers_and_corruption`). |
| M3 | `modorid-core` builds without FFmpeg (`ffmpeg-hw` & `wgpu-renderer` feature-gated), parses H.264 Annex-B/SPS+PPS, enforces 1-frame `LatestFrameQueue`, accurate `InputMapper`, and `naga`-validates NV12 WGSL shader | PASS | Read `crates/modorid-core/Cargo.toml`, `src/decoder.rs`, `src/renderer.rs`, verified `src/shaders/nv12_to_rgba.wgsl` exists (1,428 B). `cargo test --workspace` ran `modorid-core`: **`22 passed; 0 failed`** (mixed 3/4-byte start codes, SPS/PPS cache, drop-oldest queue, `close()` wake, high-volume burst, 4-corner accuracy, letterbox guard, drag clamp/release, scroll NaN/spike guards, `48 B` keyboard packet, `nv12_wgsl_shader_validates_with_naga`). |
| M4 | `modorid-transport` exposes split-lane traits, loopback-default TCP carrier enforcing `CON-04`, 5-byte framing, `TCP_NODELAY`, `DisconnectNotice(USER_CLOSED)`, and injection-safe `adb forward` helper | PASS | Read `crates/modorid-transport/src/tcp.rs`, `src/adb.rs`, `tests/loopback.rs`. `cargo test --workspace` ran `modorid-transport`: **`8 unit + 4 loopback passed; 0 failed`** (`non_loopback_addresses_refused_unless_dev_opt_in`, `rejects_non_loopback_without_opt_in`, `validate_serial_rejects_injection_empty_flags_and_overlong`, `forward_guard_cleans_up_explicitly_and_on_drop`, `full_session_round_trip_and_clean_disconnect`, `disconnect_is_idempotent`, `rejects_oversized_input_and_unknown_channel`). |
| M5 | `modorid-desktop` CLI receiver wires all 3 crates, refuses plaintext non-loopback by default (`CON-04`), passes `--smoke-loopback`, and passes synthetic 6,000-frame 1080p60 queue soak test | PASS | Read `crates/modorid-desktop/src/main.rs`, `src/lib.rs`, `tests/smoke_e2e.rs`. `cargo test --workspace` ran `smoke_e2e.rs`: **`4 passed; 0 failed`** (`smoke_loopback_end_to_end`, `session_decoder_survives_idle_gap_between_frames`, `synthetic_6000_frame_queue_soak_bounded`, `cli_refuses_insecure_lan_by_default`). Live CLI run `--smoke-loopback` exited `0`: `ReceiverStats { frames_received: 4, frames_decoded: 3, frames_dropped: 0, input_sent: 9, bytes_received: 336, clean_disconnect: true }`. Live CLI run `--mode lan-dev --host 192.168.1.99` exited **`2`**: `error: refusing plaintext non-loopback address 192.168.1.99:27183; Level 2 QUIC/TLS 1.3 required (CON-04)`. |
| M6 | `desktop-app/` workspace passes `cargo clippy --workspace --all-targets -- -D warnings` | PASS | Exited `0` with zero Clippy warnings/errors across all targets. (Cargo emits 3 non-Clippy `unused_workspace_dependencies` warnings in `desktop-app/Cargo.toml` for `bytes`, `serde`, `serde_json`.) |
| M7 | `desktop-app/src-tauri/` provides strict-CSP Tauri v2 config (`core:default` only), optional `tauri-app` feature gate, and `SessionController` reusing `modorid-{protocol,transport,core}` with `CON-04` enforcement | PASS | Read `tauri.conf.json`, `capabilities/default.json` (`permissions: ["core:default"]`), `ui/index.html` (strict CSP, no remote scripts/eval), `Cargo.toml`, `src/lib.rs`, `src/main.rs`. `cargo test --manifest-path desktop-app/src-tauri/Cargo.toml`: **`8 passed; 0 failed`**. `cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings`: exited **`0`**, zero warnings. |
| M8 | `mirror-helper/` Gradle Kotlin DSL config targets `compileSdk = 34`, `minSdk = 26`, Java 17, `flatbuffers-java:25.2.10`, Shizuku `13.1.5`; pure-Java core logic passes JVM tests | PASS | Read `mirror-helper/build.gradle.kts`. Ran `dev.modorid.helper.CoreLogicTest`: **`PASS: CoreLogicTest (108 checks passed)`**, exit `0`. |
| M9 | `mirror-helper/` `WireFraming.java` & `ProtocolCodec.java` match `FRAMING.md` / `framing.rs` identically and prove byte-for-byte interop with `flatc 25.12.19 --binary` | PASS | Read `WireFraming.java` (5-byte BE envelope, pre-allocation bounds including signed Java `int` negative rejection, `T-08`-safe messages). Generated fresh 48 B `key_vec.bin` using `flatc 25.12.19 --binary` against `protocol-spec/input.fbs` and ran `dev.modorid.helper.WireFramingTest`: **`PASS: WireFramingTest (13 checks passed)`**, exit `0` (confirms Java encoding equals `flatc 25.12.19 --binary` byte-for-byte). |
| M10 | `mirror-helper/` Android capture/encode/input/session layer, UID-guarded `ShizukuUserService`, loopback-safe `AdbShellMain`, zero-warning `javac` compile against `android-34`, and valid DEX artifact | PASS | Read `SurfaceControlCapture.java`, `MediaCodecVideoEncoder.java`, `InputManagerInjector.java`, `MirrorSession.java`, `ShizukuUserService.java`, `AdbShellMain.java`. Ran `dev.modorid.helper.MirrorSessionTest` with `android-34/android.jar`: **`PASS: MirrorSessionTest (11 checks passed)`**, exit `0`. Cleanly recompiled all `mirror-helper/src/main/java` + `mirror-helper/build/generated/flatbuffers/java` with `javac --release 17 -Xlint:all -Werror` into a scratch directory: exited **`0`** (zero warnings). Verified `mirror-helper/build/mirror-helper.jar` (`81,812` B, newer than latest `.java` source) contains `classes.dex` via `jar tf` and verified `Modorid/Protocol/*`, `com/google/flatbuffers/*`, and `dev/modorid/helper/*` descriptors via `dexdump.exe -f`. |
| M11 | `docs/LEVEL1_CHECKLIST.md` separates host-verified vs hardware-pending items honestly; `.gitignore` and Git index contain zero jars/bins/secrets | PASS | Read `docs/LEVEL1_CHECKLIST.md` (all hardware/FFmpeg items remain `[ ]`) and `.gitignore` (excludes `target/`, `mirror-helper/{build,.gradle,out}/`, `.tools/`, `*.bin`, keys/secrets). `git ls-files "*.jar" "*.dex" "*.bin" "*.keystore" "*.jks" ".env*" "*.pem" "*.key"` returned empty. |

---

## 2. Raw Command Evidence Summary

| Command | Exit | Key Output |
|---------|------|------------|
| `cargo --version; rustc --version; cargo test --manifest-path desktop-app/Cargo.toml --workspace` | `0` | `cargo 1.100.1`, `rustc 1.100.1`; **49 passed; 0 failed; 0 ignored** (`modorid-core`: 22, `modorid-desktop`: 0 unit + 4 `smoke_e2e`, `modorid-protocol`: 11, `modorid-transport`: 8 unit + 4 `loopback`) |
| `cargo clippy --manifest-path desktop-app/Cargo.toml --workspace --all-targets -- -D warnings` | `0` | Zero Clippy warnings/errors (3 Cargo `unused_workspace_dependencies` warnings) |
| `cargo test --manifest-path desktop-app/src-tauri/Cargo.toml` | `0` | **8 passed; 0 failed; 0 ignored** |
| `cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings` | `0` | Clean finish, zero warnings |
| `cargo run --manifest-path desktop-app/Cargo.toml -p modorid-desktop -- --smoke-loopback` | `0` | `smoke-loopback passed: ReceiverStats { frames_received: 4, frames_decoded: 3, frames_dropped: 0, input_sent: 9, bytes_received: 336, clean_disconnect: true }` |
| `cargo run --manifest-path desktop-app/Cargo.toml -p modorid-desktop -- --mode lan-dev --host 192.168.1.99` | `2` | `error: refusing plaintext non-loopback address 192.168.1.99:27183; Level 2 QUIC/TLS 1.3 required (CON-04)` |
| `python protocol-spec/verify_schemas.py` (`flatc 25.12.19`) | `0` | All 3 schemas zero-warning, 5/5 `InputEventType` `48 B (< 64 B)`, `ALL CHECKS PASSED` |
| `java ... dev.modorid.helper.CoreLogicTest` | `0` | `PASS: CoreLogicTest (108 checks passed)` |
| `flatc --binary input.fbs key_vec.json` (`48 B key_vec.bin`) + `java ... dev.modorid.helper.WireFramingTest .../key_vec.bin` | `0` | `PASS: WireFramingTest (13 checks passed)` |
| `java ...;android-34/android.jar dev.modorid.helper.MirrorSessionTest` | `0` | `PASS: MirrorSessionTest (11 checks passed)` |
| `javac --release 17 -Xlint:all -Werror -d <scratch> ...` | `0` | Zero warnings/errors against `flatbuffers-java.jar` + `android-34/android.jar` |
| `jar tf mirror-helper/build/mirror-helper.jar` + `dexdump.exe -f <extracted>/classes.dex` | `0` | Contains `classes.dex` (`81,812` B jar) with all `Modorid/Protocol/*`, `com/google/flatbuffers/*`, and `dev/modorid/helper/*` classes |
| `git diff ed4260b -- protocol-spec/{video,input,control}.fbs` | `0` | Empty (Phase 0 schemas unchanged) |
| `git ls-files "*.jar" "*.dex" "*.bin" "*.keystore" "*.jks" ".env*" "*.pem" "*.key"` | `0` | Empty (zero tracked binary jars, `.bin` files, or secrets) |

---

## 3. Artifacts & Key Links Check

| Artifact | Exists | Substantive | Wired |
|----------|--------|-------------|-------|
| `protocol-spec/FRAMING.md` | Yes | Yes | Matches `framing.rs` & `WireFraming.java` |
| `desktop-app/Cargo.toml` | Yes | Yes | Workspace discovers all 4 crates, excludes `src-tauri` |
| `desktop-app/crates/modorid-protocol/` | Yes | Yes | Consumed by `modorid-core`, `modorid-transport`, `modorid-desktop`, `src-tauri` |
| `desktop-app/crates/modorid-core/` | Yes | Yes | Consumed by `modorid-desktop` & `src-tauri` (`validate_nv12_shader`) |
| `desktop-app/crates/modorid-transport/` | Yes | Yes | Consumed by `modorid-desktop` & `src-tauri` (`validate_security`) |
| `desktop-app/crates/modorid-desktop/` | Yes | Yes | End-to-end loopback CLI + `smoke_e2e.rs` |
| `desktop-app/src-tauri/` | Yes | Yes | Reuses `modorid-{protocol,transport,core}`; strict CSP + `core:default` |
| `mirror-helper/build.gradle.kts` | Yes | Yes | Matches `.tools/` `flatbuffers-java:25.2.10` version |
| `mirror-helper/src/main/java/dev/modorid/helper/*.java` | Yes | Yes | All 12 classes compiled cleanly & DEXed into `mirror-helper.jar` |
| `mirror-helper/build/mirror-helper.jar` | Yes (gitignored) | Yes (`81,812` B `classes.dex`) | Ready for `adb push` |
| `docs/LEVEL1_CHECKLIST.md` | Yes | Yes | Maps all Phase 1 checks cleanly (see minor drift note below) |

---

## 4. Anti-Pattern Scan & Non-Blocking Observations

`Select-String` across all handwritten `.rs`, `.java`, and `.wgsl` files (excluding `generated/`) found **zero** `TODO`, `FIXME`, `XXX`, `HACK`, `unimplemented!`, or `todo!` markers. Matches for `placeholder` were limited strictly to the intentional Level 1 random handshake byte placeholders in `MirrorSession.java` (documented as replaced in Level 2/3 by real QUIC/TLS 1.3 + ECDH material).

Non-blocking warnings/observations to carry forward:

1. **Checklist Drift (`docs/LEVEL1_CHECKLIST.md`):** Authored during Plan 1.7; does not yet include Plan 1.8's `desktop-app/src-tauri/` scaffold and 8 passing tests.
2. **Unused Workspace Dependencies (`desktop-app/Cargo.toml`):** Cargo reports 3 `unused_workspace_dependencies` warnings (`bytes`, `serde`, `serde_json`). Non-fatal; Clippy `-D warnings` exits `0`.
3. **Optional `ffmpeg-hw` Hwaccel Context (`modorid-core/src/decoder.rs`):** When `prefer_hardware == true && !allow_software_fallback`, `FfmpegDecoder::configure` currently returns `DecoderError::HardwareUnavailable("... hardware device context wiring requires runtime probe")`. Native D3D11VA/DXVA2/VAAPI/VideoToolbox hwaccel context creation remains to be wired when FFmpeg dev libraries are provisioned.
4. **`ShizukuUserService.TRANSACTION_START_MIRROR`:** Enforces caller UID authorization (`T-09`) and validates `EncoderConfig`, then throws `IllegalStateException("ShizukuUserService start requires Phase 3/4 android-app transport binder")` (expected for Level 1, where `AdbShellMain` carries bring-up).
5. **Pre-existing Phase 0 Script Output (`protocol-spec/verify_schemas.py`):** Prints `unprefixed=48 B, size_prefixed=48 B` (no impact on Phase 1, which strictly uses unprefixed 48 B payloads verified by both Rust and Java tests).
6. **Build Toolchain Deferral:** `mirror-helper` uses direct `javac --release 17` + `d8.bat` instead of `./gradlew` because host JDK is `26.0.1` (AGP 8.x targets JDK 17/21); `./gradlew test lint` is scheduled for Phase 4. Likewise `src-tauri` gates `tauri` behind optional feature `tauri-app` pending Phase 3/4 `build.rs` / `tauri-build` / WebView2 provisioning.

---

## 5. Pending Hardware & Optional-Dependency Gates (PENDING HARDWARE)

None of the items below can pass without optional native dev libraries or a physical Android handset. They remain `[ ]` in `docs/LEVEL1_CHECKLIST.md`:

| Gate | Requirement | Status | Why Pending |
|------|-------------|--------|-------------|
| H1 | `cargo check --workspace --features ffmpeg-hw` + D3D11VA/DXVA2 hwaccel context probe | PENDING HARDWARE | FFmpeg dev libs and `libclang` are not installed on this host (and hwaccel context wiring in `FfmpegDecoder::configure` needs live FFmpeg validation). |
| H2 | `cargo check --workspace --features wgpu-renderer` | PENDING HARDWARE / OPTIONAL | Not run during this host verification pass (default build uses `naga` headless WGSL validation). |
| H3 | Push `mirror-helper/build/mirror-helper.jar`, `adb forward tcp:27183 tcp:27183`, launch `AdbShellMain`, and connect `modorid-desktop --mode usb` | PENDING HARDWARE | No physical Android device attached. |
| H4 | Runtime verification of `SurfaceControl` virtual display (incl. Android 14 QPR2+/15+ compatibility), hardware `MediaCodec` CBR / zero B-frame / low-latency / IDR sync request, `InputManagerGlobal`/`InputManager` injection, and `ShizukuUserService` UID guard | PENDING HARDWARE | Requires physical Android handset (and `android-app/` in Phase 3 for `Shizuku.bindUserService`). |
| H5 | **`NFR-02`** — Sustained 1080p @ 60 fps soak test for 10+ minutes without crashes or memory leaks | PENDING HARDWARE | Requires live `mirror-helper` + `ffmpeg-hw` + `wgpu-renderer` on physical Android handset. |
| H6 | **`NFR-03`** — Glass-to-glass latency `< 50 ms` (USB) and `< 80 ms` (5 GHz LAN) | PENDING HARDWARE | Requires physical handset + high-fps camera/photodiode rig. |
| H7 | Physical edge-to-edge input accuracy (4 corners, drag release, scroll, ASCII typing, Back/Home) with Developer Options **Pointer location** enabled | PENDING HARDWARE | Requires physical Android handset. |
| H8 | Physical window-close clean disconnect (no orphaned `app_process`, `adb forward --list` empty) and logging real `MediaCodec` encode latency in `docs/CHIPSET_MATRIX.md` | PENDING HARDWARE | Requires physical Android handset. |

---

## 6. Final Determination

- **Automated / Code Phase 1 Status:** **PASS (`11/11` verified, `0` failures, `0` gap closure plans required).**
- **Git State:** Untouched (verified `git status -sb` unchanged: branch `feat/level-1-core-mvp`, pre-existing untracked `.gsd/phases/1/` and `android-mirroring-blueprint.md`).
- **Next Gate:** Hardware bring-up and `ffmpeg-hw` / `wgpu-renderer` checks listed in Section 5 and `docs/LEVEL1_CHECKLIST.md` remain **PENDING HARDWARE** before Phase 1 Level Check exit sign-off.
