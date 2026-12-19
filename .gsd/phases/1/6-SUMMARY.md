---
phase: 1
plan: 6
completed_at: 2026-12-19T01:05:00Z
duration_minutes: 6
---

# Summary: Plan 1.6 — `mirror-helper/` Android Capture/Encode/Input Layer, Shizuku/ADB Entrypoints & DEX Packaging

## Results
- 3/3 tasks completed and verified cleanly on JDK 26 (`--release 17 -Xlint:all -Werror`), Android SDK `platforms/android-34/android.jar`, and `build-tools/36.0.0/d8.bat` (`--min-api 26`)
- `MirrorSessionTest` passed `11/11` checks on desktop JVM over real loopback TCP sockets (`127.0.0.1:0`) with fake `VideoSource` / `InputInjector` / `DisplayController`
- Real Android DEX archive built cleanly at `mirror-helper/build/mirror-helper.jar` (`81812` bytes, verified containing `classes.dex`) from `mirror-helper/build/mirror-helper-jvm.jar` (`84774` bytes) + `.tools/flatbuffers-java/flatbuffers-java.jar`
- Zero edits to `desktop-app/`, `protocol-spec/`, `.gsd/STATE.md`, or `.gsd/ROADMAP.md`
- No `git add` or `git commit` executed (left for orchestrator per instructions)

## Tasks Completed
| Task | Description | Status | Suggested Commit |
|------|-------------|--------|------------------|
| 1 | Implement `HelperContracts`, `SurfaceControlCapture`, `MediaCodecVideoEncoder`, and `InputManagerInjector` | ✅ Verified | `feat(phase-1): add Android capture, encoder, and input injection layer` |
| 2 | Implement `MirrorSession`, `ShizukuUserService`, and loopback-safe `AdbShellMain` | ✅ Verified | `feat(phase-1): add MirrorSession, ShizukuUserService, and AdbShellMain` |
| 3 | Implement & run `MirrorSessionTest` on JVM and dex `mirror-helper.jar` via `d8.bat` | ✅ Verified | `test(phase-1): add MirrorSessionTest and verify DEX packaging` |

## Deviations Applied
None — executed as planned.

(Minor implementation note: `MediaCodecVideoEncoder.defaultSecureDisplayFlag()` sets `secure = Build.VERSION.SDK_INT < Build.VERSION_CODES.S` because Android 12+ removed shell access to `CAPTURE_SECURE_VIDEO_OUTPUT` on `SurfaceControl.createDisplay`.)

## Files Changed
- `mirror-helper/src/main/java/dev/modorid/helper/HelperContracts.java` (new) — Pure-Java interfaces and value type (`EncodedPacket` with defensive byte-array copies and `T-08`-safe `toString()`, `PacketSink`, `VideoSource`, `InputInjector`, `DisplayController` with default no-op `setScreenPowerMode`, and `CallerAuthorizer`).
- `mirror-helper/src/main/java/dev/modorid/helper/SurfaceControlCapture.java` (new) — Reflection wrapper for hidden `android.view.SurfaceControl` (`createDisplay`, `openTransaction`, `setDisplaySurface`, `setDisplayProjection`, `setDisplayLayerStack`, `closeTransaction`, `destroyDisplay`) with descriptive `IllegalStateException` errors (zero swallowed reflection failures) and idempotent `close()`.
- `mirror-helper/src/main/java/dev/modorid/helper/MediaCodecVideoEncoder.java` (new) — `video/avc` `MediaCodec` encoder (`COLOR_FormatSurface`, `BITRATE_MODE_CBR`, `KEY_MAX_B_FRAMES = 0`, `KEY_LOW_LATENCY = 1` on API 30+), single retry using `EncoderConfig.fallbackBitrate(...)`, `SurfaceControlCapture` attached to `createInputSurface()`, background drain loop flagging `isConfig` / `isKeyframe` / `isEndOfStream`, `requestKeyframe()` via `PARAMETER_KEY_REQUEST_SYNC_FRAME`, and idempotent `close()` releasing capture, codec, and surface in chained `try/catch`.
- `mirror-helper/src/main/java/dev/modorid/helper/InputManagerInjector.java` (new) — Reflection-backed `injectInputEvent(InputEvent, int)` preferring `InputManagerGlobal.getInstance()` (API 34+) with fallback to `InputManager.getInstance()` (API 26–33), multi-touch `downTime` tracking per active pointer ID (`0..9`), invalid/`NaN` coordinate drop, `SCROLL` (`AXIS_HSCROLL` / `AXIS_VSCROLL`), `KEY` down+up `KeyEvent` pair with `InputModifier` -> `KeyEvent.META_*`, and `T-08`-safe error messages omitting keycodes/modifiers/coordinates.
- `mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java` (new) — Pure-Java session orchestrator driving `SessionState` (`IDLE -> STARTING -> STREAMING -> STOPPING -> STOPPED`), sending initial `Handshake` (`protocol_version = 1`, `H264`, Level 1 placeholder random key/nonce bytes), serializing all stream writes under a single `writeLock`, validating inbound `CHANNEL_INPUT` (`< 64 B`) and `CHANNEL_CONTROL` (`KeyframeRequest`, `DisconnectNotice`, `Heartbeat`, `Handshake` version-mismatch rejection with `DisconnectReason.PROTOCOL_MISMATCH`), and performing idempotent `finally` teardown (`DisconnectNotice` best-effort, `videoSource.close()`, `displayController.setScreenPowerMode(true)`, stream close, `STOPPED`).
- `mirror-helper/src/main/java/dev/modorid/helper/ShizukuUserService.java` (new) — `android.os.Binder` subclass exposing strictly 4 narrow transaction codes (`GET_VERSION`, `START_MIRROR`, `STOP_MIRROR`, `DESTROY`) with zero arbitrary shell execution methods; enforces pure-Java `enforceCallerAuthorized(int allowedUid, int callingUid)` (or injected `CallerAuthorizer`) before every `onTransact` dispatch (`THREAT_MODEL.md` `T-09`) and documents Phase 3/4 `Shizuku.bindUserService` wiring.
- `mirror-helper/src/main/java/dev/modorid/helper/AdbShellMain.java` (new) — Loopback-safe ADB dev entrypoint (`127.0.0.1:27183` default) with pure-Java `parseArgs` and `isLoopbackHost` (`127.0.0.1`, `::1`, `[::1]`, `localhost`); refuses non-loopback LAN hosts unless `--insecure-lan-dev-only` is passed (`CON-04`), emits a loud warning when enabled, binds a single-client `ServerSocket` with `tcpNoDelay`, and registers a clean shutdown hook.
- `mirror-helper/src/test/java/dev/modorid/helper/MirrorSessionTest.java` (new) — Zero-dependency JVM test runner covering full loopback session round-trip (`Handshake`, SPS/PPS config + IDR `VideoFrame`, `TOUCH_DOWN` + `KEY`, `KeyframeRequest`, `DisconnectNotice(USER_CLOSED)` teardown & idempotency), `PROTOCOL_MISMATCH` reply/stop (`T-03`), `EOF` teardown, `AdbShellMain` loopback enforcement (`CON-04`), `ShizukuUserService` UID auth + reflection check for zero shell methods (`T-09`), and `EncodedPacket` defensive copy + `T-08`-safe `toString()`.

## Local Untracked / Gitignored Build Outputs
- `mirror-helper/build/classes/android/` (compiled Android-linked helper classes)
- `mirror-helper/build/classes/test/dev/modorid/helper/MirrorSessionTest*.class`
- `mirror-helper/build/mirror-helper-jvm.jar` (`84774` bytes)
- `mirror-helper/build/mirror-helper.jar` (`81812` bytes, contains `classes.dex`)

## Verification
- **Task 1 compile (`javac --release 17 -Xlint:all -Werror` vs `android-34/android.jar`):** ✅ Passed (`Command exited with code 0`, zero warnings).
- **Task 2 compile (`javac --release 17 -Xlint:all -Werror` vs `android-34/android.jar`):** ✅ Passed (`Command exited with code 0`, zero warnings).
- **Task 3 test compile (`javac --release 17 -Xlint:all -Werror`):** ✅ Passed (`Command exited with code 0`, zero warnings).
- **Task 3 JVM execution (`java ... dev.modorid.helper.MirrorSessionTest`):** ✅ Passed:
  ```text
  PASS: MirrorSessionTest (11 checks passed)
  ```
- **Task 3 intermediate JAR (`jar cf mirror-helper/build/mirror-helper-jvm.jar ...`):** ✅ Passed (`Command exited with code 0`, `84774` bytes).
- **Task 3 DEX packaging (`build-tools/36.0.0/d8.bat --min-api 26 --lib android-34/android.jar --output mirror-helper/build/mirror-helper.jar ...`):** ✅ Passed (`Command exited with code 0`, `81812` bytes).
- **Task 3 DEX contents check (`jar tf mirror-helper/build/mirror-helper.jar`):** ✅ Passed:
  ```text
  classes.dex
  ```
- **Scope check (`git status --short`):** Only the 8 new Java files under `mirror-helper/src/` were added by this plan (pre-existing concurrent wave files `desktop-app/Cargo.lock`, `desktop-app/crates/modorid-transport/`, `.gsd/phases/1/`, and `android-mirroring-blueprint.md` left untouched).

## Pending Hardware Verification (for Plan 1.7 Checklist)
No physical Android device was connected during execution. The following runtime behaviors were verified for compilation and DEX linkage only and remain pending live-device testing:
- Live `SurfaceControl` virtual display creation/projection/destruction via `app_process` / Shizuku across Android API 26–35+ (note Android 14 QPR2+/15 builds may require fallback to `DisplayManager.createVirtualDisplay` if hidden `SurfaceControl.createDisplay` is removed).
- Live hardware `MediaCodec` H.264 CBR/zero-B-frame/low-latency encoding, SPS/PPS `BUFFER_FLAG_CODEC_CONFIG` emission, `PARAMETER_KEY_REQUEST_SYNC_FRAME` responsiveness, and bitrate fallback on vendor encoders.
- Live `InputManagerGlobal` (API 34+) / `InputManager` (API 26–33) touch, multi-touch, scroll, and key injection accuracy edge-to-edge.
- Live `Shizuku.bindUserService` binding and Binder UID rejection across apps (`T-09`), plus `adb forward tcp:27183 tcp:27183` end-to-end streaming soak (1080p60, 10+ min).

## Suggested Commit Sequence (for Orchestrator)
1. `git add mirror-helper/src/main/java/dev/modorid/helper/HelperContracts.java mirror-helper/src/main/java/dev/modorid/helper/SurfaceControlCapture.java mirror-helper/src/main/java/dev/modorid/helper/MediaCodecVideoEncoder.java mirror-helper/src/main/java/dev/modorid/helper/InputManagerInjector.java`
   -> `git commit -m "feat(phase-1): add Android capture, encoder, and input injection layer"`
2. `git add mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java mirror-helper/src/main/java/dev/modorid/helper/ShizukuUserService.java mirror-helper/src/main/java/dev/modorid/helper/AdbShellMain.java`
   -> `git commit -m "feat(phase-1): add MirrorSession, ShizukuUserService, and AdbShellMain"`
3. `git add mirror-helper/src/test/java/dev/modorid/helper/MirrorSessionTest.java`
   -> `git commit -m "test(phase-1): add MirrorSessionTest and verify DEX packaging"`
