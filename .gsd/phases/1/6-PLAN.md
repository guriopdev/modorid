---
phase: 1
plan: 6
wave: 3
depends_on:
  - 2
  - 5
gap_closure: false
files_modified:
  - mirror-helper/src/main/java/dev/modorid/helper/HelperContracts.java
  - mirror-helper/src/main/java/dev/modorid/helper/SurfaceControlCapture.java
  - mirror-helper/src/main/java/dev/modorid/helper/MediaCodecVideoEncoder.java
  - mirror-helper/src/main/java/dev/modorid/helper/InputManagerInjector.java
  - mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java
  - mirror-helper/src/main/java/dev/modorid/helper/ShizukuUserService.java
  - mirror-helper/src/main/java/dev/modorid/helper/AdbShellMain.java
  - mirror-helper/src/test/java/dev/modorid/helper/MirrorSessionTest.java
autonomous: true
must_haves:
  truths:
    - "Capture, encode, display, and input injection are decoupled behind `HelperContracts` interfaces so `MirrorSession` is fully testable on desktop JVM with fakes."
    - "`MediaCodecVideoEncoder` configures `video/avc` with `COLOR_FormatSurface`, `BITRATE_MODE_CBR`, `KEY_MAX_B_FRAMES = 0`, `KEY_LOW_LATENCY = 1` (API 30+), flags codec config buffers (`VideoFlags.CONFIG`) and IDR sync frames (`is_keyframe = true`), and always releases resources on teardown."
    - "`SurfaceControlCapture` and `InputManagerInjector` wrap Android hidden APIs cleanly via reflection targeting API 26–35+ (supporting `InputManagerGlobal` on API 34+ fallback) with zero silently swallowed failures."
    - "`ShizukuUserService` enforces explicit caller UID authorization (`Binder.getCallingUid()`) rejecting unauthorized apps (`THREAT_MODEL.md` `T-09`) and exposes zero arbitrary shell execution methods."
    - "`AdbShellMain` binds `127.0.0.1` loopback by default and refuses non-loopback LAN addresses unless `--insecure-lan-dev-only` is passed (`CON-04`)."
    - "All `mirror-helper` Android classes compile cleanly against `android-34/android.jar` and dex into `mirror-helper/build/mirror-helper.jar` via `build-tools/36.0.0/d8.bat`."
  artifacts:
    - "mirror-helper/src/main/java/dev/modorid/helper/HelperContracts.java"
    - "mirror-helper/src/main/java/dev/modorid/helper/SurfaceControlCapture.java"
    - "mirror-helper/src/main/java/dev/modorid/helper/MediaCodecVideoEncoder.java"
    - "mirror-helper/src/main/java/dev/modorid/helper/InputManagerInjector.java"
    - "mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java"
    - "mirror-helper/src/main/java/dev/modorid/helper/ShizukuUserService.java"
    - "mirror-helper/src/main/java/dev/modorid/helper/AdbShellMain.java"
    - "mirror-helper/src/test/java/dev/modorid/helper/MirrorSessionTest.java"
  key_links:
    - "`MirrorSession` wires `WireFraming` + `ProtocolCodec` + `SessionState` + `HelperContracts` together and releases capture/encoder/socket in `finally` on `DisconnectNotice` or EOF."
    - "`d8.bat` packages compiled helper classes + `flatbuffers-java` into a real Android DEX artifact (`mirror-helper/build/mirror-helper.jar`)."
---

# Plan 1.6: `mirror-helper/` Android Capture/Encode/Input Layer, Shizuku/ADB Entrypoints & DEX Packaging

## Objective
Implement the Android-facing privileged helper layer (`SurfaceControlCapture`, `MediaCodecVideoEncoder`, `InputManagerInjector`), the session orchestrator (`MirrorSession`), the UID-guarded `ShizukuUserService`, and the loopback-safe `AdbShellMain` fallback, verify session/teardown behavior via JVM tests with fakes, compile against `android-34/android.jar`, and package a real DEX jar via `d8.bat`.

## Context
Load these files for context:
- `.gsd/SPEC.md` (`CON-04`)
- `docs/THREAT_MODEL.md` (`T-09`: privileged helper IPC caller authorization)
- `protocol-spec/FRAMING.md`
- `mirror-helper/src/main/java/dev/modorid/helper/EncoderConfig.java`
- `mirror-helper/src/main/java/dev/modorid/helper/InputCoordinateMapper.java`
- `mirror-helper/src/main/java/dev/modorid/helper/SessionState.java`
- `mirror-helper/src/main/java/dev/modorid/helper/WireFraming.java`
- `mirror-helper/src/main/java/dev/modorid/helper/ProtocolCodec.java`

Toolchain notes:
- `C:\Users\Acer\AppData\Local\Android\Sdk\platforms\android-34\android.jar`
- `C:\Users\Acer\AppData\Local\Android\Sdk\build-tools\36.0.0\d8.bat`
- Cached `.tools/flatbuffers-java/flatbuffers-java.jar` and `mirror-helper/build/generated/flatbuffers/java` from Plan 1.5.
- Note: No physical Android device is connected right now — JVM tests verify `MirrorSession` + CLI/security guards, while `javac` + `d8.bat` verify real Android SDK linkage and DEX bytecode generation!
- Do NOT run `git commit` or `git branch`.

## Tasks

<task type="auto">
  <name>Create `HelperContracts`, `SurfaceControlCapture`, `MediaCodecVideoEncoder`, and `InputManagerInjector`</name>
  <files>
    mirror-helper/src/main/java/dev/modorid/helper/HelperContracts.java
    mirror-helper/src/main/java/dev/modorid/helper/SurfaceControlCapture.java
    mirror-helper/src/main/java/dev/modorid/helper/MediaCodecVideoEncoder.java
    mirror-helper/src/main/java/dev/modorid/helper/InputManagerInjector.java
  </files>
  <action>
    1. `HelperContracts.java` (pure Java — no `android.*` imports!):
       - `EncodedPacket(byte[] data, long timestampUs, boolean isKeyframe, boolean isConfig, boolean isEndOfStream)`
       - `VideoSource` interface (`start(EncoderConfig, PacketSink)`, `requestKeyframe()`, `close()`).
       - `PacketSink` functional interface (`onPacket(EncodedPacket)`).
       - `InputInjector` interface (`inject(ProtocolCodec.DecodedInput)`).
       - `DisplayController` interface (`setScreenPowerMode(boolean on)` — placeholder hook cleanly ready for Phase 4 Dark Screen Mode, default no-op when unsupported!).
       - `CallerAuthorizer` interface (`isCallerAllowed(int callingUid)`).
    2. `SurfaceControlCapture.java` (uses `android.view.Surface`, `android.graphics.Rect`, `android.os.IBinder`, reflection for `@hide` `android.view.SurfaceControl`):
       - Implements `createVirtualDisplay(String name, int width, int height, Surface outputSurface, boolean secure)` modeled on `scrcpy-server`: tries `SurfaceControl.createDisplay` / `openTransaction` / `setDisplaySurface` / `setDisplayProjection` / `setDisplayLayerStack` / `closeTransaction` and cleanly fails with descriptive `IllegalStateException` if hidden APIs differ on a newer Android release (no swallowed exceptions!).
       - `close()` destroys the virtual display token idempotently inside `try/finally`.
    3. `MediaCodecVideoEncoder.java` (implements `HelperContracts.VideoSource` using `android.media.MediaCodec`, `MediaFormat`, `MediaCodec.BufferInfo`):
       - Configures `MediaCodec.createEncoderByType(EncoderConfig.MIME_AVC)` with `COLOR_FormatSurface`, `KEY_BITRATE_MODE = BITRATE_MODE_CBR`, `KEY_BIT_RATE`, `KEY_FRAME_RATE`, `KEY_I_FRAME_INTERVAL`, `KEY_MAX_B_FRAMES = 0`, and on `Build.VERSION.SDK_INT >= 30` sets `KEY_LOW_LATENCY = 1`.
       - Retries once with `EncoderConfig.fallbackBitrate(...)` if `configure()` rejects the initial bitrate.
       - Attaches `SurfaceControlCapture` to `codec.createInputSurface()`.
       - Drains `dequeueOutputBuffer` loop emitting `EncodedPacket` with `isConfig` when `BUFFER_FLAG_CODEC_CONFIG` is set and `isKeyframe` when `BUFFER_FLAG_KEY_FRAME` is set.
       - `requestKeyframe()` triggers `PARAMETER_KEY_REQUEST_SYNC_FRAME`.
       - `close()` stops/releases `SurfaceControlCapture` and `MediaCodec` cleanly and idempotently.
    4. `InputManagerInjector.java` (implements `HelperContracts.InputInjector` using `InputCoordinateMapper`, `android.view.MotionEvent`, `android.view.KeyEvent`, `android.os.SystemClock`):
       - Resolves `injectInputEvent(InputEvent, int mode)` via reflection on `android.hardware.input.InputManagerGlobal.getInstance()` (API 34+) with fallback to `android.hardware.input.InputManager.getInstance()` (API 26–33).
       - Maps `TOUCH_DOWN`, `TOUCH_MOVE`, `TOUCH_UP` tracking `downTime` per active pointer ID (ignoring invalid `NaN` coords safely), `SCROLL` via `MotionEvent.ACTION_SCROLL` (`AXIS_HSCROLL`/`AXIS_VSCROLL`), and `KEY` via down+up `KeyEvent` pair with `InputModifier` -> `KeyEvent.META_*` flags.
       - Never logs keycodes or coordinates (`THREAT_MODEL.md` §5).

    AVOID: Silently catching `Throwable` around reflection calls or importing non-SDK `@hide` classes directly (breaks compilation against `android-34/android.jar`).
    USE: Clean reflection with clear failure messages and idempotent `close()` teardown.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User")
    $androidJar = "C:\Users\Acer\AppData\Local\Android\Sdk\platforms\android-34\android.jar"
    $fbJar = ".tools/flatbuffers-java/flatbuffers-java.jar"
    New-Item -ItemType Directory -Force -Path mirror-helper/build/classes/android | Out-Null
    javac --release 17 -Xlint:all -Werror -cp "$androidJar;$fbJar;mirror-helper/build/classes/main;mirror-helper/build/classes/wire" -d mirror-helper/build/classes/android `
      mirror-helper/src/main/java/dev/modorid/helper/HelperContracts.java `
      mirror-helper/src/main/java/dev/modorid/helper/SurfaceControlCapture.java `
      mirror-helper/src/main/java/dev/modorid/helper/MediaCodecVideoEncoder.java `
      mirror-helper/src/main/java/dev/modorid/helper/InputManagerInjector.java
  </verify>
  <done>All 4 files compile cleanly against `android-34/android.jar` with `javac --release 17 -Xlint:all -Werror`.</done>
</task>

<task type="auto">
  <name>Implement `MirrorSession`, `ShizukuUserService`, and loopback-safe `AdbShellMain`</name>
  <files>
    mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java
    mirror-helper/src/main/java/dev/modorid/helper/ShizukuUserService.java
    mirror-helper/src/main/java/dev/modorid/helper/AdbShellMain.java
  </files>
  <action>
    1. `MirrorSession.java` (pure Java — accepts `InputStream`, `OutputStream`, `EncoderConfig`, `HelperContracts.VideoSource`, `HelperContracts.InputInjector`):
       - Drives `SessionState` lifecycle (`IDLE -> STARTING -> STREAMING -> STOPPING -> STOPPED`).
       - Sends initial `ControlMessage(Handshake)` containing `protocol_version = 1`, caller-supplied session nonce/hash/ephemeral placeholder bytes (Level 1 dev session only — Level 2/3 replaces with real cryptographic handshake), and `DeviceCapabilities` (`max_width`, `max_height`, `max_fps`, `CapabilityFlags.H264`).
       - Synchronizes writes to `OutputStream` with a single `writeLock` so video frames and control messages never interleave bytes!
       - Runs read loop handling `CHANNEL_INPUT` (validates `< 64 B`, decodes, calls `injector.inject(...)`) and `CHANNEL_CONTROL` (`KeyframeRequest` -> `videoSource.requestKeyframe()`, `DisconnectNotice` -> initiates clean stop!).
       - On EOF, `DisconnectNotice`, error, or `requestStop(reason)`: emits `DisconnectNotice` best-effort, calls `videoSource.close()` idempotently, closes streams, marks `STOPPED`.
    2. `ShizukuUserService.java` (extends `android.os.Binder`):
       - Stores `int allowedCallerUid` (or `CallerAuthorizer` delegate injected for testing) — **MUST** delegate to `public static void enforceCallerAuthorized(int allowedUid, int callingUid)` (pure Java, zero `android.os.Binder` runtime calls so it is directly runnable on desktop JVM against stub `android.jar`!) on every `onTransact` command before dispatching, throwing `SecurityException` on mismatch (`THREAT_MODEL.md` `T-09`!).
       - Exposes ONLY narrow transaction codes: `TRANSACTION_GET_VERSION`, `TRANSACTION_START_MIRROR`, `TRANSACTION_STOP_MIRROR`, `TRANSACTION_DESTROY` — zero arbitrary shell execution method!
       - Documents clearly how `android-app/` binds via `Shizuku.bindUserService` in Phase 3/4.
    3. `AdbShellMain.java` (ADB dev fallback launched via `CLASSPATH=/data/local/tmp/mirror-helper.jar app_process / dev.modorid.helper.AdbShellMain ...`):
       - Pure-Java `public static` CLI parser `parseArgs(String[] args)` (zero `android.*` runtime calls!) supporting `--host`, `--port` (default `27183`), `--width` (default `1280`), `--height` (default `720`), `--fps` (default `60`), `--bitrate` (default `8_000_000`), `--insecure-lan-dev-only`.
       - `isLoopbackHost(String host)` accepting only `127.0.0.1`, `::1`, or `localhost`; **refuses** any non-loopback host unless `--insecure-lan-dev-only` is set (printing loud warning citing `CON-04` and Level 2 QUIC/TLS 1.3!).
       - Accepts a single client on `ServerSocket`, runs `MirrorSession` wired to `MediaCodecVideoEncoder` + `InputManagerInjector`, registers `Runtime.getRuntime().addShutdownHook(...)` for clean teardown.

    AVOID: Unsynchronized concurrent `OutputStream` writes, exposing shell execution in `ShizukuUserService`, or binding `0.0.0.0` by default in `AdbShellMain`.
    USE: Single `writeLock`, strict UID authorization check (`T-09`), and loopback-only default (`CON-04`).
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User")
    $androidJar = "C:\Users\Acer\AppData\Local\Android\Sdk\platforms\android-34\android.jar"
    $fbJar = ".tools/flatbuffers-java/flatbuffers-java.jar"
    javac --release 17 -Xlint:all -Werror -cp "$androidJar;$fbJar;mirror-helper/build/classes/main;mirror-helper/build/classes/wire;mirror-helper/build/classes/android" -d mirror-helper/build/classes/android `
      mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java `
      mirror-helper/src/main/java/dev/modorid/helper/ShizukuUserService.java `
      mirror-helper/src/main/java/dev/modorid/helper/AdbShellMain.java
  </verify>
  <done>`MirrorSession`, `ShizukuUserService`, and `AdbShellMain` compile cleanly against `android-34/android.jar` with `-Xlint:all -Werror`.</done>
</task>

<task type="auto">
  <name>Run `MirrorSessionTest` on JVM and package real DEX `mirror-helper.jar` via `d8.bat`</name>
  <files>
    mirror-helper/src/test/java/dev/modorid/helper/MirrorSessionTest.java
  </files>
  <action>
    1. Write `MirrorSessionTest.java` (zero-dependency JVM test runner) using fake `VideoSource` and fake `InputInjector` over piped/byte-array streams (or loopback `ServerSocket`/`Socket` on `127.0.0.1:0`):
       - Verifies `Handshake` sent on connect (`protocol_version == 1`, `H264` capability).
       - Verifies synthetic video config + IDR packet arrives framed on `CHANNEL_VIDEO` with `isKeyframe`/`CONFIG` flags preserved.
       - Sends `InputPacket` (`TOUCH_DOWN`, `KEY`) on `CHANNEL_INPUT` and asserts fake `InputInjector` received exact normalized coords and keycode.
       - Sends `KeyframeRequest` on `CHANNEL_CONTROL` and asserts `fakeVideoSource.keyframeRequests == 1`.
       - Sends `DisconnectNotice(USER_CLOSED)` and asserts `MirrorSession` closes `fakeVideoSource` exactly once and transitions cleanly to `STOPPED`.
       - Verifies `AdbShellMain.parseArgs` accepts `127.0.0.1` by default, rejects `192.168.1.50` without `--insecure-lan-dev-only`, and accepts `192.168.1.50` with the flag.
       - Verifies `ShizukuUserService.enforceCallerAuthorized(allowedUid, callingUid)` allows matching UID and throws `SecurityException` on unauthorized UID.
    2. Package ALL compiled classes (`main`, `wire`, `android`) into an intermediate jar `mirror-helper/build/mirror-helper-jvm.jar` via `jar cf` (avoids Windows 8191-char command-line limits!), then dex it together with `.tools/flatbuffers-java/flatbuffers-java.jar` into `mirror-helper/build/mirror-helper.jar` using `C:\Users\Acer\AppData\Local\Android\Sdk\build-tools\36.0.0\d8.bat --min-api 26 --lib <android-34/android.jar> --output mirror-helper/build/mirror-helper.jar mirror-helper/build/mirror-helper-jvm.jar .tools/flatbuffers-java/flatbuffers-java.jar` (verify `classes.dex` exists inside the generated jar!).

    AVOID: Skipping `d8` dexing, passing hundreds of `.class` args directly to `d8.bat` on Windows, or declaring `mirror-helper.jar` tested on a phone when no device is attached.
    USE: Intermediate `jar cf` + real `d8.bat` DEX compilation + JVM loopback `MirrorSessionTest`.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User")
    $androidJar = "C:\Users\Acer\AppData\Local\Android\Sdk\platforms\android-34\android.jar"
    $fbJar = ".tools/flatbuffers-java/flatbuffers-java.jar"
    $d8 = "C:\Users\Acer\AppData\Local\Android\Sdk\build-tools\36.0.0\d8.bat"
    javac --release 17 -Xlint:all -Werror -cp "$androidJar;$fbJar;mirror-helper/build/classes/main;mirror-helper/build/classes/wire;mirror-helper/build/classes/android" -d mirror-helper/build/classes/test `
      mirror-helper/src/test/java/dev/modorid/helper/MirrorSessionTest.java
    java -cp "$androidJar;$fbJar;mirror-helper/build/classes/main;mirror-helper/build/classes/wire;mirror-helper/build/classes/android;mirror-helper/build/classes/test" dev.modorid.helper.MirrorSessionTest
    if ($LASTEXITCODE -ne 0) { throw "MirrorSessionTest failed" }
    jar cf mirror-helper/build/mirror-helper-jvm.jar -C mirror-helper/build/classes/main . -C mirror-helper/build/classes/wire . -C mirror-helper/build/classes/android .
    if ($LASTEXITCODE -ne 0) { throw "jar packaging failed" }
    & $d8 --min-api 26 --lib $androidJar --output mirror-helper/build/mirror-helper.jar mirror-helper/build/mirror-helper-jvm.jar $fbJar
    if ($LASTEXITCODE -ne 0) { throw "d8 failed" }
    jar tf mirror-helper/build/mirror-helper.jar | Select-String "classes\.dex"
  </verify>
  <done>`MirrorSessionTest` passes 100% (including unauthorized-UID rejection and `DisconnectNotice` teardown) and `d8.bat` produces a valid `mirror-helper/build/mirror-helper.jar` containing `classes.dex`.</done>
</task>

## Must-Haves
- [ ] `SurfaceControlCapture`, `MediaCodecVideoEncoder`, and `InputManagerInjector` compile cleanly against `android-34/android.jar`.
- [ ] `ShizukuUserService` enforces caller UID authorization (`T-09`).
- [ ] `AdbShellMain` defaults to loopback-only (`CON-04`).
- [ ] `MirrorSessionTest` passes full session, input, keyframe request, and clean teardown assertions.
- [ ] `mirror-helper/build/mirror-helper.jar` builds cleanly via `d8.bat` and contains `classes.dex`.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Record physical-device tests (live `SurfaceControl` + `MediaCodec` + `InputManager` + Shizuku bind) honestly as pending hardware verification in Plan 1.7's checklist
