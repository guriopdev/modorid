---
phase: 1
plan: 2
wave: 1
depends_on: []
gap_closure: false
files_modified:
  - mirror-helper/.gitkeep
  - mirror-helper/settings.gradle.kts
  - mirror-helper/build.gradle.kts
  - mirror-helper/gradle.properties
  - mirror-helper/src/main/java/dev/modorid/helper/EncoderConfig.java
  - mirror-helper/src/main/java/dev/modorid/helper/InputCoordinateMapper.java
  - mirror-helper/src/main/java/dev/modorid/helper/SessionState.java
  - mirror-helper/src/test/java/dev/modorid/helper/CoreLogicTest.java
autonomous: true
must_haves:
  truths:
    - "`mirror-helper/` has valid Gradle Kotlin DSL build configuration targeting `compileSdk = 34`, `minSdk = 26`, Java 17 bytecode, with `flatbuffers-java` and Shizuku API dependencies declared."
    - "`EncoderConfig` enforces `video/avc`, CBR bitrate mode, `maxBFrames = 0`, `lowLatency = true`, even-aligned dimensions, and valid frame-rate/bitrate bounds."
    - "`InputCoordinateMapper` accurately maps normalized `[0.0, 1.0]` coordinates across all 4 screen edges/corners and safely guards `NaN`, infinity, and out-of-range inputs."
    - "`SessionState` enforces legal lifecycle transitions with idempotent teardown (`STOPPED` reachable from any active state)."
    - "All pure-Java helper core classes and unit tests compile with `javac --release 17` and pass on the local JVM with zero Android device connected."
  artifacts:
    - "mirror-helper/settings.gradle.kts"
    - "mirror-helper/build.gradle.kts"
    - "mirror-helper/gradle.properties"
    - "mirror-helper/src/main/java/dev/modorid/helper/EncoderConfig.java"
    - "mirror-helper/src/main/java/dev/modorid/helper/InputCoordinateMapper.java"
    - "mirror-helper/src/main/java/dev/modorid/helper/SessionState.java"
    - "mirror-helper/src/test/java/dev/modorid/helper/CoreLogicTest.java"
  key_links:
    - "Package `dev.modorid.helper` is structured cleanly for Plan 1.5 (wire codec) and Plan 1.6 (Android `SurfaceControl`/`MediaCodec`/`InputManager` + Shizuku/ADB entrypoints)."
---

# Plan 1.2: `mirror-helper/` Gradle Skeleton & Pure-Java Core Logic

## Objective
Scaffold the `mirror-helper/` project structure (Gradle Kotlin DSL scripts targeting Android API 34 / Java 17 bytecode) and implement the pure-Java, device-independent core logic (`EncoderConfig`, `InputCoordinateMapper`, `SessionState`) verified by deterministic JVM unit tests on this host.

## Context
Load these files for context:
- `.gsd/SPEC.md`
- `.gsd/ROADMAP.md`
- `docs/BLUEPRINT.md` (section 5 Level 1 — `mirror-helper/`)
- `protocol-spec/input.fbs`

Toolchain notes:
- Android SDK is at `C:\Users\Acer\AppData\Local\Android\Sdk` (platforms: `android-34`, `android-36.1`, `android-37.0`; build-tools: `34.0.0`, `36.0.0`).
- Java `26.0.1` is on `PATH`; Android Studio JBR `25.0.2` is also installed. NO Gradle wrapper (`gradlew`) exists yet — do NOT fabricate a `gradle-wrapper.jar` or assume AGP runs on Java 26.0.1. Verify compilation and unit tests directly with `javac --release 17` and `java` (outputting compiled classes into `mirror-helper/build/`, which is gitignored).
- Do NOT run `git commit` or `git branch`.

## Tasks

<task type="auto">
  <name>Create `mirror-helper/` Gradle Kotlin DSL skeleton and remove `.gitkeep`</name>
  <files>
    mirror-helper/.gitkeep
    mirror-helper/settings.gradle.kts
    mirror-helper/build.gradle.kts
    mirror-helper/gradle.properties
  </files>
  <action>
    1. Delete `mirror-helper/.gitkeep`.
    2. Create `mirror-helper/settings.gradle.kts` setting `rootProject.name = "mirror-helper"`, Google + MavenCentral repositories in `pluginManagement` and `dependencyResolutionManagement`.
    3. Create `mirror-helper/gradle.properties` with `org.gradle.jvmargs=-Xmx2048m`, `android.useAndroidX=true`, `android.nonTransitiveRClass=true`.
    4. Create `mirror-helper/build.gradle.kts` declaring Android library/application conventions (`compileSdk = 34`, `minSdk = 26`, Java 17 `sourceCompatibility`/`targetCompatibility`), FlatBuffers codegen task invoking `flatc --java` from `../protocol-spec/{video,input,control}.fbs` into `build/generated/flatbuffers/java`, and dependencies for `com.google.flatbuffers:flatbuffers-java` (verify exact published version on Maven Central via `Invoke-RestMethod` against `repo1.maven.org/maven2/com/google/flatbuffers/flatbuffers-java/maven-metadata.xml` matching `flatc 25.12.19` or latest 25.x/24.x) and `dev.rikka.shizuku:api` / `dev.rikka.shizuku:provider` (likewise verify current published version on Maven Central before writing the string — zero guessed versions!).
       - Note in a brief header comment that Phase 1 verifies bytecode compilation + DEX directly with `javac --release 17` + `android-34/android.jar` + `build-tools/36.0.0/d8.bat`, and `./gradlew test lint` will be activated once a Gradle wrapper with an AGP-compatible JDK (17/21) is provisioned (Phase 4).

    AVOID: Hardcoding unverified Maven artifact versions or committing `gradle-wrapper.jar` without running `gradle wrapper`.
    USE: Verified Maven Central metadata versions and clean `compileSdk = 34` matching the locally installed SDK.
  </action>
  <verify>
    Test-Path mirror-helper/settings.gradle.kts
    Test-Path mirror-helper/build.gradle.kts
    Test-Path mirror-helper/gradle.properties
    if (Test-Path mirror-helper/.gitkeep) { throw ".gitkeep should be removed" }
    Select-String -Path mirror-helper/build.gradle.kts -Pattern "compileSdk\s*=\s*34"
    Select-String -Path mirror-helper/build.gradle.kts -Pattern "flatbuffers-java"
    Select-String -Path mirror-helper/build.gradle.kts -Pattern "rikka.shizuku"
  </verify>
  <done>`mirror-helper/` Gradle Kotlin DSL files exist with verified dependency versions, `compileSdk = 34`, `minSdk = 26`, Java 17 target, and `mirror-helper/.gitkeep` is removed.</done>
</task>

<task type="auto">
  <name>Implement `EncoderConfig`, `InputCoordinateMapper`, and `SessionState`</name>
  <files>
    mirror-helper/src/main/java/dev/modorid/helper/EncoderConfig.java
    mirror-helper/src/main/java/dev/modorid/helper/InputCoordinateMapper.java
    mirror-helper/src/main/java/dev/modorid/helper/SessionState.java
  </files>
  <action>
    Keep all three classes strictly pure Java (`java.*` imports only, NO `android.*` imports) so they run cleanly on both desktop JVM and Android ART (`minSdk 26`):
    1. `EncoderConfig.java`:
       - Immutable config record/class (`MIME_AVC = "video/avc"`, `width`, `height`, `fps`, `bitrateBps`, `iFrameIntervalSec`, `maxBFrames = 0`, `lowLatency = true`, `cbrMode = true`).
       - Default factory `default1080p60()` (1920x1080, 60 fps, 8 Mbps CBR, `iFrameIntervalSec = 1`, `maxBFrames = 0`, `lowLatency = true`).
       - `alignEven(int value)` rounding down to positive even integer (minimum 16) because hardware H.264 encoders require even dimensions (reject `<= 0` with `IllegalArgumentException`).
       - `validate()` enforcing: width/height >= 16 and even, fps in `[1, 120]`, bitrate in `[250_000, 50_000_000]`, `maxBFrames == 0` (zero B-frames required for low-latency mirroring).
       - `fallbackBitrate(int currentBitrate)` returning a stepped-down bitrate (e.g., 75% floored at 1 Mbps) for encoder retry if hardware rejects high bitrate.
       - Constants for Android `MediaFormat` keys (`KEY_MAX_B_FRAMES = "max-bframes"`, `KEY_LOW_LATENCY = "low-latency"`) so `MediaCodecVideoEncoder` reuses them consistently.
    2. `InputCoordinateMapper.java`:
       - Constructed with positive display dimensions `(displayWidth, displayHeight)`.
       - `mapNormalizedToPixel(float normX, float normY) -> PointF` (or small immutable `PixelPoint(float x, float y)`):
         - Reject `NaN` or infinite values safely (return `null` so invalid packets are dropped rather than injecting garbage!).
         - Clamp `normX`/`normY` to `[0.0f, 1.0f]`.
         - Map `0.0 -> 0.0f` and `1.0 -> (displayWidth - 1)` / `(displayHeight - 1)` so all 4 screen edges and corners map accurately without overflowing out-of-bounds.
       - `mapScrollDelta(float dx, float dy) -> ScrollDelta`: guard `NaN`/infinity (return `0, 0`), clamp extreme spikes (e.g. `[-100f, 100f]`).
       - `clampPointerId(int rawId) -> int`: validate non-negative pointer ID in `[0, 9]`, else reject (`-1`).
    3. `SessionState.java`:
       - Thread-safe state machine enum `Phase { IDLE, STARTING, STREAMING, STOPPING, STOPPED }` with synchronized transition methods (`beginStart()`, `markStreaming()`, `beginStop(String reason)`, `markStopped()`, `phase()`, `isActive()`, `stopReason()`).
       - Guarantee idempotency: calling `beginStop(...)` multiple times (e.g., socket EOF + window close + shutdown hook simultaneously) transitions once and keeps the first non-null disconnect reason.
       - Disallow restarting from `STOPPED` or `STOPPING` (fail closed per single-use session hygiene).

    AVOID: Allowing non-zero B-frames, NaN coordinates, or unguarded `width`/`height` mapping to `displayWidth` (off-by-one outside `[0, width - 1]`).
    USE: Pure Java 17 compatible constructs (`final` classes, explicit bounds validation, zero Android imports).
  </action>
  <verify>
    New-Item -ItemType Directory -Force -Path mirror-helper/build/classes/main | Out-Null
    javac --release 17 -Xlint:all -Werror -d mirror-helper/build/classes/main `
      mirror-helper/src/main/java/dev/modorid/helper/EncoderConfig.java `
      mirror-helper/src/main/java/dev/modorid/helper/InputCoordinateMapper.java `
      mirror-helper/src/main/java/dev/modorid/helper/SessionState.java
  </verify>
  <done>All 3 pure-Java classes compile with `javac --release 17 -Xlint:all -Werror` with zero warnings and zero Android dependencies.</done>
</task>

<task type="auto">
  <name>Add and execute zero-dependency JVM unit tests (`CoreLogicTest.java`)</name>
  <files>
    mirror-helper/src/test/java/dev/modorid/helper/CoreLogicTest.java
  </files>
  <action>
    Write a self-contained runnable JVM test suite `CoreLogicTest.java` (with `public static void main(String[] args)` using explicit assertion helpers that throw `AssertionError` on mismatch and print concise pass counts — no external JUnit jar needed during Phase 1 pure-`javac` verification!).
    Cover:
    - `EncoderConfig`: `default1080p60()` values (`video/avc`, `maxBFrames == 0`, `lowLatency == true`, `cbrMode == true`), `alignEven(1081) == 1080`, odd width rejected, zero bitrate rejected, `maxBFrames > 0` rejected, `fallbackBitrate` floors cleanly.
    - `InputCoordinateMapper`: all 4 corners `(0,0) -> (0,0)`, `(1,0) -> (1079,0)`, `(0,1) -> (0,1919)`, `(1,1) -> (1079,1919)` on 1080x1920; midpoint `(0.5, 0.5)`; out-of-range clamping `(-0.2, 1.5)`; `NaN`/`Infinity` returning `null`; scroll delta clamping and `NaN` zeroing; pointer ID bounds `[0, 9]`.
    - `SessionState`: legal `IDLE -> STARTING -> STREAMING -> STOPPING -> STOPPED`, illegal jump `IDLE -> STREAMING` throws `IllegalStateException`, double `beginStop` preserves first reason, `beginStart` after `STOPPED` rejected.
  </action>
  <verify>
    New-Item -ItemType Directory -Force -Path mirror-helper/build/classes/test | Out-Null
    javac --release 17 -Xlint:all -Werror -cp mirror-helper/build/classes/main -d mirror-helper/build/classes/test `
      mirror-helper/src/test/java/dev/modorid/helper/CoreLogicTest.java
    java -cp "mirror-helper/build/classes/main;mirror-helper/build/classes/test" dev.modorid.helper.CoreLogicTest
  </verify>
  <done>`CoreLogicTest` compiles with `-Xlint:all -Werror` and executes on local JVM exiting 0 with all assertions passed.</done>
</task>

## Must-Haves
- [ ] `mirror-helper/{settings.gradle.kts,build.gradle.kts,gradle.properties}` configured with verified Maven dependency versions, `compileSdk = 34`, `minSdk = 26`, Java 17 target.
- [ ] `EncoderConfig`, `InputCoordinateMapper`, and `SessionState` compile with `javac --release 17 -Xlint:all -Werror`.
- [ ] `CoreLogicTest` runs cleanly and passes corner, clamping, NaN, zero-B-frame, and lifecycle idempotency checks.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Build outputs exist solely under gitignored `mirror-helper/build/`
- [ ] Zero Android device or Gradle daemon required for verification
