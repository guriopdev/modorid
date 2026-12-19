---
phase: 4
plan: 2
wave: 1
depends_on: []
gap_closure: false
files_modified:
  - mirror-helper/src/main/java/dev/modorid/helper/DarkScreenController.java
  - mirror-helper/src/main/java/dev/modorid/helper/PhysicalUnlockGuard.java
  - mirror-helper/src/main/java/dev/modorid/helper/SurfaceControlDisplayController.java
  - mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java
  - mirror-helper/src/test/java/dev/modorid/helper/DarkScreenAndUnlockTest.java
autonomous: true
must_haves:
  truths:
    - "`DarkScreenController` (pure Java, zero `android.*` imports) wraps `HelperContracts.DisplayController` and guarantees idempotent restoration (`setScreenPowerMode(true)`) on session disconnect, IO/protocol error, power-button press, `close()`, and `restore()` — even if the delegate throws a transient runtime exception during restore."
    - "`PhysicalUnlockGuard` (pure Java, zero `android.*` imports) enforces configurable abort-on-physical-unlock (default `true`): when enabled and a session is active, physical unlock triggers `DisconnectReason.PHYSICAL_UNLOCK` session abort and immediate dark-screen restore; when disabled, mirroring continues without abort."
    - "`SurfaceControlDisplayController` wraps hidden Android display-power APIs (`POWER_MODE_OFF = 0`, `POWER_MODE_NORMAL = 2`) reflectively with descriptive `IllegalStateException` messages (zero swallowed reflection errors) and compiles cleanly against `platforms/android-34/android.jar` under `javac --release 17 -Xlint:all -Werror`."
    - "`MirrorSession` preserves 100% backwards compatibility with its existing 5-arg, 10-arg, and 12-arg constructors while adding optional `DarkScreenController` + `PhysicalUnlockGuard` integration that enables dark screen strictly after `markStreaming()` and restores display power in `finally` teardown."
    - "`DarkScreenAndUnlockTest`, `CoreLogicTest`, `MirrorSessionTest`, and `SecurityTransportTest` all pass on the desktop JVM, and `mirror-helper/build/mirror-helper.jar` is rebuilt via `d8.bat --min-api 26` with zero duplicate classes and `classes.dex` present."
  artifacts:
    - "mirror-helper/src/main/java/dev/modorid/helper/DarkScreenController.java"
    - "mirror-helper/src/main/java/dev/modorid/helper/PhysicalUnlockGuard.java"
    - "mirror-helper/src/main/java/dev/modorid/helper/SurfaceControlDisplayController.java"
    - "mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java"
    - "mirror-helper/src/test/java/dev/modorid/helper/DarkScreenAndUnlockTest.java"
  key_links:
    - "`MirrorSession` wires `DarkScreenController` into `markStreaming()` and `teardown()` and delegates `onPhysicalUnlockDetected()` through `PhysicalUnlockGuard` to `requestStop(\"PHYSICAL_UNLOCK\", (byte) DisconnectReason.PHYSICAL_UNLOCK)`."
    - "`SurfaceControlDisplayController` implements `HelperContracts.DisplayController` and follows the exact reflective pattern of `SurfaceControlCapture.java`."
---

# Plan 4.2: `mirror-helper/` Dark Screen Mode Controller, Physical-Unlock Guard & Guaranteed Restore

## Objective
Implement Dark Screen Mode (`REQ-12`, `T-01`, `T-07`) and configurable abort-on-physical-unlock inside `mirror-helper/`: a pure-Java idempotent `DarkScreenController` guaranteeing physical panel restoration on every exit path, a pure-Java `PhysicalUnlockGuard` emitting `DisconnectReason.PHYSICAL_UNLOCK`, an Android reflective `SurfaceControlDisplayController` adapter, backwards-compatible `MirrorSession` wiring, JVM verification tests, and clean `d8.bat --min-api 26` DEX packaging.

## Context
Load these files for context:
- `.gsd/SPEC.md` (Goals §4, Success Criteria Level 4)
- `.gsd/REQUIREMENTS.md` (`REQ-12`, `NFR-10`)
- `docs/THREAT_MODEL.md` (`T-01`, §3.1 Dark screen restoration fail-safe, `T-07`, `T-09`)
- `mirror-helper/src/main/java/dev/modorid/helper/HelperContracts.java` (`DisplayController`)
- `mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java`
- `mirror-helper/src/main/java/dev/modorid/helper/SurfaceControlCapture.java`
- `.gsd/phases/2/2-SUMMARY.md` (exact `javac` / `jar` / `d8.bat` build layout)

Toolchain notes:
- Host JDK is `26.0.1` (`javac --release 17 -Xlint:all -Werror`); Android SDK at `C:\Users\Acer\AppData\Local\Android\Sdk` (`platforms/android-34/android.jar`, `build-tools/36.0.0/d8.bat`).
- Do NOT use Java `record` (Android API 26 `d8` compatibility — use regular immutable `final class`).
- Watch out for `(byte)` casts under `-Xlint:all -Werror` `[lossy-conversions]`.
- Keep zero `android.*` imports in `DarkScreenController.java`, `PhysicalUnlockGuard.java`, and `MirrorSession.java`.
- Ensure NO duplicate `.class` files across `classes/main`, `classes/wire`, and `classes/android` before `jar cf` + `d8.bat`.
- Do NOT run `git commit` or `git branch`.

## Tasks

<task type="auto">
  <name>Implement pure-Java `DarkScreenController` and `PhysicalUnlockGuard`</name>
  <files>
    mirror-helper/src/main/java/dev/modorid/helper/DarkScreenController.java
    mirror-helper/src/main/java/dev/modorid/helper/PhysicalUnlockGuard.java
  </files>
  <action>
    Implement both classes in package `dev.modorid.helper` with **ZERO `android.*` imports**:

    1. `DarkScreenController.java` (implements `HelperContracts.DisplayController, AutoCloseable`):
       - States (`public enum ScreenMode`): `NORMAL`, `DARK_ACTIVE`, `RESTORED_LOCKED` (locked on power-button press until explicit session re-enable or new controller), `CLOSED`.
       - Constructor: `DarkScreenController(HelperContracts.DisplayController delegate, boolean darkModeEnabled)` (rejects null delegate with `Objects.requireNonNull`).
       - `isDarkModeEnabled()`, `setDarkModeEnabled(boolean enabled)`: toggling `false` while `DARK_ACTIVE` immediately invokes `restore("USER_DISABLED")`! Toggling `true` while closed throws `IllegalStateException` (never silently arms a closed controller).
       - `activateForStreaming()`: if `!darkModeEnabled || mode != NORMAL` returns `false`; else calls `delegate.setScreenPowerMode(false)`, marks `mode = DARK_ACTIVE`, `panelOff = true`, increments `offCount`, returns `true`. If delegate throws `RuntimeException`, immediately attempts best-effort `delegate.setScreenPowerMode(true)`, leaves `panelOff = false`, and rethrows wrapped `IllegalStateException` so caller never assumes panel is dark or gets stuck!
       - `restore(String reason)`: **guaranteed idempotent** restore invoked on disconnect, error, timeout, power button, `close()`, or `setScreenPowerMode(true)`:
         - Preserves first non-null `lastRestoreReason`.
         - Tracks `restoreAttempts` and `panelOff`; ALWAYS calls `delegate.setScreenPowerMode(true)` whenever `panelOff || !restoredAtLeastOnce || mode == DARK_ACTIVE` (and safe even if called repeatedly — repeated calls after clean restore are idempotent no-ops returning `false` so physical display power doesn't flap needlessly!).
         - Wait: if a previous `setScreenPowerMode(true)` threw a `RuntimeException`, keeps `restorePending = true` so a subsequent `restore()` / `close()` call retries restoration cleanly! Records failure count and rethrows/logs only class simple name (zero PII/secrets).
         - Wait: let's add `restoreSafely(String reason)` returning `boolean` (never throws `RuntimeException`, safe inside `finally` teardown blocks, storing `lastRestoreErrorClass` for observability!).
       - `onPowerButtonPressed()`: immediately calls `restoreSafely("POWER_BUTTON")`, transitions to `RESTORED_LOCKED` so dark screen does NOT immediately turn the screen back off after the user deliberately hit the power button!
       - `setScreenPowerMode(boolean on)`: delegates `true` -> `restoreSafely("EXPLICIT_ON")` and `false` -> `activateForStreaming()`.
       - `close()`: calls `restoreSafely("CLOSE")` and transitions terminally to `CLOSED` (idempotent).
       - Observability getters for tests/heartbeat: `isPanelOff()`, `mode()`, `offCount()`, `restoreSuccessCount()`, `lastRestoreReason()`, `lastRestoreErrorClass()`, `screenStateByte()` returning `(byte) Modorid.Protocol.ScreenState.DARK_MIRROR` when `panelOff`, else `(byte) Modorid.Protocol.ScreenState.ON` (verified in `protocol-spec/control.fbs`: `UNKNOWN = 0`, `ON = 1`, `OFF = 2`, `DARK_MIRROR = 3`, `LOCKED = 4`).
       - Redacted `toString()`.

    2. `PhysicalUnlockGuard.java`:
       - Constructor: `PhysicalUnlockGuard(boolean abortOnPhysicalUnlock, Runnable abortCallback)` (defaults: `abortOnPhysicalUnlock` configurable via `setAbortOnPhysicalUnlock(boolean)` with atomic/synchronized visibility; rejects null callback).
       - Methods:
         - `markSessionActive()` / `markSessionInactive()`
         - `markDeviceLocked()` (resets unlocked latch while locked)
         - `onPhysicalUnlockDetected()`: returns `true` iff `abortOnPhysicalUnlock && sessionActive`; atomically fires `abortCallback.run()` **exactly once** per active session (prevents duplicate teardown storms if Android broadcasts `ACTION_USER_PRESENT` twice!). If disabled or session inactive, increments ignored/observed counter and returns `false`.
         - Getters: `isAbortOnPhysicalUnlock()`, `wasAbortTriggered()`, `ignoredUnlockCount()`, `abortCount()`.
         - Redacted `toString()`.

    AVOID: Re-arming dark screen after `onPowerButtonPressed()`, swallowing `activateForStreaming` exceptions silently, or allowing duplicate `ACTION_USER_PRESENT` callbacks to fire abort twice.
    USE: Synchronized state transitions, `restoreSafely` retry-on-failure semantics, and explicit `ScreenState` verification against generated FlatBuffers bindings.
  </action>
  <verify>
    javac --release 17 -Xlint:all -Werror -cp "mirror-helper/build/classes/wire;mirror-helper/build/classes/main" -d mirror-helper/build/classes/main `
      mirror-helper/src/main/java/dev/modorid/helper/DarkScreenController.java `
      mirror-helper/src/main/java/dev/modorid/helper/PhysicalUnlockGuard.java
    $hits = Select-String -Path `
      mirror-helper/src/main/java/dev/modorid/helper/DarkScreenController.java,`
      mirror-helper/src/main/java/dev/modorid/helper/PhysicalUnlockGuard.java `
      -Pattern "import android\."
    if ($hits) { throw "Forbidden android.* import found in pure core classes" }
    Write-Host "Pure-Java DarkScreenController & PhysicalUnlockGuard compiled zero-warning."
  </verify>
  <done>Both pure-Java classes compile with zero warnings under `javac --release 17 -Xlint:all -Werror` and contain zero `android.*` imports.</done>
</task>

<task type="auto">
  <name>Add `SurfaceControlDisplayController` Android wrapper and wire optional hooks into `MirrorSession`</name>
  <files>
    mirror-helper/src/main/java/dev/modorid/helper/SurfaceControlDisplayController.java
    mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java
  </files>
  <action>
    1. `SurfaceControlDisplayController.java` (matching `SurfaceControlCapture.java` package `dev.modorid.helper` and reflective style):
       - Implements `HelperContracts.DisplayController`.
       - Constants: `POWER_MODE_OFF = 0`, `POWER_MODE_NORMAL = 2`.
       - Resolves display token and `setDisplayPowerMode(IBinder, int)` reflectively supporting Android API transitions cleanly:
         - API 34+ QPR1+: tries `com.android.server.display.DisplayControl.getPhysicalDisplayIds()` + `getPhysicalDisplayToken(long)` if present; falls back to `android.view.SurfaceControl.getInternalDisplayToken()` (API 29–33) and `android.view.SurfaceControl.getBuiltInDisplay(int)` (API 26–28).
         - Invokes `SurfaceControl.setDisplayPowerMode(IBinder, int)` with `POWER_MODE_OFF` when `on == false`, `POWER_MODE_NORMAL` when `on == true`.
         - Optional constructor accepting a custom `PowerModeInvoker` functional interface (for pure deterministic testing of API failures without mocking Android internals) plus zero-arg Android constructor.
         - Throws descriptive `IllegalStateException` naming the API level and cause class on reflective failure (zero swallowed errors, matching `SurfaceControlCapture.java`).
         - Tracks `lastRequestedOn` safely; redacted `toString()`.
    2. Update `MirrorSession.java`:
       - **Preserve ALL existing constructors (5-arg, 10-arg, 12-arg) completely unchanged in behavior and signatures!**
       - Add a 14-arg constructor accepting optional `DarkScreenController darkScreenController` and `PhysicalUnlockGuard physicalUnlockGuard` (when `darkScreenController` is non-null, pass it as the effective `displayController` so `teardown()` calls its guaranteed `restoreSafely`!).
       - Note on `PhysicalUnlockGuard`: when constructing `MirrorSession`, if a caller passes a `PhysicalUnlockGuard` OR helper method `attachSecurityHooks(DarkScreenController, PhysicalUnlockGuard)`, wait — cleaner to keep fields `final`! Add a static factory `MirrorSession.withSecurityControls(...)` or 14-arg constructor taking `boolean darkScreenEnabled, boolean abortOnPhysicalUnlock` OR `DarkScreenController` + `boolean abortOnPhysicalUnlock` (so `MirrorSession` constructs its own `PhysicalUnlockGuard(abortOnPhysicalUnlock, () -> requestStop("PHYSICAL_UNLOCK", (byte) DisconnectReason.PHYSICAL_UNLOCK))` directly, AND exposes `public boolean onPhysicalUnlockDetected()`, `public void onPowerButtonPressed()`, `public boolean setDarkScreenEnabled(boolean)`, `public void setAbortOnPhysicalUnlock(boolean)`, `public boolean isDarkScreenActive()`!). That avoids any awkward circular `this` reference before construction completes!
       - Inside `run()`:
         - Right after `state.markStreaming()`, if `physicalUnlockGuard != null`, call `physicalUnlockGuard.markSessionActive()`.
         - Right after `state.markStreaming()`, if `darkScreenController != null && darkScreenController.isDarkModeEnabled()`, attempt `darkScreenController.activateForStreaming()`. (If dark screen fails with `IllegalStateException` on unsupported hardware, record safely and do NOT leave panel dark — either fail or keep mirroring with panel on? Safer for UX/security: keep panel ON and log error class name only via `System.err.println`, or let caller inspect `darkScreenController.lastRestoreErrorClass()`!)
       - Inside `sendHeartbeat()`: if `darkScreenController != null`, report `darkScreenController.screenStateByte()` instead of hardcoded `ScreenState.UNKNOWN`!
       - Inside `teardown(byte disconnectReason)`:
         - Mark `physicalUnlockGuard.markSessionInactive()`.
         - Call `darkScreenController.restoreSafely("TEARDOWN_" + DisconnectReason.name(disconnectReason))` (or `displayController.setScreenPowerMode(true)` when `darkScreenController == null`).
         - Keep `ephemeralKeyMaterial.wipe()`, `videoSource.close()`, stream close, and `state.markStopped()` order intact!

    AVOID: Breaking any existing 5/10/12-arg `MirrorSession` constructor signature, introducing `android.*` imports into `MirrorSession.java`, letting `MirrorSession` return from `teardown()` while a `DarkScreenController` restore call has not been attempted, or leaving stale duplicate `MirrorSession*.class` files under `mirror-helper/build/classes/android/dev/modorid/helper/`.
    USE: Existing `SurfaceControlCapture.java` reflection error-reporting style and safe non-circular `PhysicalUnlockGuard` initialization inside `MirrorSession`. Keep canonical `MirrorSession*.class` strictly inside `mirror-helper/build/classes/main/` and `SurfaceControlDisplayController*.class` inside `mirror-helper/build/classes/android/`.
  </action>
  <verify>
    javac --release 17 -Xlint:all -Werror -cp "mirror-helper/build/classes/wire;mirror-helper/build/classes/main" -d mirror-helper/build/classes/main `
      mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java
    javac --release 17 -Xlint:all -Werror -cp "C:\Users\Acer\AppData\Local\Android\Sdk\platforms\android-34\android.jar;mirror-helper/build/classes/wire;mirror-helper/build/classes/main" -d mirror-helper/build/classes/android `
      mirror-helper/src/main/java/dev/modorid/helper/SurfaceControlDisplayController.java
    $hits = Select-String -Path mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java -Pattern "import android\."
    if ($hits) { throw "Forbidden android.* import in MirrorSession.java" }
    Write-Host "MirrorSession & SurfaceControlDisplayController compiled zero-warning."
  </verify>
  <done>`MirrorSession.java` (zero `android.*` imports, backwards-compatible constructors) and `SurfaceControlDisplayController.java` (compiled against `android-34/android.jar`) both compile with zero warnings under `javac --release 17 -Xlint:all -Werror`.</done>
</task>

<task type="auto">
  <name>Add `DarkScreenAndUnlockTest`, run regressions, and rebuild deduplicated `mirror-helper.jar` DEX</name>
  <files>
    mirror-helper/src/test/java/dev/modorid/helper/DarkScreenAndUnlockTest.java
  </files>
  <action>
    1. Write zero-dependency JVM test runner `DarkScreenAndUnlockTest.java` covering:
       - Dark screen OFF by default does not turn panel off; toggling ON activates `setScreenPowerMode(false)` once.
       - Disconnect (`DisconnectNotice(USER_CLOSED)`), EOF, IO error, and `PROTOCOL_MISMATCH` ALL restore `setScreenPowerMode(true)` idempotently with `isPanelOff() == false`.
       - `onPowerButtonPressed()` restores panel immediately and locks state in `RESTORED_LOCKED` so subsequent `activateForStreaming()` refuses to turn the panel back off!
       - `close()` (try-with-resources) guarantees restore even without calling `disconnect`.
       - Transient exception in delegate during `setScreenPowerMode(true)` keeps `restorePending == true`, `restoreSafely` does NOT crash teardown, and retry succeeds cleanly on the next call!
       - Failure during `setScreenPowerMode(false)` immediately attempts recovery `setScreenPowerMode(true)` and fails loudly with `IllegalStateException`.
       - `PhysicalUnlockGuard`: default `true` triggers `DisconnectReason.PHYSICAL_UNLOCK` + key wipe + dark screen restore **exactly once** on duplicate unlock broadcasts; setting `false` ignores physical unlock and keeps session streaming!
       - `SurfaceControlDisplayController` with injected `PowerModeInvoker` confirms `false -> POWER_MODE_OFF (0)` and `true -> POWER_MODE_NORMAL (2)`.
       - `toString()` on `DarkScreenController`, `PhysicalUnlockGuard`, and `SurfaceControlDisplayController` contains zero secrets/tokens.
    2. Compile and run `DarkScreenAndUnlockTest` PLUS existing `CoreLogicTest`, `MirrorSessionTest`, and `SecurityTransportTest`.
    3. Verify zero duplicate `.class` entries across `mirror-helper/build/classes/{main,wire,android}` (remove any stale duplicate `MirrorSession*.class` or `SurfaceControl*.class` from the wrong dir if present), package `mirror-helper-jvm.jar`, and run `build-tools/36.0.0/d8.bat --min-api 26` to produce `mirror-helper/build/mirror-helper.jar` containing `classes.dex`.
  </action>
  <verify>
    $sdk = "C:\Users\Acer\AppData\Local\Android\Sdk"
    $androidJar = "$sdk\platforms\android-34\android.jar"
    $d8 = "$sdk\build-tools\36.0.0\d8.bat"
    $fbJar = ".tools\flatbuffers-java\flatbuffers-java.jar"
    $cpMain = "mirror-helper/build/classes/wire;mirror-helper/build/classes/main;$fbJar"
    New-Item -ItemType Directory -Force -Path mirror-helper/build/classes/test | Out-Null
    javac --release 17 -Xlint:all -Werror -cp "$cpMain;mirror-helper/build/classes/android" -d mirror-helper/build/classes/test mirror-helper/src/test/java/dev/modorid/helper/DarkScreenAndUnlockTest.java
    java -cp "$cpMain;mirror-helper/build/classes/android;mirror-helper/build/classes/test" dev.modorid.helper.DarkScreenAndUnlockTest
    java -cp "$cpMain;mirror-helper/build/classes/test" dev.modorid.helper.CoreLogicTest
    java -cp "$cpMain;mirror-helper/build/classes/android;mirror-helper/build/classes/test" dev.modorid.helper.MirrorSessionTest
    java -cp "$cpMain;mirror-helper/build/classes/android;mirror-helper/build/classes/test" dev.modorid.helper.SecurityTransportTest
    $seen = @{}
    $dups = @()
    foreach ($dir in @("mirror-helper/build/classes/wire","mirror-helper/build/classes/main","mirror-helper/build/classes/android")) {
      Get-ChildItem -Path $dir -Recurse -Filter "*.class" | ForEach-Object {
        $rel = $_.FullName.Substring((Resolve-Path $dir).Path.Length + 1)
        if ($seen.ContainsKey($rel)) { $dups += "$rel ($($seen[$rel]) vs $dir)" } else { $seen[$rel] = $dir }
      }
    }
    if ($dups.Count -gt 0) { throw "Duplicate .class entries found: $($dups -join ', ')" }
    Write-Host "No duplicate .class entries ($($seen.Count) unique classes)"
    jar cf mirror-helper/build/mirror-helper-jvm.jar -C mirror-helper/build/classes/wire . -C mirror-helper/build/classes/main . -C mirror-helper/build/classes/android .
    & $d8 --min-api 26 --lib $androidJar --output mirror-helper/build/mirror-helper.jar mirror-helper/build/mirror-helper-jvm.jar $fbJar
    jar tf mirror-helper/build/mirror-helper.jar | Select-String "classes\.dex"
    (Get-Item mirror-helper/build/mirror-helper.jar).Length
  </verify>
  <done>`DarkScreenAndUnlockTest`, `CoreLogicTest`, `MirrorSessionTest`, and `SecurityTransportTest` all exit 0; zero duplicate classes; and `mirror-helper/build/mirror-helper.jar` contains `classes.dex`.</done>
</task>

## Must-Haves
- [ ] `DarkScreenController` guarantees idempotent display restore on disconnect, error, power button, `close()`, and transient restore errors.
- [ ] `PhysicalUnlockGuard` enforces configurable abort-on-physical-unlock (`DisconnectReason.PHYSICAL_UNLOCK`) with zero duplicate teardown storms.
- [ ] `SurfaceControlDisplayController` compiles cleanly against `android-34/android.jar`, all 4 JVM test suites pass, and `mirror-helper.jar` DEX rebuild succeeds with zero duplicate classes.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Record exact check counts, unique class count, and `mirror-helper.jar` byte size in execution summary
