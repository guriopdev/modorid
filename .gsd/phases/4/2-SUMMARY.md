---
phase: 4
plan: 2
completed_at: 2026-12-19T16:08:00Z
duration_minutes: 6
---

# Summary: Plan 4.2 — `mirror-helper/` Dark Screen Mode Controller, Physical-Unlock Guard & Guaranteed Restore

## Results
- 3/3 tasks completed and verified cleanly.
- All new and modified Java sources compile cleanly with `javac --release 17 -Xlint:all -Werror` (zero warnings).
- Pure-Java core classes (`DarkScreenController`, `PhysicalUnlockGuard`, `MirrorSession`) verified zero `android.*` imports.
- All 4 JVM test suites passed:
  - `DarkScreenAndUnlockTest`: `11` checks passed
  - `CoreLogicTest`: `108` checks passed
  - `MirrorSessionTest`: `11` checks passed (with `platforms/android-34/android.jar` on runtime classpath for `ShizukuUserService extends android.os.Binder`)
  - `SecurityTransportTest`: `9` checks passed (`heartbeat timeout teardown=2014 ms`)
- Duplicate `.class` check across `mirror-helper/build/classes/{wire,main,android}` passed: `75` unique classes, zero duplicates.
- `mirror-helper/build/mirror-helper.jar` rebuilt via `jar cf` + `build-tools/36.0.0/d8.bat --min-api 26`: `91848` bytes, `classes.dex` present.
- No `git add` or `git commit` run (per orchestrator git rule).

## Tasks Completed
| Task | Description | Suggested Commit Message | Status |
|------|-------------|--------------------------|--------|
| 1 | Implement pure-Java `DarkScreenController` and `PhysicalUnlockGuard` | `feat(phase-4): add pure-Java DarkScreenController and PhysicalUnlockGuard` | ✅ |
| 2 | Add `SurfaceControlDisplayController` Android adapter and wire optional hooks into `MirrorSession` | `feat(phase-4): add SurfaceControlDisplayController and wire dark screen/unlock hooks into MirrorSession` | ✅ |
| 3 | Add `DarkScreenAndUnlockTest`, run regressions, and rebuild deduplicated `mirror-helper.jar` DEX | `test(phase-4): add DarkScreenAndUnlockTest and verify helper DEX packaging` | ✅ |

## Deviations Applied
- `[Rule 3 - Blocking]` Initially `HelperContracts*.class` and `MirrorSession*.class` resided under `mirror-helper/build/classes/android/` (neither has any `android.*` imports), which prevented Task 1's `<verify>` `javac` classpath (`classes/wire;classes/main`) from resolving `HelperContracts`. Recompiled `HelperContracts.java` and `MirrorSession.java` into `mirror-helper/build/classes/main/` and removed the stale `HelperContracts*.class` and `MirrorSession*.class` copies from `mirror-helper/build/classes/android/` so canonical pure-Java classes live in `classes/main/` with zero duplicates.
- `[Rule 3 - Blocking]` Running `MirrorSessionTest` without `platforms/android-34/android.jar` on the JVM runtime classpath threw `NoClassDefFoundError: android/os/Binder` inside `testShizukuCallerUidAuthorization` (`ShizukuUserService` extends `android.os.Binder`). Appended `platforms/android-34/android.jar` to the `MirrorSessionTest` runtime `-cp`, after which all 11 checks passed.
- `[Rule 1 - Bug]` `Modorid.Protocol.DisconnectReason.name(int)` directly indexes `names[e]` without bounds checks. Added `MirrorSession.disconnectReasonName(byte)` (`reason & 0xFF` bounds-checked with `"UNKNOWN_<n>"` fallback) so `teardown()` can never throw `ArrayIndexOutOfBoundsException` on an unexpected peer `DisconnectNotice` byte.
- `[Rule 2 - Missing Critical]` `PhysicalUnlockGuard.onPhysicalUnlockDetected()` invokes `abortCallback.run()` outside its internal monitor lock to prevent lock-order deadlocks when abort calls `MirrorSession.requestStop(...)` / `teardown()`, and returns `true` only when the event actually triggers abort (returning `false` for duplicate broadcasts, disabled policy, or inactive session while counting them in `ignoredUnlockCount()`).
- `[Rule 2 - Missing Critical]` `DarkScreenController.activateForStreaming()` tracks `restorePending = true` if both `setScreenPowerMode(false)` and immediate recovery `setScreenPowerMode(true)` fail, attaching the recovery failure as suppressed on the thrown `IllegalStateException` so subsequent `restore()` / `restoreSafely()` / `close()` retries restoration safely.

## Files Changed
- `mirror-helper/src/main/java/dev/modorid/helper/DarkScreenController.java` — Created pure-Java idempotent dark-screen state machine (`NORMAL`, `DARK_ACTIVE`, `RESTORED_LOCKED`, `CLOSED`) implementing `HelperContracts.DisplayController` and `AutoCloseable`, with `activateForStreaming()`, `restore()`, `restoreSafely()`, `onPowerButtonPressed()`, `setDarkModeEnabled()`, `restorePending` retry-on-failure semantics, `ScreenState` byte reporting (`DARK_MIRROR`/`ON`), error-class-only failure recording, and redacted `toString()`.
- `mirror-helper/src/main/java/dev/modorid/helper/PhysicalUnlockGuard.java` — Created pure-Java once-per-session abort guard enforcing configurable `abortOnPhysicalUnlock` with lock-free callback invocation, `markSessionActive()`/`markSessionInactive()`/`markDeviceLocked()`, duplicate-broadcast suppression, counters, and redacted `toString()`.
- `mirror-helper/src/main/java/dev/modorid/helper/SurfaceControlDisplayController.java` — Created reflective Android display-power adapter (`POWER_MODE_OFF = 0`, `POWER_MODE_NORMAL = 2`) supporting API 34+ QPR1+ `DisplayControl`, API 29–33 `SurfaceControl.getInternalDisplayToken()`, and API 26–28 `SurfaceControl.getBuiltInDisplay(0)`, injectable `PowerModeInvoker` constructor for deterministic JVM testing, loud API-aware `IllegalStateException` errors, and redacted `toString()`.
- `mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java` — Preserved existing 5-arg, 10-arg, and 12-arg constructors unchanged; added 14-arg constructor accepting optional `DarkScreenController` and `boolean abortOnPhysicalUnlock`; added `onPhysicalUnlockDetected()`, `onPowerButtonPressed()`, `setDarkScreenEnabled(boolean)`, `setAbortOnPhysicalUnlock(boolean)`, and `isDarkScreenActive()`; wired activation strictly after `state.markStreaming()`, heartbeat `screenStateByte()` reporting, and `restoreSafely(...)` + `markSessionInactive()` in `teardown()`.
- `mirror-helper/src/test/java/dev/modorid/helper/DarkScreenAndUnlockTest.java` — Created zero-dependency JVM test suite verifying default-off/toggle/idempotent restore, power-button lockout, `close()` restore, transient restore failure + retry, activation failure recovery (single and double failure), `PhysicalUnlockGuard` unit semantics, `MirrorSession` restore across `DisconnectNotice`/EOF/IO error/`PROTOCOL_MISMATCH` + `DARK_MIRROR` heartbeat, `PHYSICAL_UNLOCK` abort default-on (duplicate suppressed) vs disabled-off, `MirrorSession.onPowerButtonPressed()`, `SurfaceControlDisplayController` power modes, and redacted `toString()`.

## Verification
- Task 1 compile (`HelperContracts.java`, `DarkScreenController.java`, `PhysicalUnlockGuard.java` with `javac --release 17 -Xlint:all -Werror -d mirror-helper/build/classes/main`): ✅ Exit code 0 (zero warnings)
- Task 1 `Select-String "import android\."` on `DarkScreenController.java`, `PhysicalUnlockGuard.java`: ✅ Zero matches
- Task 2 compile (`MirrorSession.java` -> `classes/main`, `SurfaceControlDisplayController.java` -> `classes/android` against `platforms/android-34/android.jar` with `javac --release 17 -Xlint:all -Werror`): ✅ Exit code 0 (zero warnings)
- Task 2 `Select-String "import android\."` on `MirrorSession.java`: ✅ Zero matches
- Task 3 compile (`DarkScreenAndUnlockTest.java` with `javac --release 17 -Xlint:all -Werror`): ✅ Exit code 0 (zero warnings)
- `DarkScreenAndUnlockTest`: ✅ `PASS: DarkScreenAndUnlockTest (11 checks passed)` (2 expected `DarkScreenController restore error: RuntimeException` lines emitted by transient-failure tests)
- `CoreLogicTest`: ✅ `PASS: CoreLogicTest (108 checks passed)`
- `MirrorSessionTest` (with `android-34/android.jar` on `-cp`): ✅ `PASS: MirrorSessionTest (11 checks passed)`
- `SecurityTransportTest`: ✅ `PASS: SecurityTransportTest (9 checks passed; heartbeat timeout teardown=2014 ms)`
- Duplicate `.class` check across `wire`/`main`/`android`: ✅ `No duplicate .class entries (75 unique classes)`
- `jar cf mirror-helper/build/mirror-helper-jvm.jar -C mirror-helper/build/classes/wire . -C mirror-helper/build/classes/main . -C mirror-helper/build/classes/android .`: ✅ Exit code 0
- `d8.bat --min-api 26 --lib platforms/android-34/android.jar --output mirror-helper/build/mirror-helper.jar mirror-helper/build/mirror-helper-jvm.jar .tools/flatbuffers-java/flatbuffers-java.jar`: ✅ Exit code 0
- `jar tf mirror-helper/build/mirror-helper.jar | Select-String "classes\.dex"`: ✅ `classes.dex`
- `(Get-Item mirror-helper/build/mirror-helper.jar).Length`: ✅ `91848` bytes

## Deferred / Notes
- Unmodified scope: Plan 4.2 did not touch `desktop-app/`, `android-app/`, `.gsd/STATE.md`, or `.gsd/ROADMAP.md`. Concurrent working-tree entries under `android-app/` and `desktop-app/` seen in `git status --short` belong to parallel Wave 1 plans, and `android-mirroring-blueprint.md` was already untracked.
- Physical-device verification of `SurfaceControlDisplayController` reflective calls (`DisplayControl` on Android 14+ QPR1+, `getInternalDisplayToken()` on API 29–33, `getBuiltInDisplay(0)` on API 26–28) remains part of the Level 4 hardware checklist.
