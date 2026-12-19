---
phase: 4
plan: 3
wave: 1
depends_on: []
gap_closure: false
files_modified:
  - android-app/build.gradle.kts
  - android-app/src/main/AndroidManifest.xml
  - android-app/src/main/java/dev/modorid/app/BiometricSessionGate.java
  - android-app/src/main/java/dev/modorid/app/SanitizedJsonLogger.java
  - android-app/src/main/java/dev/modorid/app/ClipboardSyncPolicy.java
  - android-app/src/main/java/dev/modorid/app/android/AndroidBiometricPromptAdapter.java
  - android-app/src/main/java/dev/modorid/app/android/AndroidClipboardBridge.java
  - android-app/src/test/java/dev/modorid/app/SecurityUxTest.java
autonomous: true
must_haves:
  truths:
    - "`BiometricSessionGate` (pure Java, zero `android.*` imports) blocks session startup 100% of the time for `CANCELLED`, `ERROR`, `TIMEOUT`, `LOCKOUT`, `NOT_ENROLLED`, `UNAVAILABLE`, or failed `CryptoUnlockHook` — and issues single-use `SessionGrant` tokens that cannot be replayed across sessions (`REQ-11`, `T-01`)."
    - "`SanitizedJsonLogger` (pure Java, zero `android.*` imports) enforces allowlist-only RFC 8259 JSON serialization, defense-in-depth scrubbing of OAuth tokens, JWTs, PEM blocks, emails, MACs, IPv4/IPv6, long hex keys, passwords, and clipboard text, size/count/age file rotation, and pre-export re-scrubbing (`REQ-13`, `NFR-09`, `T-08`)."
    - "`ClipboardSyncPolicy` (pure Java, zero `android.*` imports) defaults to **disabled (`false`)**, enforces UTF-8 text-only payloads bounded to 64 KiB, rejects binary/NUL/oversized data, strips unsafe ASCII control characters, and NEVER logs or exposes clipboard content in `toString()` or error messages (`REQ-13`, `T-08`)."
    - "`AndroidBiometricPromptAdapter` wraps API 28+ `android.hardware.biometrics.BiometricPrompt` + `CryptoObject` + `CancellationSignal` (and documents `androidx.biometric:biometric:1.1.0` for API 26–27 fallback in `build.gradle.kts`), `AndroidClipboardBridge` restricts clipboard reads to `MIMETYPE_TEXT_PLAIN` gated by `ClipboardSyncPolicy`, and `AndroidManifest.xml` declares `android.permission.USE_BIOMETRIC` while keeping `allowBackup=\"false\"` and zero exported components."
    - "`SecurityUxTest`, `CoreAppLogicTest`, and `CoordinatorTest` pass 100% on the desktop JVM, and `android-app/build/android-app.jar` is rebuilt via `d8.bat --min-api 26` containing `classes.dex`."
  artifacts:
    - "android-app/src/main/java/dev/modorid/app/BiometricSessionGate.java"
    - "android-app/src/main/java/dev/modorid/app/SanitizedJsonLogger.java"
    - "android-app/src/main/java/dev/modorid/app/ClipboardSyncPolicy.java"
    - "android-app/src/main/java/dev/modorid/app/android/AndroidBiometricPromptAdapter.java"
    - "android-app/src/main/java/dev/modorid/app/android/AndroidClipboardBridge.java"
    - "android-app/src/test/java/dev/modorid/app/SecurityUxTest.java"
  key_links:
    - "`AndroidBiometricPromptAdapter` implements `BiometricSessionGate.BiometricPromptBackend` and pairs with `AndroidKeyStoreWrapper` (`requireUserAuthenticationPerUse = true`) via `CryptoObject`."
    - "`SanitizedJsonLogger` uses the exact same allowlist field schema and redaction markers (`[REDACTED_PEM]`, `[REDACTED_JWT]`, `[REDACTED_EMAIL]`, `[REDACTED_MAC]`, `[REDACTED_IP]`, `[REDACTED_HEX]`, `[REDACTED_TOKEN]`) as Rust `modorid-logging` (Plan 4.1)."
---

# Plan 4.3: `android-app/` Biometric Session Gate, Sanitized Rotating JSON Logger & Opt-In Text Clipboard Sync

## Objective
Add Android-side Phase 4 security and privacy controls (`REQ-11`, `REQ-13`, `NFR-09`, `NFR-10`, `CON-01`, `CON-03`, `T-01`, `T-08`): pure-Java `BiometricSessionGate`, `SanitizedJsonLogger`, and `ClipboardSyncPolicy` verified directly on a desktop JVM, paired with `AndroidBiometricPromptAdapter`, `AndroidClipboardBridge`, least-privilege `USE_BIOMETRIC` manifest permission, `build.gradle.kts` documentation update, and rebuilt `d8.bat --min-api 26` DEX archive.

## Context
Load these files for context:
- `.gsd/SPEC.md` (Goals §4, Non-Goals, Constraints `CON-01..CON-03`)
- `.gsd/REQUIREMENTS.md` (`REQ-11`, `REQ-13`, `NFR-09`, `NFR-10`)
- `docs/THREAT_MODEL.md` (`T-01`, `T-08`, §4.1, §5.1, §5.2)
- `android-app/build.gradle.kts`
- `android-app/src/main/AndroidManifest.xml`
- `android-app/src/main/java/dev/modorid/app/android/AndroidKeyStoreWrapper.java`
- `.gsd/phases/3/3-SUMMARY.md` (exact `javac` / `d8.bat` conventions & API-guard helper pattern)

Toolchain notes:
- Host JDK is `26.0.1` (`javac --release 17 -Xlint:all -Werror`); NO Gradle wrapper yet and NO `androidx.biometric` JAR on local disk (`android.hardware.biometrics.BiometricPrompt` IS inside `platforms/android-34/android.jar`!).
- Do NOT use Java `record` in classes packaged via `d8 --min-api 26` (use immutable `public static final class`).
- Isolate API 28+/30+ Android references in private static helper classes (`Api28BiometricPrompt`, etc.) just like `AndroidKeyStoreWrapper.java`!
- Do NOT run `git commit` or `git branch`.

## Tasks

<task type="auto">
  <name>Implement pure-Java `BiometricSessionGate`, `SanitizedJsonLogger`, and `ClipboardSyncPolicy`</name>
  <files>
    android-app/src/main/java/dev/modorid/app/BiometricSessionGate.java
    android-app/src/main/java/dev/modorid/app/SanitizedJsonLogger.java
    android-app/src/main/java/dev/modorid/app/ClipboardSyncPolicy.java
  </files>
  <action>
    Implement all 3 classes in package `dev.modorid.app` with **ZERO `android.*` imports**:

    1. `BiometricSessionGate.java`:
       - `public enum PromptOutcome { AUTHENTICATED, CANCELLED, ERROR, TIMEOUT, LOCKOUT, NOT_ENROLLED, UNAVAILABLE }`
       - `public interface BiometricPromptBackend { PromptOutcome authenticate(String promptTitle, String promptSubtitle); }`
       - `public interface CryptoUnlockHook { boolean verifyAuthPerUseKeyUnlocked(); }` (links to `AndroidKeyStore` auth-per-use cipher unlock!).
       - `public static final class SessionGrant`: single-use capability object carrying `long issuedAtNanos`, `String sessionTag` (opaque hex, never PII), and `AtomicBoolean consumed`; `consume()` returns `true` **exactly once** (second call returns `false` — prevents grant replay!).
       - `public static final class GateResult`: `boolean allowed`, `PromptOutcome outcome`, `SessionGrant grant` (strictly `null` whenever `!allowed`), `String reasonCode`.
       - `BiometricSessionGate(BiometricPromptBackend backend, CryptoUnlockHook cryptoHook, boolean required)` (null backend fails closed as `UNAVAILABLE` or throws `Objects.requireNonNull` — reject null backend cleanly via `Objects.requireNonNull` so callers cannot silently bypass!).
       - `requestSessionStart(String sessionTag)`:
         - If `!required`: still clearly reports `reasonCode = "GATE_DISABLED"` and issues a single-use grant (note: `default` constructor sets `required = true`!).
         - Invokes `backend.authenticate(...)` synchronously; if outcome `!= AUTHENTICATED`, returns `GateResult(false, outcome, null, outcome.name())` **100% of the time** (zero fallback, zero retry loop bypass!).
         - Catches unexpected `RuntimeException` from backend and fails closed with `GateResult(false, PromptOutcome.ERROR, null, "BACKEND_EXCEPTION")`.
         - If `cryptoHook != null && !cryptoHook.verifyAuthPerUseKeyUnlocked()`, fails closed with `GateResult(false, PromptOutcome.ERROR, null, "KEYSTORE_LOCKED")`!
         - Only when `AUTHENTICATED` and crypto hook succeeds does it return `GateResult(true, AUTHENTICATED, new SessionGrant(...), "OK")`.
       - Redacted `toString()`.

    2. `SanitizedJsonLogger.java`:
       - Pure-Java allowlist-first JSONL logger + rotating file writer + defense-in-depth redaction scrubber matching `docs/THREAT_MODEL.md` §5.1–5.2 and Rust `modorid-logging` (Plan 4.1):
         - Enums: `Level { DEBUG, INFO, WARN, ERROR }`, `Component { TRANSPORT, BLE, CODEC, HELPER, AUTH, BIOMETRIC, DISPLAY, CLIPBOARD, LOGGING, UI }`, `EventCode` (exact parity with Rust `LogEventCode`).
         - `LogRecord` builder accepting ONLY allowlisted fields (`ts`, `level`, `component`, `event`, optional `protocolVersion`, `codec`, `frameCount`, `droppedCount`, `encodeMs`, `decodeMs`, `heartbeatSeq`, `rttMs`, `inputLen`, `errorCode`, `sessionTag`).
         - Strict hand-rolled RFC 8259 JSON string escaper (zero external JSON libraries needed).
         - `redactSensitiveText(String)` using `java.util.regex.Pattern` constants scrubbing: PEM private-key blocks -> `[REDACTED_PEM]`, `Bearer`/`Basic` tokens -> `[REDACTED_TOKEN]`, JWTs (`eyJ...`) -> `[REDACTED_JWT]`, credential key/value pairs (`password`, `passwd`, `pin`, `passcode`, `oauth_token`, `access_token`, `refresh_token`, `id_token`, `token`, `secret`, `private_key`, `ble_secret`, `api_key`, `authorization`, `cookie`, `clipboard`, `clipboard_text`) -> `<key>=[REDACTED]`, emails -> `[REDACTED_EMAIL]`, MACs -> `[REDACTED_MAC]`, IPv4 (4 octets `0..=255`) -> `[REDACTED_IP]`, IPv6 (incl. `fe80::...%zone`) -> `[REDACTED_IP]`, long hex blobs (`>= 32` hex digits) -> `[REDACTED_HEX]`, and ASCII control chars.
         - Size/count/age rotation on `java.nio.file.Path` (`maxFileBytes`, `maxFiles`, `maxAgeMillis`, defaults `5 MiB`, `3`, `7 days`; validated `fileStem` matching `^[A-Za-z0-9_-]+$` to block path traversal!).
         - `exportSanitized()` re-reads rotated files oldest -> newest, prunes expired files, parses/checks every line contains only allowlisted JSON keys (dropping lines with unknown/denylisted keys or broken JSON), re-scrubs `error_code` and text values, returns `ExportResult(String jsonl, int recordCount, int droppedLineCount, int redactionCount)`.

    3. `ClipboardSyncPolicy.java`:
       - **Disabled by default** (`enabled = false`).
       - Constants: `MAX_CLIPBOARD_BYTES = 65_536` (64 KiB UTF-8 max), `MIME_TEXT_PLAIN = "text/plain"`.
       - `setEnabled(boolean enabled)` / `isEnabled()`.
       - `SanitizedClipboardResult`: `boolean accepted`, `String dropReason` (allowlisted enum name only — NEVER the text!), `byte[] utf8Bytes` (`null` if rejected; defensive copy on getter), `int byteLength`.
       - `prepareOutgoingText(String mimeType, String rawText)`:
         - If `!enabled` -> drop `"DISABLED"`.
         - If `mimeType == null || !MIME_TEXT_PLAIN.equalsIgnoreCase(mimeType.trim())` -> drop `"NON_TEXT_MIME"` (rejects images, HTML, URIs, rich media in v1!).
         - If `rawText == null || rawText.isEmpty()` -> drop `"EMPTY"`.
         - Strips unsafe control/binary characters (`c < 0x20` except `\n`, `\r`, `\t`, plus `0x7F`); rejects unpaired UTF-16 surrogates (`"INVALID_UTF8"`); rejects post-strip empty (`"EMPTY_AFTER_STRIP"`).
         - Checks UTF-8 byte length `<= MAX_CLIPBOARD_BYTES` (rejects oversized with `"EXCEEDS_MAX_BYTES"`).
         - Returns `accepted = true` with UTF-8 bytes; **`toString()` on both `ClipboardSyncPolicy` and `SanitizedClipboardResult` NEVER prints clipboard text!**
       - `prepareIncomingBytes(byte[] payload)`: rejects disabled, null/empty, `> MAX_CLIPBOARD_BYTES`, invalid UTF-8 (`CodingErrorAction.REPORT`), and strips unsafe control chars (rejects NUL `0x00` / binary control bytes as `"BINARY_REJECTED"`!).

    AVOID: Logging clipboard text anywhere, allowing rich-media/image MIME types, or letting a `BiometricSessionGate` grant be consumed twice.
    USE: Strict fail-closed guards, `Objects.requireNonNull`, defensive byte copies, and regex constants compiled once (`static final Pattern`).
  </action>
  <verify>
    New-Item -ItemType Directory -Force -Path android-app/build/classes-core | Out-Null
    javac --release 17 -Xlint:all -Werror -cp android-app/build/classes-core -d android-app/build/classes-core `
      android-app/src/main/java/dev/modorid/app/BiometricSessionGate.java `
      android-app/src/main/java/dev/modorid/app/SanitizedJsonLogger.java `
      android-app/src/main/java/dev/modorid/app/ClipboardSyncPolicy.java
    $hits = Select-String -Path `
      android-app/src/main/java/dev/modorid/app/BiometricSessionGate.java,`
      android-app/src/main/java/dev/modorid/app/SanitizedJsonLogger.java,`
      android-app/src/main/java/dev/modorid/app/ClipboardSyncPolicy.java `
      -Pattern "import android\."
    if ($hits) { throw "Forbidden android.* import in pure-Java core" }
    Write-Host "Pure-Java Phase 4 core compiled zero-warning."
  </verify>
  <done>All 3 pure-Java core classes compile with zero warnings under `javac --release 17 -Xlint:all -Werror` and have zero `android.*` imports.</done>
</task>

<task type="auto">
  <name>Update `AndroidManifest.xml` & `build.gradle.kts`, and implement `AndroidBiometricPromptAdapter` & `AndroidClipboardBridge`</name>
  <files>
    android-app/src/main/AndroidManifest.xml
    android-app/build.gradle.kts
    android-app/src/main/java/dev/modorid/app/android/AndroidBiometricPromptAdapter.java
    android-app/src/main/java/dev/modorid/app/android/AndroidClipboardBridge.java
  </files>
  <action>
    1. `android-app/src/main/AndroidManifest.xml`:
       - Add `<uses-permission android:name="android.permission.USE_BIOMETRIC" />` (and keep `allowBackup="false"`, `fullBackupContent="false"`, `neverForLocation`, capped legacy permissions, and zero exported components completely intact!).
    2. `android-app/build.gradle.kts`:
       - Update version comment note to mention Phase 4 `android.permission.USE_BIOMETRIC` and `androidx.biometric:biometric:1.1.0` for API 26–27 fallback (declare `implementation("androidx.biometric:biometric:1.1.0")` inside `dependencies { ... }` alongside existing dependencies and note it resolves when Gradle runs on JDK 17/21).
    3. `AndroidBiometricPromptAdapter.java` (`dev.modorid.app.android`):
       - Implements `BiometricSessionGate.BiometricPromptBackend`.
       - Wraps `android.hardware.biometrics.BiometricPrompt` (API 28+, isolated in private static class `Api28BiometricPrompt` to prevent class-verification failures on API 26–27!) + `android.os.CancellationSignal` + optional `BiometricPrompt.CryptoObject` (bound to `AndroidKeyStore` auth-per-use `Cipher`!).
       - Uses `CountDownLatch` with configurable timeout (`defaultTimeoutMs = 30_000L`):
         - `onAuthenticationSucceeded` -> verifies `result.getCryptoObject()` if supplied, returns `AUTHENTICATED`.
         - `onAuthenticationError(BIOMETRIC_ERROR_USER_CANCELED | BIOMETRIC_ERROR_CANCELED)` -> `CANCELLED`.
         - `onAuthenticationError(BIOMETRIC_ERROR_LOCKOUT | BIOMETRIC_ERROR_LOCKOUT_PERMANENT)` -> `LOCKOUT`.
         - `onAuthenticationError(BIOMETRIC_ERROR_NO_BIOMETRICS | BIOMETRIC_ERROR_HW_NOT_PRESENT)` -> `NOT_ENROLLED`.
         - `onAuthenticationError(other)` -> `ERROR`.
         - Negative button `"Cancel"` -> cancels signal and returns `CANCELLED`.
         - Timeout -> calls `cancellationSignal.cancel()` and returns `TIMEOUT`.
         - API < 28 without `androidx.biometric` host fallback -> fails closed returning `UNAVAILABLE` (never bypasses!).
       - Never uses `setAllowedAuthenticators(DEVICE_CREDENTIAL)` to prompt/capture PINs in app memory (`CON-01`), strictly using `BIOMETRIC_STRONG` on API 30+ (isolated in `Api30Authenticators`)!
       - Redacted `toString()`.
    4. `AndroidClipboardBridge.java` (`dev.modorid.app.android`):
       - Wraps `android.content.ClipboardManager` strictly gated by `ClipboardSyncPolicy`!
       - `readOutgoingText()`: checks `policy.isEnabled()`, reads `getPrimaryClip()`, verifies `ClipDescription.hasMimeType(ClipDescription.MIMETYPE_TEXT_PLAIN)` and ignores HTML/image/URI clips, passes text through `policy.prepareOutgoingText(...)`, never logs text!
       - `applyIncomingText(byte[] payload)`: validates through `policy.prepareIncomingBytes(payload)` first; only calls `setPrimaryClip(ClipData.newPlainText("modorid", text))` when accepted; marks `ClipDescription.EXTRA_IS_SENSITIVE` compatibility note when appropriate (zero plaintext logging!).
       - Redacted `toString()`.

    AVOID: Returning `AUTHENTICATED` on API < 28 fallback, bypassing `BiometricPrompt` on timeout/exception, or adding any exported component to `AndroidManifest.xml`.
    USE: API-level-guarded private helper classes matching `AndroidKeyStoreWrapper.java` and strict fail-closed mapping of every `BiometricPrompt` callback.
  </action>
  <verify>
    $androidJar = "C:\Users\Acer\AppData\Local\Android\Sdk\platforms\android-34\android.jar"
    [xml](Get-Content android-app/src/main/AndroidManifest.xml -Raw) | Out-Null
    Select-String -Path android-app/src/main/AndroidManifest.xml -Pattern "USE_BIOMETRIC"
    javac --release 17 -Xlint:all -Werror -cp "$androidJar;android-app/build/classes-core" -d android-app/build/classes-android `
      android-app/src/main/java/dev/modorid/app/android/AndroidBiometricPromptAdapter.java `
      android-app/src/main/java/dev/modorid/app/android/AndroidClipboardBridge.java
  </verify>
  <done>`AndroidManifest.xml` parses cleanly with `USE_BIOMETRIC` and zero exported components, `build.gradle.kts` documents `androidx.biometric:biometric:1.1.0`, and both Android adapters compile zero-warning against `android-34/android.jar`.</done>
</task>

<task type="auto">
  <name>Add `SecurityUxTest`, run `android-app/` regressions, and rebuild `android-app.jar` DEX</name>
  <files>
    android-app/src/test/java/dev/modorid/app/SecurityUxTest.java
  </files>
  <action>
    1. Write zero-dependency JVM test runner `SecurityUxTest.java` covering:
       - `BiometricSessionGate`:
         - `CANCELLED`, `ERROR`, `TIMEOUT`, `LOCKOUT`, `NOT_ENROLLED`, `UNAVAILABLE`, thrown backend `RuntimeException`, and `cryptoHook == false` ALL block session startup 100% (`allowed == false`, `grant == null`).
         - `AUTHENTICATED` + `cryptoHook == true` issues a single-use `SessionGrant` where the first `consume()` returns `true` and the second returns `false` (no grant replay!).
         - Repeated cancel attempts across 50 iterations block 50/50 (100%).
       - `SanitizedJsonLogger`:
         - Scrubs OAuth Bearer token, JWT (`eyJ...`), PEM key block, email, MAC (`:` and `-`), IPv4, IPv6 (`fe80::1%12`), 64-char hex secret, `password=...`, `clipboard_text=...`; verifies ZERO sentinel strings remain and `redactionCount > 0`.
         - Rotates files cleanly when exceeding `maxFileBytes` and keeps total count `<= maxFiles`.
         - Prunes expired files older than `maxAgeMillis`.
         - Pre-export `exportSanitized()` drops poisoned lines containing unknown JSON keys (`oauth_token`, `email`, `clipboard_text`) and malformed text.
         - Rejects path-traversal `fileStem` (`"../evil"`).
       - `ClipboardSyncPolicy`:
         - Disabled by default (`prepareOutgoingText` and `prepareIncomingBytes` drop with `"DISABLED"`).
         - Rejects non-`text/plain` MIME types (`"image/png"`, `"text/html"`).
         - Strips unsafe control chars, rejects NUL/binary bytes, rejects invalid UTF-8, rejects payloads `> 65_536` bytes.
         - Accepts valid UTF-8 text when opted in and NEVER leaks clipboard text in `toString()`.
    2. Run `SecurityUxTest`, `CoreAppLogicTest`, and `CoordinatorTest` (desktop JVM classpath WITHOUT `android.jar`).
    3. Rebuild `android-app/build/android-app-jvm.jar` and `android-app/build/android-app.jar` via `build-tools/36.0.0/d8.bat --min-api 26`, confirming `classes.dex` exists!
  </action>
  <verify>
    $sdk = "C:\Users\Acer\AppData\Local\Android\Sdk"
    $androidJar = "$sdk\platforms\android-34\android.jar"
    $d8 = "$sdk\build-tools\36.0.0\d8.bat"
    New-Item -ItemType Directory -Force -Path android-app/build/classes-test | Out-Null
    javac --release 17 -Xlint:all -Werror -cp android-app/build/classes-core -d android-app/build/classes-test android-app/src/test/java/dev/modorid/app/SecurityUxTest.java
    java -cp "android-app/build/classes-core;android-app/build/classes-test" dev.modorid.app.SecurityUxTest
    java -cp "android-app/build/classes-core;android-app/build/classes-test" dev.modorid.app.CoreAppLogicTest
    java -cp "android-app/build/classes-core;android-app/build/classes-test" dev.modorid.app.CoordinatorTest
    jar cf android-app/build/android-app-jvm.jar -C android-app/build/classes-core . -C android-app/build/classes-android .
    & $d8 --min-api 26 --lib $androidJar --output android-app/build/android-app.jar android-app/build/android-app-jvm.jar
    jar tf android-app/build/android-app.jar | Select-String "classes\.dex"
    (Get-Item android-app/build/android-app.jar).Length
  </verify>
  <done>`SecurityUxTest`, `CoreAppLogicTest`, and `CoordinatorTest` pass 100% on desktop JVM with zero `android.jar` runtime dependency, and `android-app/build/android-app.jar` contains `classes.dex`.</done>
</task>

## Must-Haves
- [ ] `BiometricSessionGate` blocks session startup 100% on cancel/error/timeout/lockout/not-enrolled/unavailable/keystore-locked and forbids grant replay (`REQ-11`, `T-01`).
- [ ] `SanitizedJsonLogger` blocks all denylisted secrets/PII/clipboard text, rotates by size/count/age, and re-scrubs on export (`REQ-13`, `NFR-09`, `T-08`).
- [ ] `ClipboardSyncPolicy` defaults OFF, allows bounded UTF-8 plain text only, and never logs clipboard text; DEX archive rebuilt cleanly (`d8.bat --min-api 26`).

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Record exact check counts and `android-app.jar` byte size in execution summary
