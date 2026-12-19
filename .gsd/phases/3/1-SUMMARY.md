---
phase: 3
plan: 1
completed_at: 2026-12-19T15:52:00Z
branch: feat/level-3-ble-wifidirect
status: complete
---

# Summary: Plan 3.1 — `android-app/` Gradle Scaffold & Pure-Java Core

## Results
- 3/3 tasks completed and empirically verified.
- All 5 pure-Java 17 core classes compile with zero warnings/errors under `javac --release 17 -Xlint:all -Werror` and contain zero `android.*` imports.
- `CoreAppLogicTest` passed **169/169** assertions.
- Cross-language RFC 5869 HKDF-SHA256 parity verified byte-for-byte between Java and Python 3.14:
  - **`GOLDEN_BLE_VECTOR bucket=5887194 token=0f0871d250da260d`**
  - Secret: `[0x00, 0x01, ..., 0x1F]` (32 bytes)
  - Salt / domain tag: `"modorid-ble-beacon-v1"` (US-ASCII)
  - Epoch: `1_766_158_200` (bucket `5887194`, 300 s window)
  - Service UUID: `6d6f646f-7269-6431-8000-00805f9b34fb` (BLE LE bytes: `fb 34 9b 5f 80 00 00 80 31 64 69 72 6f 64 6f 6d`)
- No `git add` or `git commit` executed (orchestrator commits verified files per invocation rule).

## Tasks Completed
| Task | Description | Status | Suggested Commit Message |
|------|-------------|--------|--------------------------|
| 1 | Scaffold `android-app/` Gradle Kotlin DSL project files | ✅ | `feat(phase-3): scaffold android-app gradle kotlin dsl config` |
| 2 | Implement pure-Java `RotatingBleToken`, `BleAdvertisementBuilder`, `GoogleAuthSession`, `WifiDirectFallbackPolicy`, and `KeyStoreBackend` | ✅ | `feat(phase-3): add pure-java ble, oauth, fallback, and keystore core` |
| 3 | Write and execute `CoreAppLogicTest` with Python HKDF-SHA256 parity check | ✅ | `test(phase-3): verify android core logic and hkdf-sha256 parity` |

## Files Changed
- `android-app/settings.gradle.kts` — Gradle Kotlin DSL repository config matching `mirror-helper/` (`rootProject.name = "android-app"`).
- `android-app/build.gradle.kts` — `com.android.application` `8.13.2`, `namespace`/`applicationId` = `dev.modorid.app`, `compileSdk = 34`, `minSdk = 26`, `targetSdk = 34`, Java 17 target, Credential Manager / Google ID / FlatBuffers dependencies declared without unconditional `google-services` plugin or committed secrets.
- `android-app/src/main/java/dev/modorid/app/RotatingBleToken.java` — RFC 5869 HKDF-SHA256 8-byte beacon derivation (300 s window), `+-1` bucket skew tolerance via constant-time `MessageDigest.isEqual` with no early exit, secret/intermediate zeroing, private immutable copies of UUID/domain tag, `toShortDisplayId`, and redacted `toString()`.
- `android-app/src/main/java/dev/modorid/app/BleAdvertisementBuilder.java` — 29-byte legacy BLE advertisement builder (Flags + `0x21` 128-bit Service Data only), strict bounds-checked LTV `parseServiceData` rejecting zero-length/truncated/oversized/duplicate records, and `auditNoStaticPii` rejecting AD types `0x08`/`0x09`/`0x0A`/`0xFF`, 8-byte raw secret slices, case-insensitive forbidden ASCII markers, and binary 6-byte MAC addresses.
- `android-app/src/main/java/dev/modorid/app/GoogleAuthSession.java` — OAuth 2.0 token-only session container (`CON-01`) with wipeable `char[]` storage, length/whitespace/control-char validation, expiry checks, `copyTokenBytesForVerification()` (+ deterministic `nowEpochSecs` overload), `validateNoPasswordField()`, and redacted `toString()`.
- `android-app/src/main/java/dev/modorid/app/WifiDirectFallbackPolicy.java` — STA+P2P 2.4/5/6 GHz channel-matching planner, immediate/runtime fallback state machine to `LAN_FALLBACK_ACTIVE`, link-local IPv6 (`fe80:`) validator without DNS lookups, strict `CON-04` `TLS13_PINNED` enforcement (loopback-only USB dev exception), and redacted `toString()`.
- `android-app/src/main/java/dev/modorid/app/KeyStoreBackend.java` — Hardware-backed key storage boundary (`STRONGBOX`, `TEE`, `IN_MEMORY_TEST`) plus synchronized `InMemoryKeyStoreBackend` with defensive copies, wiping on overwrite/`clearBleSecret()`/`clearAll()`, constant-time `isPeerTrusted()` with revocation precedence, and redacted `toString()`.
- `android-app/src/test/java/dev/modorid/app/CoreAppLogicTest.java` — Standalone JVM test runner covering HKDF golden vector, rotation, skew, 1,000-bucket/1,000-secret uniqueness, clearing/redaction, BLE framing/privacy audit, OAuth token-only rules, Wi-Fi Direct fallback/`CON-04`, and keystore semantics.

*(Build artifacts under gitignored `android-app/build/classes-core` and `android-app/build/classes-test` were produced locally for verification.)*

## Deviations Applied
- `[Rule 1 - Bug]` Cast `0xFF` to `(byte) 0xFF` on two compound XOR assignments in `CoreAppLogicTest.java` (`lines 88–89`) to resolve `-Xlint:all -Werror` `[lossy-conversions]` warnings.
- Added a deterministic overload `GoogleAuthSession.copyTokenBytesForVerification(long nowEpochSecs)` alongside the zero-arg `copyTokenBytesForVerification()` so unit tests verify expiry boundaries without depending on wall-clock sleeps.
- Added `RotatingBleToken` private immutable copies (`INTERNAL_UUID_LE`, `INTERNAL_DOMAIN_TAG`) so external mutation of the public static byte arrays cannot corrupt crypto or AD framing.

## Verification
1. **Task 1 — Gradle scaffold check:** ✅ Passed
   ```text
   True
   True
   android-app\build.gradle.kts:29:    namespace = "dev.modorid.app"
   android-app\build.gradle.kts:30:    compileSdk = 34
   android-app\build.gradle.kts:33:        applicationId = "dev.modorid.app"
   android-app\build.gradle.kts:34:        minSdk = 26
   android-app\build.gradle.kts:47:    implementation("androidx.credentials:credentials:1.5.0")
   android-app\build.gradle.kts:48:    implementation("androidx.credentials:credentials-play-services-auth:1.5.0")
   ```
2. **Task 2 — Pure-Java 17 compilation (`javac --release 17 -Xlint:all -Werror`):** ✅ Passed (exit code `0`, 0 warnings, 0 errors, no Android JAR on classpath).
3. **Zero `android.*` import check:** ✅ Passed
   ```text
   ZERO android.* imports verified across 5 core files
   ```
4. **Task 3 — `CoreAppLogicTest` compile, run & Python 3.14 RFC 5869 HKDF-SHA256 parity check:** ✅ Passed (exit code `0`)
   ```text
   GOLDEN_BLE_VECTOR bucket=5887194 token=0f0871d250da260d
   CORE_APP_LOGIC_TEST PASSED checks=169
   VERIFIED Java==Python RFC 5869 HKDF-SHA256 token=0f0871d250da260d
   ```

## Scope & Deferred Notes
- User setup pending: create Android OAuth 2.0 Client ID for `dev.modorid.app` and place gitignored `google-services.json` in `android-app/`.
- Full Gradle execution (`./gradlew test lint`) remains deferred until an AGP-compatible JDK (17 or 21) and `google-services.json` are provisioned.
- `git status --short` showed unrelated concurrent changes in `desktop-app/Cargo.lock` and `desktop-app/crates/modorid-discovery/` (Plan 3.2); untouched by this plan.
