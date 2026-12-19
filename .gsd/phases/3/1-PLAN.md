---
phase: 3
plan: 1
wave: 1
depends_on: []
gap_closure: false
files_modified:
  - android-app/settings.gradle.kts
  - android-app/build.gradle.kts
  - android-app/src/main/java/dev/modorid/app/RotatingBleToken.java
  - android-app/src/main/java/dev/modorid/app/BleAdvertisementBuilder.java
  - android-app/src/main/java/dev/modorid/app/GoogleAuthSession.java
  - android-app/src/main/java/dev/modorid/app/WifiDirectFallbackPolicy.java
  - android-app/src/main/java/dev/modorid/app/KeyStoreBackend.java
  - android-app/src/test/java/dev/modorid/app/CoreAppLogicTest.java
autonomous: true
user_setup:
  - service: google-oauth
    why: "Google Sign-In via Android Credential Manager (OAuth 2.0 token only; never password)"
    dashboard_config:
      - task: "Create Android OAuth 2.0 Client ID with package name dev.modorid.app and signing SHA-1, then download gitignored google-services.json into android-app/"
        location: "Google Cloud Console / Firebase Console -> Credentials"
must_haves:
  truths:
    - "`android-app/` Gradle Kotlin DSL scaffold mirrors `mirror-helper/` conventions with `compileSdk = 34`, `minSdk = 26`, Java 17 target, and `CON-01`/`CON-02`/`CON-03` dependencies declared (never committing `google-services.json`)."
    - "`RotatingBleToken` derives 8-byte truncated rotating BLE beacons via canonical RFC 5869 HKDF-SHA256 (`salt = \"modorid-ble-beacon-v1\"`, `info = u64_be(unix_epoch_secs / 300)`), rotates cleanly across 300 s windows, tolerates `+-1` bucket clock skew, rejects `+-2` buckets, wipes secrets on `clear()`, and matches Python's HKDF-SHA256 computation byte-for-byte."
    - "`BleAdvertisementBuilder` builds legacy <= 31-byte BLE AD payloads carrying ONLY Flags + 128-bit Service Data (`0x21`) with the 8-byte rotating hash (zero email, static device name, static MAC, or raw secret per `CON-02` / `T-04`)."
    - "`GoogleAuthSession` enforces OAuth 2.0 token-only handling (`CON-01`), redacts tokens in `toString()` (`T-08`), checks expiry, rejects password/empty tokens, and wipes volatile token bytes on `clear()`."
    - "`WifiDirectFallbackPolicy` computes channel-matched STA+P2P frequencies, automatically falls back to `LAN_FALLBACK_ACTIVE` when Wi-Fi Direct is disabled, hotspot is active, or channel matching fails, and enforces `TLS13_PINNED` on every non-loopback lane (`CON-04`)."
    - "`KeyStoreBackend` defines the hardware-backed key storage boundary (`CON-03`) with `KeyBackingLevel` (`STRONGBOX`, `TEE`, `IN_MEMORY_TEST`) and an `InMemoryKeyStoreBackend` test implementation supporting defensive copies, revocation precedence, and wiping."
  artifacts:
    - "android-app/settings.gradle.kts"
    - "android-app/build.gradle.kts"
    - "android-app/src/main/java/dev/modorid/app/RotatingBleToken.java"
    - "android-app/src/main/java/dev/modorid/app/BleAdvertisementBuilder.java"
    - "android-app/src/main/java/dev/modorid/app/GoogleAuthSession.java"
    - "android-app/src/main/java/dev/modorid/app/WifiDirectFallbackPolicy.java"
    - "android-app/src/main/java/dev/modorid/app/KeyStoreBackend.java"
    - "android-app/src/test/java/dev/modorid/app/CoreAppLogicTest.java"
  key_links:
    - "`RotatingBleToken` shares the exact RFC 5869 HKDF-SHA256 derivation, `BLE_SERVICE_UUID` (`6d6f646f-7269-6431-8000-00805f9b34fb`), domain tag, and 300 s window with Rust `modorid-discovery::beacon` (Plan 3.2) and cross-language interop verification (Plan 3.5)."
    - "`android-app/` pure-Java core classes contain zero `android.*` imports and are reused directly by Android platform wrappers in Plan 3.3."
---

# Plan 3.1: `android-app/` Gradle Scaffold & Pure-Java Auth, BLE Beacon, Fallback & Keystore Core

## Objective
Scaffold `android-app/` using Gradle Kotlin DSL (aligned with `mirror-helper/`) and implement all pure-Java 17 core logic for Phase 3 (`CON-01`, `CON-02`, `CON-03`, `CON-04`, `T-04`): RFC 5869 HKDF-SHA256 rotating BLE beacon generation/matching, legacy <= 31-byte AD payload serialization, OAuth 2.0 token-only session handling, channel-matched Wi-Fi Direct to LAN fallback state machine, and the hardware keystore storage contract — verified cleanly with `javac --release 17 -Xlint:all -Werror` and standalone JVM unit tests.

## Context
Load these files for context:
- `.gsd/SPEC.md` (`CON-01`, `CON-02`, `CON-03`, `CON-04`)
- `.gsd/REQUIREMENTS.md` (`REQ-09`, `NFR-07`, `NFR-08`)
- `docs/THREAT_MODEL.md` (§3.3 `T-04`, §4.1, §4.4, §5.1)
- `mirror-helper/build.gradle.kts`
- `mirror-helper/settings.gradle.kts`
- `mirror-helper/src/main/java/dev/modorid/helper/TransportContracts.java`
- `mirror-helper/src/main/java/dev/modorid/helper/PinnedKeyVerifier.java`

Toolchain notes:
- Host JDK is `26.0.1` (`javac --release 17 -Xlint:all -Werror`); `kotlinc` is NOT installed and AGP 8.x does not target JDK 26, so source files MUST be Java 17 (just like `mirror-helper/`) and compile with zero `android.*` imports for the pure core.
- Python for independent HKDF-SHA256 vector cross-check: `C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe`.
- `.gitignore` already excludes `google-services.json`, `*.jks`, `*.keystore`, and `android-app/build/`.
- Do NOT run `git commit` or `git branch`; the orchestrator manages branch `feat/level-3-ble-wifidirect` and commits.

## Tasks

<task type="auto">
  <name>Scaffold `android-app/` Gradle Kotlin DSL project files</name>
  <files>
    android-app/settings.gradle.kts
    android-app/build.gradle.kts
  </files>
  <action>
    Create the Gradle Kotlin DSL scaffold matching `mirror-helper/` conventions:
    1. `android-app/settings.gradle.kts`:
       - `pluginManagement` with `google()`, `mavenCentral()`, `gradlePluginPortal()`.
       - `dependencyResolutionManagement` with `FAIL_ON_PROJECT_REPOS`, `google()`, `mavenCentral()`.
       - `rootProject.name = "android-app"`.
    2. `android-app/build.gradle.kts`:
       - Header comment documenting the Phase 3 host build verification path (`javac --release 17 -Xlint:all -Werror` + `platforms/android-34/android.jar` + `build-tools/36.0.0/d8.bat --min-api 26`, and pending `./gradlew test lint` once JDK 17/21 + `google-services.json` are provisioned).
       - Plugin `id("com.android.application") version "8.13.2"`.
       - `android { namespace = "dev.modorid.app"; compileSdk = 34; defaultConfig { applicationId = "dev.modorid.app"; minSdk = 26; targetSdk = 34; versionCode = 1; versionName = "0.3.0-dev" }; compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 } }`.
       - Declare dependencies for Gradle builds (exact modern stable families, noting they are unresolved locally until JDK 17/21 runs Gradle): `androidx.credentials:credentials:1.5.0`, `androidx.credentials:credentials-play-services-auth:1.5.0`, `com.google.android.libraries.identity.googleid:googleid:1.1.1`, `com.google.flatbuffers:flatbuffers-java:25.2.10`.
       - Do NOT commit any `google-services.json`, keystore, or dummy secret file! Add a comment noting `google-services.json` stays gitignored and user-provisioned.
       - Check whether `android-app/.gitkeep` exists and leave it or keep clean (do not touch unrelated files).

    AVOID: Adding `com.google.gms.google-services` plugin unconditionally (causes Gradle failure when gitignored `google-services.json` is absent) or hardcoding passwords/client IDs in `build.gradle.kts`.
    USE: Mirror `mirror-helper/build.gradle.kts` structure with `compileSdk = 34`, `minSdk = 26`, `JavaVersion.VERSION_17`.
  </action>
  <verify>
    Test-Path android-app/settings.gradle.kts; Test-Path android-app/build.gradle.kts; Select-String -Path android-app/build.gradle.kts -Pattern "dev\.modorid\.app","compileSdk = 34","minSdk = 26","credentials"
  </verify>
  <done>Both Gradle Kotlin DSL files exist with `dev.modorid.app`, `compileSdk = 34`, `minSdk = 26`, Java 17 target, and zero committed secrets or unconditional `google-services.json` plugin failure.</done>
</task>

<task type="auto">
  <name>Implement pure-Java `RotatingBleToken`, `BleAdvertisementBuilder`, `GoogleAuthSession`, `WifiDirectFallbackPolicy`, and `KeyStoreBackend`</name>
  <files>
    android-app/src/main/java/dev/modorid/app/RotatingBleToken.java
    android-app/src/main/java/dev/modorid/app/BleAdvertisementBuilder.java
    android-app/src/main/java/dev/modorid/app/GoogleAuthSession.java
    android-app/src/main/java/dev/modorid/app/WifiDirectFallbackPolicy.java
    android-app/src/main/java/dev/modorid/app/KeyStoreBackend.java
  </files>
  <action>
    Implement all 5 classes in package `dev.modorid.app` with **ZERO `android.*` imports** (strictly pure JDK 17 standard library):

    1. `RotatingBleToken.java`:
       - Canonical constants (MUST match Rust `modorid-discovery::beacon` byte-for-byte!):
         - `public static final String BLE_SERVICE_UUID_STRING = "6d6f646f-7269-6431-8000-00805f9b34fb";`
         - `public static final byte[] BLE_SERVICE_UUID_LE` (16-byte BLE AD little-endian order: `fb 34 9b 5f 80 00 00 80 31 64 69 72 6f 64 6f 6d`).
         - `public static final byte[] BLE_DOMAIN_TAG = "modorid-ble-beacon-v1".getBytes(StandardCharsets.US_ASCII);`
         - `public static final int SECRET_LEN = 32;`
         - `public static final int TOKEN_LEN = 8;`
         - `public static final long ROTATION_WINDOW_SECS = 300L;` (5 minutes; `THREAT_MODEL.md` §3.3).
       - Implements RFC 5869 HKDF-SHA256 using `javax.crypto.Mac` (`HmacSHA256`):
         - `bucket = Math.floorDiv(unixEpochSecs, ROTATION_WINDOW_SECS)` (encode unsigned `long` big-endian into 8 bytes `bucketBe8`; reject negative `unixEpochSecs` with `IllegalArgumentException`).
         - `PRK = HMAC-SHA256(key = BLE_DOMAIN_TAG, msg = secret32)` (`HKDF-Extract(salt, IKM)`).
         - `token = HMAC-SHA256(key = PRK, msg = bucketBe8 || 0x01)[0..8]` (`HKDF-Expand(PRK, info, 8)`).
       - Instance methods: defensive copy of 32-byte secret (zeroed via `Arrays.fill(secret, (byte) 0)` on `clear()`), `isCleared()`, `deriveForEpoch(long unixEpochSecs)`, `deriveForBucket(long bucket)`, `matchesWithSkew(byte[] candidate8, long unixEpochSecs)` checking ALL three buckets `[bucket - 1, bucket, bucket + 1]` (skipping `< 0`) using `MessageDigest.isEqual` with NO early return (constant-time across the window!).
       - `toString()` MUST omit secret bytes and raw token history (`T-08`).
       - Static helper `toHex(byte[])` and `toShortDisplayId(byte[] token8)` (e.g., first 2 bytes + last 2 bytes formatted `"a1b2-c3d4"` for UI display without leaking history).

    2. `BleAdvertisementBuilder.java`:
       - Builds raw legacy BLE advertising packet bytes (`MAX_LEGACY_ADV_BYTES = 31`):
         - AD 1 (Flags, 3 B): `{ 0x02, 0x01, 0x06 }`.
         - AD 2 (Service Data 128-bit UUID `0x21`, 26 B): `{ 0x19, 0x21, <16-byte BLE_SERVICE_UUID_LE>, <8-byte token> }`.
         - Total: `29` bytes (`<= 31` bytes).
       - Validates `token.length == 8`.
       - `parseServiceData(byte[] adPayload)`: bounds-checked LTV walker rejecting truncated/zero-length/malformed records, returning cloned 8-byte token iff AD type `0x21`, length `25`, and exact 16-byte `BLE_SERVICE_UUID_LE` match.
       - `auditNoStaticPii(byte[] adPayload, byte[] rawSecret, String... forbiddenMarkers)`: throws `SecurityException` if length > 31, if AD types `0x08`/`0x09` (short/complete local name), `0x0A` (TX power), or `0xFF` (manufacturer data) appear, if `rawSecret` (or any 8-byte slice of `rawSecret`) appears inside `adPayload`, or if any non-empty forbidden marker (case-insensitive ASCII, e.g., email, device name, MAC) appears!

    3. `GoogleAuthSession.java`:
       - Models **OAuth 2.0 token ONLY** (`CON-01`):
         - `public enum AuthProvider { GOOGLE_CREDENTIAL_MANAGER }`
         - `public enum CredentialKind { OAUTH2_ID_TOKEN, OAUTH2_ACCESS_TOKEN }`
         - Immutable-view session holding `CredentialKind`, `char[] tokenChars` (defensively cloned, rejected if null/blank/whitespace-only or if length < 16 or length > 8192), `long issuedAtEpochSecs`, `long expiresAtEpochSecs` (must satisfy `expiresAt > issuedAt`).
         - Explicit `clear()` zeros `tokenChars` with `Arrays.fill(tokenChars, '\0')` and sets `cleared = true`.
         - `isExpired(long nowEpochSecs)` returns `true` if `cleared || nowEpochSecs >= expiresAtEpochSecs`.
         - `validateNoPasswordField(Map<String, ?> attributes)`: rejects keys containing `"password"`, `"passcode"`, `"pin"`, `"secret_answer"` (case-insensitive) with `SecurityException` (`CON-01`).
         - `toString()` returns `"GoogleAuthSession{provider=..., kind=..., cleared=..., expiresAt=...}"` — NEVER prints `tokenChars` or subject email (`CON-02`, `T-08`)!
         - `copyTokenBytesForVerification()` returns a caller-owned `char[]` ONLY while active and unexpired (throws `IllegalStateException` if cleared or expired) — explicitly documented NEVER to be written to BLE, wire schemas, or logs.

    4. `WifiDirectFallbackPolicy.java`:
       - Enums:
         - `LaneState { IDLE, PROBING_WIFI_DIRECT, WIFI_DIRECT_ACTIVE, LAN_FALLBACK_ACTIVE, STOPPED }`
         - `SecurityPosture { TLS13_PINNED, LOOPBACK_USB_DEV_ONLY, PLAINTEXT_FORBIDDEN }`
         - `FallbackReason { NONE, WIFI_DIRECT_DISABLED, WIFI_DIRECT_UNSUPPORTED, HOTSPOT_ACTIVE, CHANNEL_MATCH_UNSUPPORTED, PROBE_TIMEOUT, P2P_GROUP_FAILED }`
       - `EnvironmentSnapshot` record: `(boolean wifiDirectSupported, boolean wifiDirectEnabled, boolean hotspotActive, boolean staConnected, int staFrequencyMhz, boolean supportsOperatingFrequencyApi)`.
       - Static frequency helper `isValidWifiFrequencyMhz(int freqMhz)` accepting 2.4 GHz (`2412..2484`), 5 GHz (`5170..5885`), or 6 GHz (`5955..7115`) and rejecting `0` or out-of-range frequencies.
       - `ChannelPlan selectChannelPlan(EnvironmentSnapshot env)`:
         - If `!wifiDirectSupported` -> fallback `WIFI_DIRECT_UNSUPPORTED`.
         - If `!wifiDirectEnabled` -> fallback `WIFI_DIRECT_DISABLED`.
         - If `hotspotActive` -> fallback `HOTSPOT_ACTIVE`.
         - If `staConnected && isValidWifiFrequencyMhz(staFrequencyMhz) && supportsOperatingFrequencyApi` -> use Wi-Fi Direct with `targetFrequencyMhz = staFrequencyMhz` (channel-matched STA+P2P!).
         - If `staConnected && !supportsOperatingFrequencyApi` -> fallback `CHANNEL_MATCH_UNSUPPORTED` (avoid disconnecting home Wi-Fi STA on older single-radio devices!).
         - Else (no STA connected, Wi-Fi Direct enabled & no hotspot) -> Wi-Fi Direct allowed with `targetFrequencyMhz = 0` (OS auto-select).
       - `enforceEncryptedLane(SecurityPosture posture, boolean isLoopback)`: throws `SecurityException` unless `posture == TLS13_PINNED` (or `isLoopback && posture == LOOPBACK_USB_DEV_ONLY`) — strictly mirrors `mirror-helper`'s `TransportContracts.enforceNoPlaintextFallback` (`CON-04`)!
       - Mutable state machine `WifiDirectFallbackPolicy`: `beginNegotiation(env, posture)`, `onWifiDirectConnected(String linkLocalIpv6)`, `onWifiDirectFailure(FallbackReason)`, `onLanFallbackConnected()`, `stop()`, validating link-local IPv6 (`fe80:` prefix, case-insensitive, rejecting blank/non-link-local for P2P peer endpoint!), plus `getState()`, `getFallbackReason()`, `getActiveSecurityPosture()`, `getTargetFrequencyMhz()`.

    5. `KeyStoreBackend.java`:
       - Interface defining hardware-backed key storage (`CON-03`) compatible with `mirror-helper`'s `PeerKeyStore` semantics (defensive copies, revocation always overrides pinned keys, zero plaintext private keys exposed):
         - `enum KeyBackingLevel { STRONGBOX, TEE, IN_MEMORY_TEST }`
         - `KeyBackingLevel backingLevel();`
         - `void storeBleSecret(byte[] secret32);`
         - `byte[] loadBleSecret();` (returns defensive clone or `null` if unset)
         - `void clearBleSecret();`
         - `void pinPeerKey(String peerId, byte[] rawEd25519Pub32);`
         - `List<byte[]> loadPinnedPeerKeys();`
         - `void revokePeerKey(byte[] rawEd25519Pub32);`
         - `List<byte[]> loadRevokedPeerKeys();`
         - `boolean isPeerTrusted(byte[] rawEd25519Pub32);` (constant-time `MessageDigest.isEqual`, revoked wins!)
       - Include `public static final class InMemoryKeyStoreBackend implements KeyStoreBackend` inside `KeyStoreBackend.java` (saves file count while keeping clean cohesive design!), wiping stored `byte[]` buffers on `clearBleSecret()` / `clearAll()`!

    AVOID: Any `android.*` import in these 5 files, early-return equality checks on token/key comparisons, `toString()` leaking secrets or tokens, or skipping `CON-04` enforcement.
    USE: RFC 5869 HKDF-SHA256 via `javax.crypto.Mac`, `MessageDigest.isEqual`, defensive `byte[]` copies + `Arrays.fill(..., (byte) 0)`, and strict argument validation.
  </action>
  <verify>
    New-Item -ItemType Directory -Force -Path android-app/build/classes-core | Out-Null
    javac --release 17 -Xlint:all -Werror -d android-app/build/classes-core `
      android-app/src/main/java/dev/modorid/app/RotatingBleToken.java `
      android-app/src/main/java/dev/modorid/app/BleAdvertisementBuilder.java `
      android-app/src/main/java/dev/modorid/app/GoogleAuthSession.java `
      android-app/src/main/java/dev/modorid/app/WifiDirectFallbackPolicy.java `
      android-app/src/main/java/dev/modorid/app/KeyStoreBackend.java
  </verify>
  <done>All 5 pure-Java core files compile with zero warnings/errors under `javac --release 17 -Xlint:all -Werror` with zero `android.*` dependencies on the classpath.</done>
</task>

<task type="auto">
  <name>Write and execute `CoreAppLogicTest` (HKDF vector cross-check, rotation, privacy audit, OAuth & fallback tests)</name>
  <files>
    android-app/src/test/java/dev/modorid/app/CoreAppLogicTest.java
  </files>
  <action>
    Write a self-contained JVM test runner `android-app/src/test/java/dev/modorid/app/CoreAppLogicTest.java` (no JUnit JAR needed — same pattern as `mirror-helper`'s `CoreLogicTest`!) exercising:
    1. **Golden HKDF-SHA256 token printing & determinism:**
       - `secret32 = [0x00, 0x01, ..., 0x1F]`, `epoch = 1_766_158_200L` (bucket `5_887_194`), `epoch = 1_766_158_499L` (same bucket), `epoch = 1_766_158_500L` (bucket `5_887_195`).
       - Print exact line `GOLDEN_BLE_VECTOR bucket=5887194 token=<16-char-hex>` so cross-language tests compare Java vs Rust vs Python honestly!
       - Assert bucket boundary rotation (`token(1_766_158_499) != token(1_766_158_500)`).
    2. **Skew tolerance & rejection:**
       - Token from `bucket - 1`, `bucket`, and `bucket + 1` ALL match `matchesWithSkew`.
       - Token from `bucket - 2` and `bucket + 2` are BOTH rejected.
       - Token derived with a 1-bit-flipped secret is rejected.
    3. **Collision / uniqueness check:**
       - Derive 1,000 tokens across consecutive buckets (`0..999`) -> assert all 1,000 unique (`HashSet`).
       - Derive 1,000 tokens across distinct 32-byte secrets at the same bucket -> assert all 1,000 unique.
    4. **Secret clearing & redaction:**
       - Calling `clear()` causes subsequent `deriveForEpoch` / `matchesWithSkew` to throw `IllegalStateException`.
       - `toString()` contains neither hex of `secret32` nor hex of derived tokens.
    5. **BLE AD framing & privacy leak audit (`CON-02`, `T-04`):**
       - `buildPayload(token)` is exactly `29` bytes (`<= 31`), `parseServiceData` round-trips exact 8 bytes, rejects wrong UUID, truncated length, trailing malformed record, and oversized payload.
       - `auditNoStaticPii` passes for clean advertisement; throws `SecurityException` if AD type `0x09` (device name), `0x0A` (TX power), `0xFF` (manufacturer data), an email string, a MAC address, or an 8-byte secret slice is injected.
    6. **`GoogleAuthSession` (`CON-01`):**
       - Accepts valid OAuth 2.0 token, checks expiry (`now >= expiresAt` returns expired), rejects null/blank/short token, rejects password/PIN map keys via `validateNoPasswordField`, redacts token in `toString()`, and wipes + rejects access after `clear()`.
    7. **`WifiDirectFallbackPolicy` (`CON-04`):**
       - Channel matching selects exact 2.4 GHz (`2437`) and 5 GHz (`5180`) STA frequencies when `supportsOperatingFrequencyApi == true`.
       - Falls back cleanly to `LAN_FALLBACK_ACTIVE` on: Wi-Fi Direct disabled, unsupported, hotspot active, API < 29 (`supportsOperatingFrequencyApi == false`), `PROBE_TIMEOUT`, and `P2P_GROUP_FAILED`.
       - Rejects `PLAINTEXT_FORBIDDEN` and non-loopback `LOOPBACK_USB_DEV_ONLY` with `SecurityException` (`CON-04`).
       - Accepts link-local IPv6 `fe80::1%wlan0` and rejects `192.168.1.5` / `2001:db8::1` for Wi-Fi Direct peer connect.
    8. **`InMemoryKeyStoreBackend` (`CON-03`):**
       - Stores/loads defensive copy of 32-byte BLE secret, clears/wipes secret bytes on `clearBleSecret()`, pins peer Ed25519 keys, and enforces revocation precedence over pinned keys.

    In `<verify>`, compile and run `CoreAppLogicTest` AND independently verify the printed `GOLDEN_BLE_VECTOR` matches Python 3.14's `hmac` + `hashlib.sha256` RFC 5869 HKDF-SHA256 calculation!
  </action>
  <verify>
    New-Item -ItemType Directory -Force -Path android-app/build/classes-test | Out-Null
    javac --release 17 -Xlint:all -Werror -cp android-app/build/classes-core -d android-app/build/classes-test android-app/src/test/java/dev/modorid/app/CoreAppLogicTest.java
    $out = (java -cp "android-app/build/classes-core;android-app/build/classes-test" dev.modorid.app.CoreAppLogicTest) -join "`n"
    Write-Output $out
    $pyToken = & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" -c "import hmac,hashlib,struct; prk=hmac.new(b'modorid-ble-beacon-v1', bytes(range(32)), hashlib.sha256).digest(); print(hmac.new(prk, struct.pack('>Q', 5887194)+b'\x01', hashlib.sha256).digest()[:8].hex())"
    if ($out -notmatch "GOLDEN_BLE_VECTOR bucket=5887194 token=$pyToken") { throw "HKDF mismatch against Python: expected $pyToken" }
    Write-Host "VERIFIED Java==Python RFC 5869 HKDF-SHA256 token=$pyToken"
  </verify>
  <done>`CoreAppLogicTest` compiles with zero warnings, passes all checks with exit code 0, and its emitted 8-byte `GOLDEN_BLE_VECTOR` matches Python's RFC 5869 HKDF-SHA256 output byte-for-byte.</done>
</task>

## Must-Haves
- [ ] `android-app/` Gradle Kotlin DSL scaffold exists with `compileSdk = 34`, `minSdk = 26`, Java 17 target, and zero committed credentials/secrets.
- [ ] All 5 pure-Java core files compile with zero `android.*` imports under `javac --release 17 -Xlint:all -Werror`.
- [ ] `CoreAppLogicTest` passes 100% including privacy-leak audit, skew/rotation/collision checks, OAuth token-only rules, `CON-04` lane fallback, and Java == Python HKDF-SHA256 byte-for-byte parity.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Record the exact verified `GOLDEN_BLE_VECTOR` hex value and check count in the execution summary for Plan 3.2 / Plan 3.5 cross-check
