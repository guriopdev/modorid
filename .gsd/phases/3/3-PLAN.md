---
phase: 3
plan: 3
wave: 2
depends_on:
  - 1
gap_closure: false
files_modified:
  - android-app/src/main/AndroidManifest.xml
  - android-app/src/main/java/dev/modorid/app/android/AndroidKeyStoreWrapper.java
  - android-app/src/main/java/dev/modorid/app/android/CredentialManagerAuthHelper.java
  - android-app/src/main/java/dev/modorid/app/android/BleAdvertiserManager.java
  - android-app/src/main/java/dev/modorid/app/android/WifiDirectManager.java
  - android-app/src/main/java/dev/modorid/app/android/DiscoveryCoordinator.java
  - android-app/src/test/java/dev/modorid/app/CoordinatorTest.java
autonomous: true
must_haves:
  truths:
    - "`AndroidManifest.xml` declares least-privilege BLE/Wi-Fi Direct permissions (`BLUETOOTH_ADVERTISE`, `BLUETOOTH_CONNECT`, `NEARBY_WIFI_DEVICES` with `neverForLocation`, `ACCESS_FINE_LOCATION` `maxSdkVersion=\"32\"`), `android:allowBackup=\"false\"`, and `android:exported=\"false\"` on internal components."
    - "`AndroidKeyStoreWrapper` wraps `AndroidKeyStore` AES-256-GCM master key (StrongBox preferred on API 28+ with TEE fallback on `StrongBoxUnavailableException`, optional auth-per-use parameter ready for Phase 4 `BiometricPrompt`) and seals BLE derivation secrets + pinned/revoked keys (`CON-03`)."
    - "`CredentialManagerAuthHelper` wraps Android 14+ `android.credentials.CredentialManager` (API 34 guarded) plus an injectable `CredentialProviderBridge` for API 26–33 `androidx.credentials` OAuth 2.0 token-only flow (`CON-01`)."
    - "`BleAdvertiserManager` wraps `BluetoothLeAdvertiser` with `setIncludeDeviceName(false)` and `setIncludeTxPowerLevel(false)` (`CON-02`), rotates `RotatingBleToken` on window boundaries, and never logs secrets or token history."
    - "`WifiDirectManager` wraps `WifiP2pManager` + `WifiP2pConfig.Builder.setGroupOperatingFrequency` (guarded API 29+) for STA+P2P channel matching and triggers clean automatic LAN fallback via `WifiDirectFallbackPolicy` (`CON-04`)."
    - "All Android wrapper classes compile cleanly against `platforms/android-34/android.jar` (`javac --release 17 -Xlint:all -Werror`), DEX cleanly via `build-tools/36.0.0/d8.bat --min-api 26`, and `DiscoveryCoordinator` passes JVM lifecycle tests via `CoordinatorTest`."
  artifacts:
    - "android-app/src/main/AndroidManifest.xml"
    - "android-app/src/main/java/dev/modorid/app/android/AndroidKeyStoreWrapper.java"
    - "android-app/src/main/java/dev/modorid/app/android/CredentialManagerAuthHelper.java"
    - "android-app/src/main/java/dev/modorid/app/android/BleAdvertiserManager.java"
    - "android-app/src/main/java/dev/modorid/app/android/WifiDirectManager.java"
    - "android-app/src/main/java/dev/modorid/app/android/DiscoveryCoordinator.java"
    - "android-app/src/test/java/dev/modorid/app/CoordinatorTest.java"
  key_links:
    - "All `dev.modorid.app.android.*` wrappers delegate policy, cryptography, privacy, and fallback decisions to the pure-Java core classes created in Plan 3.1."
    - "`DiscoveryCoordinator` connects auth -> keystore-backed BLE secret -> BLE advertiser -> Wi-Fi Direct / LAN fallback into one deterministic lifecycle with explicit `stopAndWipe()`."
---

# Plan 3.3: `android-app/` Android Platform Wrappers, Manifest, Coordinator & DEX Packaging

## Objective
Implement the Android SDK service/manager wrappers (`AndroidKeyStore` StrongBox/TEE, Credential Manager OAuth 2.0 token-only, `BluetoothLeAdvertiser`, channel-matched `WifiP2pManager`), least-privilege `AndroidManifest.xml`, and `DiscoveryCoordinator` orchestrator — compiled with zero warnings against `platforms/android-34/android.jar`, tested via `CoordinatorTest`, and packaged into a verified DEX JAR (`android-app/build/android-app.jar`).

## Context
Load these files for context:
- `.gsd/SPEC.md` (`CON-01`, `CON-02`, `CON-03`, `CON-04`)
- `docs/THREAT_MODEL.md` (§3.3 `T-04`, §4.1, §4.4, §5.1)
- `android-app/build.gradle.kts`
- `android-app/src/main/java/dev/modorid/app/RotatingBleToken.java`
- `android-app/src/main/java/dev/modorid/app/BleAdvertisementBuilder.java`
- `android-app/src/main/java/dev/modorid/app/GoogleAuthSession.java`
- `android-app/src/main/java/dev/modorid/app/WifiDirectFallbackPolicy.java`
- `android-app/src/main/java/dev/modorid/app/KeyStoreBackend.java`

Toolchain notes:
- Android SDK jar: `C:\Users\Acer\AppData\Local\Android\Sdk\platforms\android-34\android.jar`
- DEX compiler: `C:\Users\Acer\AppData\Local\Android\Sdk\build-tools\36.0.0\d8.bat`
- Host JDK: `26.0.1` (`javac --release 17 -Xlint:all -Werror`).
- Do NOT run `git commit` or `git branch`.

## Tasks

<task type="auto">
  <name>Author least-privilege `AndroidManifest.xml` and `AndroidKeyStoreWrapper` + `CredentialManagerAuthHelper`</name>
  <files>
    android-app/src/main/AndroidManifest.xml
    android-app/src/main/java/dev/modorid/app/android/AndroidKeyStoreWrapper.java
    android-app/src/main/java/dev/modorid/app/android/CredentialManagerAuthHelper.java
  </files>
  <action>
    1. `android-app/src/main/AndroidManifest.xml`:
       - Package/namespace compatible with AGP 8.13 (no deprecated `package=` attribute needed since `namespace = "dev.modorid.app"` is in `build.gradle.kts`).
       - Least-privilege permissions:
         - `android.permission.INTERNET`
         - `android.permission.ACCESS_NETWORK_STATE`
         - `android.permission.ACCESS_WIFI_STATE`
         - `android.permission.CHANGE_WIFI_STATE`
         - `android.permission.BLUETOOTH_ADVERTISE`
         - `android.permission.BLUETOOTH_CONNECT`
         - `android.permission.BLUETOOTH` (`android:maxSdkVersion="30"`)
         - `android.permission.BLUETOOTH_ADMIN` (`android:maxSdkVersion="30"`)
         - `android.permission.NEARBY_WIFI_DEVICES` (`android:usesPermissionFlags="neverForLocation"` — applies strictly to `NEARBY_WIFI_DEVICES`, NOT `BLUETOOTH_ADVERTISE` or `BLUETOOTH_CONNECT`)
         - `android.permission.ACCESS_FINE_LOCATION` (`android:maxSdkVersion="32"`)
       - `<uses-feature android:name="android.hardware.bluetooth_le" android:required="false" />`
       - `<uses-feature android:name="android.hardware.wifi.direct" android:required="false" />`
       - `<application android:allowBackup="false" android:supportsRtl="true" android:label="Modorid" android:fullBackupContent="false">` (never back up keystore-protected metadata or tokens!).
       - Zero exported receivers/services until explicitly needed in Phase 4 (`android:exported="false"`).
    2. `AndroidKeyStoreWrapper.java` (implements `dev.modorid.app.KeyStoreBackend`):
       - Master key alias `"dev.modorid.app.master_aes_key"` inside `"AndroidKeyStore"`.
       - Generates `AES-256-GCM` (`PURPOSE_ENCRYPT | PURPOSE_DECRYPT`, `BLOCK_MODE_GCM`, `ENCRYPTION_PADDING_NONE`, `setRandomizedEncryptionRequired(true)`).
       - On `Build.VERSION.SDK_INT >= Build.VERSION_CODES.P` (API 28+): attempts `setIsStrongBoxBacked(true)` first; catches `StrongBoxUnavailableException` and retries cleanly on TEE (`KeyBackingLevel.TEE`), otherwise reports `KeyBackingLevel.STRONGBOX`.
       - Accepts `boolean requireUserAuthenticationPerUse` flag (default `false` for Phase 3 discovery secret tests; ready for Phase 4 `BiometricPrompt` CryptoObject binding!).
       - Seals the 32-byte `ble_derivation_secret` and pinned/revoked peer key records via `AES/GCM/NoPadding` (12-byte IV + ciphertext + 128-bit tag) inside an injected `EncryptedBlobStore` interface (implemented by `Context.MODE_PRIVATE` `SharedPreferences` in production — storing Base64 ciphertext only, NEVER plaintext keys!).
       - Revocation always overrides pinned keys in constant time (`MessageDigest.isEqual`).
       - `toString()` omits aliases/bytes/keys (`T-08`).
    3. `CredentialManagerAuthHelper.java`:
       - Defines `interface CredentialProviderBridge` (accepting `String serverClientId`, `AuthCallback`) so Jetpack `androidx.credentials` on API 26–33 plugs in cleanly once Gradle builds with `google-services.json`, while API 34+ uses platform `android.credentials.CredentialManager` cleanly (guarded by `Build.VERSION.SDK_INT >= 34`!).
       - Builds a token-only OAuth 2.0 request (`GetCredentialRequest.Builder` with custom/ID-token option — zero `PasswordOption` ever registered! `CON-01`).
       - Explicitly rejects any password credential response type (`"android.credentials.TYPE_PASSWORD_CREDENTIAL"`) with `SecurityException`!
       - Returns a `GoogleAuthSession` containing only the short-lived OAuth 2.0 token (`clear()` wipes token bytes).

    AVOID: Adding `PasswordOption`, storing raw BLE secrets/pinned keys in plaintext `SharedPreferences`, allowing `android:allowBackup="true"`, or importing `androidx.*` directly (which is absent from `android-34/android.jar`!).
    USE: Platform `android-34` APIs guarded by `Build.VERSION.SDK_INT` checks, clean `EncryptedBlobStore` / `CredentialProviderBridge` interfaces, and StrongBox -> TEE fallback.
  </action>
  <verify>
    New-Item -ItemType Directory -Force -Path android-app/build/classes-android | Out-Null
    & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" -c "import xml.etree.ElementTree as ET; ET.parse('android-app/src/main/AndroidManifest.xml'); print('AndroidManifest.xml valid XML')"
    $androidJar = "$env:LOCALAPPDATA\Android\Sdk\platforms\android-34\android.jar"
    javac --release 17 -Xlint:all -Werror -cp "$androidJar;android-app/build/classes-core" -d android-app/build/classes-android `
      android-app/src/main/java/dev/modorid/app/android/AndroidKeyStoreWrapper.java `
      android-app/src/main/java/dev/modorid/app/android/CredentialManagerAuthHelper.java
  </verify>
  <done>`AndroidManifest.xml`, `AndroidKeyStoreWrapper.java`, and `CredentialManagerAuthHelper.java` exist and compile cleanly against `platforms/android-34/android.jar` with `-Xlint:all -Werror`.</done>
</task>

<task type="auto">
  <name>Implement `BleAdvertiserManager`, `WifiDirectManager`, and `DiscoveryCoordinator`</name>
  <files>
    android-app/src/main/java/dev/modorid/app/android/BleAdvertiserManager.java
    android-app/src/main/java/dev/modorid/app/android/WifiDirectManager.java
    android-app/src/main/java/dev/modorid/app/android/DiscoveryCoordinator.java
  </files>
  <action>
    1. `BleAdvertiserManager.java` (implements `DiscoveryCoordinator.BeaconSink`):
       - Wraps `android.bluetooth.le.BluetoothLeAdvertiser` (obtained from `BluetoothManager`) plus optional delegation via `DiscoveryCoordinator.BeaconSink` so coordinator tests run without Android radio hardware.
       - Builds `AdvertiseSettings` with `ADVERTISE_MODE_LOW_LATENCY` (for `<= 3 s` discovery, `NFR-07`), `setConnectable(false)` (pure broadcast beacon — zero GATT exposure!), `setTimeout(0)`.
       - Builds `AdvertiseData` with **`setIncludeDeviceName(false)`**, **`setIncludeTxPowerLevel(false)`**, and `addServiceData(ParcelUuid.fromString(RotatingBleToken.BLE_SERVICE_UUID_STRING), token8)` (`CON-02`!).
       - Validates emitted raw `BleAdvertisementBuilder.buildPayload(token8)` through `auditNoStaticPii(...)` before invoking `startAdvertising`!
       - Provides `rotateIfNeeded(long unixEpochSecs)` stopping the previous advertisement and starting the new one only when the 300 s bucket advances; `stop()` halts advertising and clears cached token bytes.
    2. `WifiDirectManager.java` (implements `DiscoveryCoordinator.TransportBridge`):
       - Wraps `android.net.wifi.p2p.WifiP2pManager` + `Channel` + `WifiManager` (reading STA frequency via `WifiInfo.getFrequency()` safely, guarded against missing permissions/null info).
       - Uses injectable `HotspotStateProvider` (`boolean isHotspotActive()`) because `WifiManager.isWifiApEnabled()` is hidden API in `android-34`.
       - Builds `WifiP2pConfig.Builder`:
         - When `ChannelPlan.targetFrequencyMhz() > 0` and `Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q` (API 29+), calls `builder.setGroupOperatingFrequency(plan.targetFrequencyMhz())` for STA+P2P channel matching!
         - Sets `setNetworkName(...)` only if required? NO — avoid custom static SSIDs containing device names (`CON-02`); let the OS assign an ephemeral `DIRECT-` group name or pass neutral non-PII parameters.
         - Note: check `WifiP2pConfig.Builder` required fields on `android-34` (`setNetworkName` + `setPassphrase` are required ONLY if creating an autonomous group via `build()`, OR use `createGroup(channel, config, listener)` — if `setNetworkName` is required, use ephemeral random non-PII bytes `"DIRECT-md-" + randomHex4` and CSPRNG passphrase, zero static device name/email!). Compile against `android-34/android.jar` to confirm exact method signatures!
       - Delegates ALL lane/fallback decisions and `CON-04` enforcement to `WifiDirectFallbackPolicy`; automatically triggers `onWifiDirectFailure(...) -> LAN_FALLBACK_ACTIVE` when `WifiP2pManager.ActionListener.onFailure(int)` fires, Wi-Fi Direct is disabled, or hotspot is active.
       - Validates peer address via `WifiDirectFallbackPolicy` link-local IPv6 guard before exposing it to the transport layer.
    3. `DiscoveryCoordinator.java`:
       - Pure coordination facade (**ZERO `android.*` imports**!) declaring `public interface BeaconSink` and `public interface TransportBridge` directly inside `DiscoveryCoordinator` so `CoordinatorTest` runs cleanly on desktop JDK 26 with zero `NoClassDefFoundError` on `android.*` classes!
       - Works with injected `KeyStoreBackend`, `BeaconSink`, `TransportBridge`, `LongSupplier` clock.
       - Lifecycle:
         - `attachAuthSession(GoogleAuthSession)` (rejects expired/cleared sessions!).
         - `startDiscovery()` (loads/provisions 32-byte BLE secret in `KeyStoreBackend`, initializes `RotatingBleToken`, starts BLE beacon advertising).
         - `tickRotation()` (rotates beacon cleanly when 300 s window advances).
         - `negotiateTransport(WifiDirectFallbackPolicy.EnvironmentSnapshot, WifiDirectFallbackPolicy.SecurityPosture)` (enforces `CON-04`, returns channel plan or automatic LAN fallback!).
         - `stopAndWipe()` (stops BLE advertising, stops P2P group, calls `RotatingBleToken.clear()`, calls `GoogleAuthSession.clear()`, leaves keystore-sealed long-term keys untouched unless explicitly revoked!).
       - Note: emits only allowlisted state enums (`THREAT_MODEL.md` §5.1) — zero tokens, keys, emails, or MACs in any event/error string!

    AVOID: Calling `setIncludeDeviceName(true)`, `setConnectable(true)`, static non-ephemeral Wi-Fi Direct SSIDs with PII, or hidden Android APIs (`WifiManager.isWifiApEnabled()`).
    USE: `Build.VERSION.SDK_INT` guards, `WifiDirectFallbackPolicy`, `auditNoStaticPii`, and clean `stopAndWipe()` lifecycle hygiene.
  </action>
  <verify>
    $androidJar = "$env:LOCALAPPDATA\Android\Sdk\platforms\android-34\android.jar"
    javac --release 17 -Xlint:all -Werror -cp "$androidJar;android-app/build/classes-core;android-app/build/classes-android" -d android-app/build/classes-android `
      android-app/src/main/java/dev/modorid/app/android/DiscoveryCoordinator.java `
      android-app/src/main/java/dev/modorid/app/android/BleAdvertiserManager.java `
      android-app/src/main/java/dev/modorid/app/android/WifiDirectManager.java
  </verify>
  <done>All 5 Android wrapper/coordinator classes compile cleanly against `platforms/android-34/android.jar` with zero warnings (`-Xlint:all -Werror`).</done>
</task>

<task type="auto">
  <name>Run `CoordinatorTest` and package DEX via `d8.bat --min-api 26`</name>
  <files>
    android-app/src/test/java/dev/modorid/app/CoordinatorTest.java
  </files>
  <action>
    1. Write `android-app/src/test/java/dev/modorid/app/CoordinatorTest.java` exercising `DiscoveryCoordinator` with in-memory fakes (`InMemoryKeyStoreBackend`, fake `BeaconSink`, fake `WifiDirectTransportBridge`, controllable `LongSupplier` clock):
       - Refuses `startDiscovery()` without a valid unexpired `GoogleAuthSession` (`CON-01`).
       - Starts BLE advertising with clean 29-byte AD payload passing `auditNoStaticPii`, verifies rotation occurs on exact `t + 300 s` boundary (and NOT on `t + 299 s`).
       - Verifies channel-matched Wi-Fi Direct negotiation passes STA frequency `5180 MHz`, and automatically falls back to `LAN_FALLBACK_ACTIVE` on hotspot active, Wi-Fi Direct disabled, or P2P failure while keeping `TLS13_PINNED` (`CON-04`).
       - Refuses plaintext negotiation with `SecurityException`.
       - Verifies `stopAndWipe()` halts BLE advertising, tears down P2P, clears `RotatingBleToken`, and clears `GoogleAuthSession` (subsequent token checks throw `IllegalStateException`).
    2. Package both `classes-core` and `classes-android` into `android-app/build/android-app-jvm.jar` via `jar` and compile Android DEX bytecode via `build-tools/36.0.0/d8.bat --min-api 26 --lib $androidJar --output android-app/build/android-app.jar`, then verify `classes.dex` exists inside `android-app/build/android-app.jar`!
  </action>
  <verify>
    $androidJar = "$env:LOCALAPPDATA\Android\Sdk\platforms\android-34\android.jar"
    $d8 = "$env:LOCALAPPDATA\Android\Sdk\build-tools\36.0.0\d8.bat"
    javac --release 17 -Xlint:all -Werror -cp "$androidJar;android-app/build/classes-core;android-app/build/classes-android" -d android-app/build/classes-test android-app/src/test/java/dev/modorid/app/CoordinatorTest.java
    java -cp "android-app/build/classes-core;android-app/build/classes-android;android-app/build/classes-test" dev.modorid.app.CoordinatorTest
    jar cf android-app/build/android-app-jvm.jar -C android-app/build/classes-core . -C android-app/build/classes-android .
    & $d8 --min-api 26 --lib $androidJar --output android-app/build/android-app.jar android-app/build/android-app-jvm.jar
    jar tf android-app/build/android-app.jar | Select-String "classes\.dex"
    (Get-Item android-app/build/android-app.jar).Length
  </verify>
  <done>`CoordinatorTest` passes 100%, `d8.bat --min-api 26` exits 0, and `android-app/build/android-app.jar` contains `classes.dex` with non-zero size.</done>
</task>

## Must-Haves
- [ ] Least-privilege `AndroidManifest.xml` (`allowBackup="false"`, `neverForLocation` on `NEARBY_WIFI_DEVICES`, no exported internal components).
- [ ] All 5 `dev.modorid.app.android.*` classes compile cleanly against `platforms/android-34/android.jar` (`-Xlint:all -Werror`).
- [ ] `CoordinatorTest` passes 100% covering auth gating, 300 s beacon rotation, STA+P2P channel matching, LAN fallback (`CON-04`), and `stopAndWipe()`.
- [ ] `d8.bat --min-api 26` emits `android-app/build/android-app.jar` containing `classes.dex`.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Record `CoordinatorTest` check count and `android-app.jar` byte size in execution summary
