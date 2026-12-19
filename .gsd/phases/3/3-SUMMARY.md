---
phase: 3
plan: 3
completed_at: 2026-12-19T16:00:00Z
branch: feat/level-3-ble-wifidirect
status: complete
---

# Summary: Plan 3.3 — `android-app/` Android Platform Wrappers, Manifest, Coordinator & DEX Packaging

## Results
- 3/3 tasks completed and empirically verified.
- Least-privilege `AndroidManifest.xml` passed XML validation and automated least-privilege audit (`allowBackup="false"`, `fullBackupContent="false"`, `neverForLocation` strictly on `NEARBY_WIFI_DEVICES`, `ACCESS_FINE_LOCATION` capped at API 32, `BLUETOOTH`/`BLUETOOTH_ADMIN` capped at API 30, zero exported components).
- All 5 `dev.modorid.app.android.*` classes compiled cleanly with zero warnings/errors under `javac --release 17 -Xlint:all -Werror` against `platforms/android-34/android.jar`.
- `DiscoveryCoordinator.java` verified to contain zero `android.*` imports.
- `CoordinatorTest` passed **87/87** checks on desktop JDK without `android.jar` on the runtime classpath.
- `d8.bat --min-api 26` exited `0` and emitted `android-app/build/android-app.jar` (**30,949 bytes**) containing `classes.dex`.
- No `git add` or `git commit` executed (orchestrator commits verified files per invocation rule).

## Tasks Completed
| Task | Description | Status | Suggested Commit Message |
|------|-------------|--------|--------------------------|
| 1 | Author least-privilege `AndroidManifest.xml`, `AndroidKeyStoreWrapper`, and `CredentialManagerAuthHelper` | ✅ | `feat(phase-3): add manifest, android keystore, and credential manager wrappers` |
| 2 | Implement `DiscoveryCoordinator`, `BleAdvertiserManager`, and `WifiDirectManager` | ✅ | `feat(phase-3): add discovery coordinator, ble advertiser, and wifi-direct wrappers` |
| 3 | Add `CoordinatorTest` and package Android DEX via `d8.bat --min-api 26` | ✅ | `test(phase-3): verify discovery coordinator lifecycle and dex packaging` |

## Files Changed
- `android-app/src/main/AndroidManifest.xml` — Least-privilege permissions (`BLUETOOTH_ADVERTISE`, `BLUETOOTH_CONNECT`, `BLUETOOTH`/`BLUETOOTH_ADMIN` `maxSdkVersion="30"`, `NEARBY_WIFI_DEVICES` with `neverForLocation`, `ACCESS_FINE_LOCATION` `maxSdkVersion="32"`), optional BLE/Wi-Fi Direct features, `android:allowBackup="false"`, `android:fullBackupContent="false"`, zero exported components.
- `android-app/src/main/java/dev/modorid/app/android/AndroidKeyStoreWrapper.java` — Implements `KeyStoreBackend` over `AndroidKeyStore` AES-256-GCM master key (`dev.modorid.app.master_aes_key`), StrongBox preferred on API 28+ with TEE fallback on `StrongBoxUnavailableException`, optional per-use strong biometric auth flag (Phase 4 ready), `EncryptedBlobStore` ciphertext-only sealing (`12-byte IV || ciphertext || 128-bit tag`) with `MODE_PRIVATE` `SharedPreferences` helpers, bounded length-prefixed pinned/revoked record serialization, constant-time revocation-first `isPeerTrusted()`, and redacted `toString()`.
- `android-app/src/main/java/dev/modorid/app/android/CredentialManagerAuthHelper.java` — Token-only Google OAuth 2.0 helper wrapping API 34+ `android.credentials.CredentialManager` (isolated in `Api34CredentialInvoker`) plus injectable `CredentialProviderBridge` for API 26–33 `androidx.credentials`; zero `PasswordOption` registered; rejects `TYPE_PASSWORD_CREDENTIAL` and any non-OAuth credential type with `SecurityException`; validates bundle keys via `GoogleAuthSession.validateNoPasswordField()`.
- `android-app/src/main/java/dev/modorid/app/android/DiscoveryCoordinator.java` — Pure Java coordination facade (zero `android.*` imports) defining `BeaconSink`, `TransportBridge`, `TransportCallback`, and `StateListener`; enforces active unexpired `GoogleAuthSession` gating, provisions/loads keystore-backed BLE secret, audits 29-byte AD payload via `auditNoStaticPii`, rotates only on 300 s bucket boundaries, enforces `CON-04` `TLS13_PINNED` with STA+P2P channel matching and automatic LAN fallback, wipes volatile session/token buffers in `stopAndWipe()` while preserving long-term keystore material, and emits allowlisted state enums only.
- `android-app/src/main/java/dev/modorid/app/android/BleAdvertiserManager.java` — Implements `DiscoveryCoordinator.BeaconSink` over `BluetoothLeAdvertiser` with `ADVERTISE_MODE_LOW_LATENCY`, `setConnectable(false)`, `setTimeout(0)`, `setIncludeDeviceName(false)`, `setIncludeTxPowerLevel(false)`, `addServiceData(ParcelUuid, token8)`, pre-broadcast `auditNoStaticPii` validation, 300 s `rotateIfNeeded(long)`, `SecurityException` handling for revoked runtime permissions, token zeroing on `stop()`, and redacted `toString()`.
- `android-app/src/main/java/dev/modorid/app/android/WifiDirectManager.java` — Implements `DiscoveryCoordinator.TransportBridge` over `WifiP2pManager` + `WifiManager`, avoiding hidden hotspot APIs via `HotspotStateProvider`, applying API 29+ `setGroupOperatingFrequency` for STA+P2P channel matching, generating ephemeral non-PII `DIRECT-md-<hex4>` group names and CSPRNG passphrases with `enablePersistentMode(false)`, validating link-local IPv6 peers (`fe80:`) before connection, delegating all fallback/encryption rules to `WifiDirectFallbackPolicy`, and omitting credentials/addresses from `toString()`.
- `android-app/src/test/java/dev/modorid/app/CoordinatorTest.java` — Standalone JVM lifecycle suite covering auth gating/expiry, password credential rejection, BLE payload audit and exact `t + 299 s` vs `t + 300 s` rotation boundary, 5 GHz (5180 MHz) STA+P2P channel matching + runtime failure LAN fallback, immediate fallback policies preserving `TLS13_PINNED`, plaintext/loopback rejection, `stopAndWipe()` volatile-only cleanup, and `toString()` redaction.

*(Build artifacts produced locally under gitignored `android-app/build/`: `classes-android/`, `classes-test/dev/modorid/app/CoordinatorTest*.class`, `android-app-jvm.jar`, and `android-app.jar` containing `classes.dex`.)*

## Deviations Applied
- Isolated API-level-guarded platform references inside private static helper classes (`Api28StrongBox`, `Api30Auth`, `LegacyAuth`, `Api31KeyLevel`, `Api34CredentialInvoker`, `Api29OperatingFrequency`, `LegacyWifiInfoReader`) to avoid class-verification failures on API 26–33 and restrict `@SuppressWarnings("deprecation")` strictly to API 26–29 `setUserAuthenticationValidityDurationSeconds(-1)` and fallback `WifiManager.getConnectionInfo()` under `-Xlint:all -Werror`.
- Added synchronous `CredentialManagerAuthHelper.parseCredentialResponse(...)` / `validateTokenOnlyResponseType(...)`, `EncryptedBlobStore.fromPrivateContext(...)` / `fromSharedPreferences(...)`, and optional `IntSupplier staFrequencyOverride` on `WifiDirectManager` to keep the API clean and testable across API 26–34.
- `WifiDirectManager.buildChannelMatchedConfig(...)` uses ephemeral CSPRNG `DIRECT-md-<hex4>` group name, 16-char CSPRNG passphrase, and `enablePersistentMode(false)` so `WifiP2pConfig.Builder.build()` succeeds cleanly without static PII or persistent credentials (`CON-02`).

## Verification
1. **Task 1 — `AndroidManifest.xml` XML parse & least-privilege audit:** ✅ Passed
   ```text
   AndroidManifest.xml valid XML
   AndroidManifest.xml least-privilege audit PASSED
   ```
2. **Task 1 — Compile `AndroidKeyStoreWrapper.java` & `CredentialManagerAuthHelper.java` (`javac --release 17 -Xlint:all -Werror` against `android-34/android.jar`):** ✅ Passed (exit code `0`, 0 warnings, 0 errors).
3. **Task 2 — Compile `DiscoveryCoordinator.java`, `BleAdvertiserManager.java`, & `WifiDirectManager.java` (`javac --release 17 -Xlint:all -Werror` against `android-34/android.jar`):** ✅ Passed (exit code `0`, 0 warnings, 0 errors).
4. **Zero `android.*` import check on `DiscoveryCoordinator.java`:** ✅ Passed (0 matches).
5. **Task 3 — Compile & run `CoordinatorTest` (runtime classpath excludes `android.jar`):** ✅ Passed (exit code `0`)
   ```text
   COORDINATOR_TEST PASSED checks=87
   ```
6. **Task 3 — Package JVM JAR, run `d8.bat --min-api 26`, verify `classes.dex` & byte size:** ✅ Passed (exit code `0`)
   ```text
   classes.dex
   30949
   ```
   Output artifact: `android-app/build/android-app.jar` (`30949` bytes).

## Deferred / Hardware Notes
- On older Android handsets where `WifiP2pInfo.groupOwnerAddress` returns IPv4 (`192.168.49.1`) instead of link-local IPv6 (`fe80:...`), `WifiDirectManager` intentionally falls back to encrypted `LAN_FALLBACK_ACTIVE` per `WifiDirectFallbackPolicy`; validate on physical hardware during Level 3 chipset matrix checks.
- Wire `androidx.credentials` implementation into `CredentialProviderBridge` for API 26–33 once a Gradle wrapper with JDK 17/21 and user-provisioned `google-services.json` are enabled.
- `git status --short` showed unrelated concurrent changes in `desktop-app/` (`Cargo.toml`, `lib.rs`, `ui/index.html`, `ui/app.js`, `ui/styles.css`) and untracked `android-mirroring-blueprint.md`; untouched by this plan.
