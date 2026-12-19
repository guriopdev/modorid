---
phase: 2
plan: 2
completed_at: 2026-12-19T15:26:00Z
duration_minutes: 5
---

# Summary: Plan 2.2 — `mirror-helper/` TLS/QUIC Contracts, Ed25519 Pinning, Key Zeroing & Heartbeat Watchdog

## Results
- 3/3 tasks completed and verified cleanly.
- All new and modified Java sources compile with `javac --release 17 -Xlint:all -Werror` with zero warnings.
- `SecurityTransportTest` (9 checks, including real JCA `Ed25519` and real-time `2015 ms` cable-pull timeout + key zeroization), `CoreLogicTest` (108 checks), and `MirrorSessionTest` (11 checks) all passed.
- `mirror-helper/build/mirror-helper.jar` rebuilt via `jar cf` + `d8.bat --min-api 26` containing `classes.dex` (70 unique compiled classes, zero duplicates).
- No `git add` or `git commit` run (per orchestrator git rule); zero `.jar` or `.bin` artifacts untracked/staged.

## Tasks Completed
| Task | Description | Suggested Commit Message | Status |
|------|-------------|--------------------------|--------|
| 1 | Create `TransportContracts`, `PinnedKeyVerifier`, and `EphemeralKeyMaterial` (pure Java) | `feat(phase-2): add mirror-helper transport contracts, Ed25519 pin verifier, and key zeroing` | ✅ |
| 2 | Create `HeartbeatWatchdog.java` and wire optional watchdog/key-wipe into `MirrorSession.java` | `feat(phase-2): add heartbeat watchdog and wire key zeroization into MirrorSession` | ✅ |
| 3 | Add `SecurityTransportTest`, run Phase 1 JVM regressions, and rebuild `mirror-helper.jar` via `d8.bat` | `test(phase-2): add SecurityTransportTest covering Ed25519 pinning, replay rejection, and <=3s teardown` | ✅ |

## Deviations Applied
- `[Rule 1 - Bug]` In `SecurityTransportTest.java:108`, changed `tamperedSig[0] ^= 0x80;` to `tamperedSig[0] ^= (byte) 0x80;` to fix `-Xlint:all -Werror` `[lossy-conversions]` warning.
- Minor race-hardening inside `MirrorSession.teardown()`: wiped `ephemeralKeyMaterial` synchronously before `videoSource.close()` and guarded with `!keysWiped.get()` (rather than `compareAndSet` before `wipe()`) and ensured `state.markStopped()` runs even if another thread entered `teardown()` concurrently, preventing a race where `run()` could return before key zeroing or `STOPPED` completed.

## Files Changed
- `mirror-helper/src/main/java/dev/modorid/helper/TransportContracts.java` — Added `SecurityMode` (`TLS13_PINNED`, `LOOPBACK_USB_DEV_ONLY`), `enforceNoPlaintextFallback` (`CON-04`), `VideoDatagramSender`, `ControlInputStream`, `SplitLaneTransport`, `KeyPinVerifier`, and `PeerKeyStore` (`CON-03`).
- `mirror-helper/src/main/java/dev/modorid/helper/PinnedKeyVerifier.java` — Added strict 44-byte RFC 8410 Ed25519 SPKI DER validation/wrapping, 8-byte SHA-256 `keyIdFingerprint`, constant-time `MessageDigest.isEqual` pinned/revoked checks (revoked overrides pinned, empty pin set fails closed), JCA `Ed25519` signature verification, `fromPeerKeyStore`, and redacted `toString()` (`T-02`, `T-08`).
- `mirror-helper/src/main/java/dev/modorid/helper/EphemeralKeyMaterial.java` — Added defensively cloned secret/session-key/nonce container with idempotent `Arrays.fill(..., (byte) 0)` `wipe()`/`close()`, byte-verified `isWiped()`, post-wipe `IllegalStateException` guard, and redacted `toString()` (`NFR-06`, `T-08`).
- `mirror-helper/src/main/java/dev/modorid/helper/HeartbeatWatchdog.java` — Added thread-safe monotonic (`System.nanoTime()`) watchdog enforcing `500 ms` send interval, `2000 ms` timeout, `3000 ms` teardown deadline constant, and strictly monotonic inbound sequence anti-replay checking (`T-03`, `T-07`).
- `mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java` — Preserved 5-arg and 10-arg Phase 1 constructors unchanged; added 12-arg constructor with optional `HeartbeatWatchdog` and `EphemeralKeyMaterial`, `modorid-heartbeat` daemon thread (immediate initial heartbeat + `100 ms` poll), replay rejection (`AUTH_FAILED`), `HEARTBEAT_TIMEOUT` teardown, guaranteed `ephemeralKeyMaterial.wipe()` in `teardown()`, and `isEphemeralKeysWiped()`.
- `mirror-helper/src/test/java/dev/modorid/helper/SecurityTransportTest.java` — Added zero-dependency JVM tests covering `CON-04` enforcement, real JCA `Ed25519` SPKI/signature/pin/revocation/fingerprint checks, key zeroization, deterministic watchdog timing/anti-replay, replay rejection (`AUTH_FAILED`), real-time `2015 ms` timeout teardown + key wipe, key wipe on `DisconnectNotice`/`PROTOCOL_MISMATCH`/`EOF`, and 5-arg Phase 1 compatibility.

## Verification
- Task 1 compile (`javac --release 17 -Xlint:all -Werror -cp mirror-helper/build/classes/wire -d mirror-helper/build/classes/main ...TransportContracts.java ...PinnedKeyVerifier.java ...EphemeralKeyMaterial.java`): ✅ Exit code 0 (zero warnings)
- Task 2 compile (`HeartbeatWatchdog.java` + `MirrorSession.java` with `javac --release 17 -Xlint:all -Werror`): ✅ Exit code 0 (zero warnings)
- Task 3 compile (`SecurityTransportTest.java` with `javac --release 17 -Xlint:all -Werror`): ✅ Exit code 0 (after fixing `(byte) 0x80`)
- `SecurityTransportTest`: ✅ `PASS: SecurityTransportTest (9 checks passed; heartbeat timeout teardown=2015 ms)`
- `CoreLogicTest`: ✅ `PASS: CoreLogicTest (108 checks passed)`
- `MirrorSessionTest`: ✅ `PASS: MirrorSessionTest (11 checks passed)`
- Duplicate `.class` check across `main`/`wire`/`android`: ✅ `No duplicate .class entries (70 unique classes)`
- `jar cf mirror-helper/build/mirror-helper-jvm.jar ...`: ✅ Exit code 0
- `d8.bat --min-api 26 --lib android.jar --output mirror-helper/build/mirror-helper.jar mirror-helper/build/mirror-helper-jvm.jar flatbuffers-java.jar`: ✅ Exit code 0
- `jar tf mirror-helper/build/mirror-helper.jar | Select-String "classes\.dex"`: ✅ `classes.dex` present

Note: `WireFramingTest` was not executed because it was not part of `<verify>` and no external cross-language vector argument was supplied.

## Important Android Compatibility & Deferred Notes
- **Android API < 33 Ed25519 provider requirement:** Standard JCA `"Ed25519"` (`KeyFactory`/`Signature`) is built into JDK 15+ and Android API 33+ (Android 13+). Since `mirror-helper` is DEX-targeted at `--min-api 26` (`minSdk = 26`), Phase 3/4 Gradle integration must bundle a JCA Ed25519 provider (e.g., Conscrypt, BouncyCastle, or Tink) for API 26–32 devices. Documented in `PinnedKeyVerifier` Javadoc.
- **Unmodified working tree scope:** `git status --short` showed unrelated pre-existing/parallel modifications under `desktop-app/` (`Cargo.lock`, `Cargo.toml`, `crates/modorid-transport/Cargo.toml`, `crates/modorid-transport/src/error.rs`) and untracked `android-mirroring-blueprint.md`; Plan 2.2 did not touch `desktop-app/`, `protocol-spec/`, `.gsd/STATE.md`, or `.gsd/ROADMAP.md`.
- **Cross-language parity check (deferred to integration):** Confirm `PinnedKeyVerifier.ED25519_SPKI_PREFIX` and `keyIdFingerprint` against Rust `modorid-transport::crypto` in Plan 2.3/integration harness.
