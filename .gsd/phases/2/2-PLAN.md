---
phase: 2
plan: 2
wave: 1
depends_on: []
gap_closure: false
files_modified:
  - mirror-helper/src/main/java/dev/modorid/helper/TransportContracts.java
  - mirror-helper/src/main/java/dev/modorid/helper/PinnedKeyVerifier.java
  - mirror-helper/src/main/java/dev/modorid/helper/EphemeralKeyMaterial.java
  - mirror-helper/src/main/java/dev/modorid/helper/HeartbeatWatchdog.java
  - mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java
  - mirror-helper/src/test/java/dev/modorid/helper/SecurityTransportTest.java
autonomous: true
must_haves:
  truths:
    - "`TransportContracts.java` defines split-lane TLS/QUIC contracts (`SecurityMode`, `SplitLaneTransport`, `VideoDatagramSender`, `ControlInputStream`, `PeerKeyStore`, `KeyPinVerifier`) matching Rust `modorid-transport` and forbidding plaintext non-loopback fallback (`CON-04`)."
    - "`PinnedKeyVerifier.java` extracts raw 32-byte Ed25519 keys from strict RFC 8410 SPKI DER, maintains pinned and revoked peer sets using constant-time `MessageDigest.isEqual`, computes 8-byte SHA-256 `keyIdFingerprint` matching Rust, and verifies real JCA `Ed25519` signatures (`T-02`)."
    - "`EphemeralKeyMaterial.java` overwrites all backing secret byte arrays with `0x00` on `wipe()`/`close()`, is idempotent, and `isWiped()` checks actual bytes are zeroed (`NFR-06`)."
    - "`HeartbeatWatchdog.java` enforces `500 ms` interval, `2000 ms` timeout, `3000 ms` teardown deadline, and strictly monotonic inbound sequence numbers rejecting replays (`T-03`, `T-07`)."
    - "`MirrorSession.java` preserves 100% Phase 1 constructor/test compatibility while integrating optional `HeartbeatWatchdog` (periodic ping, replay rejection, `<= 3 s` timeout teardown) and `EphemeralKeyMaterial.wipe()` inside `finally`/`teardown()`."
    - "All Phase 1 + Phase 2 JVM tests pass with `javac --release 17 -Xlint:all -Werror`, and `d8.bat` rebuilds `mirror-helper/build/mirror-helper.jar` containing `classes.dex`."
  artifacts:
    - "mirror-helper/src/main/java/dev/modorid/helper/TransportContracts.java"
    - "mirror-helper/src/main/java/dev/modorid/helper/PinnedKeyVerifier.java"
    - "mirror-helper/src/main/java/dev/modorid/helper/EphemeralKeyMaterial.java"
    - "mirror-helper/src/main/java/dev/modorid/helper/HeartbeatWatchdog.java"
    - "mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java"
    - "mirror-helper/src/test/java/dev/modorid/helper/SecurityTransportTest.java"
  key_links:
    - "`PinnedKeyVerifier.ED25519_SPKI_PREFIX` and `keyIdFingerprint` match Rust `modorid-transport::crypto` byte-for-byte."
    - "`MirrorSession` invokes `ephemeralKeys.wipe()` on `DisconnectNotice`, `HEARTBEAT_TIMEOUT`, replay (`AUTH_FAILED`), `PROTOCOL_MISMATCH`, and EOF."
---

# Plan 2.2: `mirror-helper/` TLS/QUIC Contracts, Ed25519 Pinning, Key Zeroing & Heartbeat Watchdog

## Objective
Implement the pure-Java security and split-lane transport layer in `mirror-helper/` (`TransportContracts`, `PinnedKeyVerifier`, `EphemeralKeyMaterial`, `HeartbeatWatchdog`), wire optional heartbeat/key-zeroing lifecycle hooks into `MirrorSession` without breaking any Phase 1 contracts, verify everything on the local JVM (including real JCA `Ed25519` verification and real-time `2 s` heartbeat timeout), and rebuild the Android DEX artifact via `d8.bat`.

## Context
Load these files for context:
- `.gsd/SPEC.md` (`CON-03`, `CON-04`)
- `docs/THREAT_MODEL.md` (`T-02`, `T-03`, `T-07`, `§4` key storage & zeroing)
- `protocol-spec/FRAMING.md`
- `mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java`
- `mirror-helper/src/main/java/dev/modorid/helper/SessionState.java`
- `mirror-helper/src/test/java/dev/modorid/helper/MirrorSessionTest.java`

Toolchain notes:
- JDK `26.0.1` (`javac --release 17 -Xlint:all -Werror`), Android SDK `platforms/android-34/android.jar`, `build-tools/36.0.0/d8.bat`.
- Cached `.tools/flatbuffers-java/flatbuffers-java.jar` and `mirror-helper/build/generated/flatbuffers/java` already exist from Phase 1 (regenerate only if absent).
- No Gradle wrapper or external Java QUIC jar exists yet; keep all new classes **pure Java (`java.*` only)** with zero fabricated QUIC wire code and zero committed `.jar` binaries.
- Document honestly in Javadoc that JCA `Ed25519` requires JDK 15+ / Android API 33+ (or a bundled provider such as Conscrypt/BouncyCastle/Tink when Phase 3 provisions Gradle for `minSdk = 26`).
- Do NOT run `git commit` or `git branch`.

## Tasks

<task type="auto">
  <name>Create `TransportContracts`, `PinnedKeyVerifier`, and `EphemeralKeyMaterial` (pure Java)</name>
  <files>
    mirror-helper/src/main/java/dev/modorid/helper/TransportContracts.java
    mirror-helper/src/main/java/dev/modorid/helper/PinnedKeyVerifier.java
    mirror-helper/src/main/java/dev/modorid/helper/EphemeralKeyMaterial.java
  </files>
  <action>
    1. `TransportContracts.java`:
       - `enum SecurityMode { TLS13_PINNED, LOOPBACK_USB_DEV_ONLY }` (explicitly omits plaintext LAN mode; helper method `enforceNoPlaintextFallback(SecurityMode mode, boolean isLoopback)` throwing `SecurityException` if non-loopback uses non-`TLS13_PINNED`!).
       - `interface VideoDatagramSender extends AutoCloseable`: `void sendVideoDatagram(byte[] unprefixedVideoFrame) throws IOException; int maxDatagramSize();`.
       - `interface ControlInputStream extends AutoCloseable`: `WireFraming.Frame readControlOrInput() throws IOException; void writeControl(byte[] payload) throws IOException;`.
       - `interface SplitLaneTransport extends VideoDatagramSender, ControlInputStream`: `SecurityMode securityMode(); void closeWithReason(byte disconnectReason);`.
       - `interface KeyPinVerifier`: `boolean isTrustedEd25519Spki(byte[] spkiDer); boolean isTrustedRawKey(byte[] rawEd25519Pub32); boolean matchesFingerprint(byte[] fingerprint8);`.
       - `interface PeerKeyStore` (`CON-03` abstraction for `AndroidKeyStore` TEE/StrongBox backing in Phase 3/4): `List<byte[]> loadPinnedPeerKeys(); List<byte[]> loadRevokedPeerKeys(); void revokePeerKey(byte[] rawEd25519Pub32);`.
    2. `PinnedKeyVerifier.java` (implements `TransportContracts.KeyPinVerifier`):
       - Exact RFC 8410 Ed25519 SPKI prefix constant (12 bytes): `{0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00}` (`ED25519_PUBLIC_KEY_LEN = 32`, `ED25519_SPKI_LEN = 44`, `FINGERPRINT_LEN = 8`).
       - `extractRawEd25519Key(byte[] spkiDer)` validating exact 44-byte length and exact 12-byte prefix (throwing `IllegalArgumentException` on null/wrong-length/RSA/ECDSA/malformed keys!).
       - `toSpkiDer(byte[] rawEd25519Pub32)` wrapping a raw 32-byte key into canonical 44-byte RFC 8410 SPKI DER.
       - `keyIdFingerprint(byte[] rawEd25519Pub32)` returning first 8 bytes of `MessageDigest.getInstance("SHA-256").digest(raw)`.
       - Maintains defensive copies of `pinnedKeys` and `revokedKeys` (rejects empty pin set on `isTrusted*` and provides `requireNonEmpty()` helper); checks EVERY revoked and pinned key using constant-time `MessageDigest.isEqual` (no early break on secret compare; revoked ALWAYS overrides pinned!).
       - `verifyEd25519Signature(byte[] rawEd25519Pub32, byte[] message, byte[] signature)` using standard JCA `KeyFactory.getInstance("Ed25519")` + `Signature.getInstance("Ed25519")` (fails closed returning `false` on invalid signature/length/key; documents API 33+ / provider note honestly!).
       - `toString()` omits raw key bytes (`T-08`), printing only counts.
    3. `EphemeralKeyMaterial.java` (implements `AutoCloseable`):
       - Wraps `ephemeralSecret` (`byte[]`), `derivedSessionKey` (`byte[]`), and `nonce` (`byte[]`) — defensively cloned on construction so callers cannot retain un-wiped aliases (documenting callers should wipe their own source buffers too!).
       - Accessors return defensive clones while active and throw `IllegalStateException` once wiped.
       - `public synchronized void wipe()` (also invoked by `close()`) idempotently overwrites EVERY byte of `ephemeralSecret`, `derivedSessionKey`, and `nonce` with `(byte) 0` using `Arrays.fill`, sets `volatile boolean wiped = true`.
       - `public synchronized boolean isWiped()` checks `wiped` AND verifies every single byte in all three internal arrays equals `0` (real memory check, not just a flag!).
       - `toString()` prints only `wiped=<bool>` and lengths (zero secret bytes, `T-08`).

    AVOID: Storing `String` secrets, logging raw key bytes, returning mutable backing arrays, or skipping revoked-key checks.
    USE: Constant-time `MessageDigest.isEqual`, strict 44-byte RFC 8410 SPKI validation, and byte-verified `Arrays.fill(..., (byte) 0)` zeroization.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User")
    New-Item -ItemType Directory -Force -Path mirror-helper/build/classes/main | Out-Null
    javac --release 17 -Xlint:all -Werror -cp mirror-helper/build/classes/wire -d mirror-helper/build/classes/main `
      mirror-helper/src/main/java/dev/modorid/helper/TransportContracts.java `
      mirror-helper/src/main/java/dev/modorid/helper/PinnedKeyVerifier.java `
      mirror-helper/src/main/java/dev/modorid/helper/EphemeralKeyMaterial.java
  </verify>
  <done>All 3 pure-Java transport security classes compile with `javac --release 17 -Xlint:all -Werror` with zero warnings.</done>
</task>

<task type="auto">
  <name>Create `HeartbeatWatchdog.java` and wire optional watchdog/key-wipe into `MirrorSession.java`</name>
  <files>
    mirror-helper/src/main/java/dev/modorid/helper/HeartbeatWatchdog.java
    mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java
  </files>
  <action>
    1. Create `HeartbeatWatchdog.java` (pure Java, thread-safe via `synchronized`):
       - Constants matching Rust `modorid-transport::heartbeat`:
         - `HEARTBEAT_INTERVAL_MS = 500L`
         - `HEARTBEAT_TIMEOUT_MS = 2_000L`
         - `TEARDOWN_DEADLINE_MS = 3_000L`
       - Constructor accepting `(long intervalMs, long timeoutMs, long startNowMs)` validating `intervalMs > 0 && timeoutMs > intervalMs`, plus default factory `withDefaultTimers(long startNowMs)`.
       - `nextOutboundSequence()` returning strictly increasing `1, 2, 3, ...`.
       - `recordPeerHeartbeat(long sequence, long nowMs) -> boolean`:
         - Rejects `sequence <= lastPeerSequence` (strictly monotonic anti-replay check, `T-03`!), returning `false` without refreshing the timeout deadline!
         - Rejects backward/negative `nowMs` clamping safely (`Math.max(lastPeerSeenMs, nowMs)`).
         - Otherwise updates `lastPeerSequence` and `lastPeerSeenMs`, returning `true`.
       - `shouldSendHeartbeat(long nowMs) -> boolean` (returns `true` if `nowMs - lastSentMs >= intervalMs` and records `lastSentMs` on `markHeartbeatSent(long nowMs)`).
       - `isTimedOut(long nowMs) -> boolean` (`(nowMs - lastPeerSeenMs) >= timeoutMs`).
       - `elapsedSinceLastPeerMs(long nowMs) -> long`.
       - Helper `monotonicNowMs()` returning `System.nanoTime() / 1_000_000L` (never `System.currentTimeMillis()`, immune to wall-clock jumps!).
    2. Update `MirrorSession.java` cleanly (preserving BOTH existing 5-arg and 10-arg constructors 100% untouched for Phase 1 `MirrorSessionTest` compatibility!):
       - Add an overloaded 12-arg constructor accepting optional `HeartbeatWatchdog heartbeatWatchdog` and optional `EphemeralKeyMaterial ephemeralKeyMaterial` (nullable; when null, Phase 1 behavior stays identical!).
       - When `heartbeatWatchdog != null`:
         - Start a lightweight daemon thread (`modorid-heartbeat`) after `markStreaming()` polling every `100 ms`:
           - Sends `ProtocolCodec.encodeHeartbeat(seq, System.nanoTime() / 1_000L, 255, false, ScreenState.UNKNOWN)` every `500 ms` via `writeFrameLocked`.
           - If `heartbeatWatchdog.isTimedOut(nowMs)` fires: invokes `requestStop("HEARTBEAT_TIMEOUT", (byte) DisconnectReason.HEARTBEAT_TIMEOUT)` immediately (wiping keys and closing `inputStream` so blocked `readFrame` exits within `<= 3 s`!).
         - On inbound `HEARTBEAT` in `handleControlMessage`:
           - Call `heartbeatWatchdog.recordPeerHeartbeat(msg.heartbeat().sequence(), HeartbeatWatchdog.monotonicNowMs())`.
           - If `false` (replay / non-increasing sequence, `T-03`), call `state.beginStop("HEARTBEAT_REPLAY")` and return `(byte) DisconnectReason.AUTH_FAILED`!
       - In `teardown(byte disconnectReason)`:
         - Interrupt/stop the heartbeat daemon thread cleanly.
         - Idempotently call `ephemeralKeyMaterial.wipe()` (via `AtomicBoolean keysWiped` guard) if non-null!
         - Expose `public boolean isEphemeralKeysWiped()` (returns `true` if non-null and `ephemeralKeyMaterial.isWiped()`, or `true` when null was provided? Better: return `ephemeralKeyMaterial != null && ephemeralKeyMaterial.isWiped()` with Javadoc so callers never confuse "absent" with "wiped"!).

    AVOID: Breaking existing 5-arg or 10-arg `MirrorSession` constructors or using `System.currentTimeMillis()` for timeout math.
    USE: `System.nanoTime()` monotonic clock, daemon heartbeat thread stopped inside `teardown()`, and `ephemeralKeyMaterial.wipe()` guaranteed on every exit path.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User")
    $androidJar = "C:\Users\Acer\AppData\Local\Android\Sdk\platforms\android-34\android.jar"
    $fbJar = ".tools/flatbuffers-java/flatbuffers-java.jar"
    javac --release 17 -Xlint:all -Werror -cp mirror-helper/build/classes/wire -d mirror-helper/build/classes/main `
      mirror-helper/src/main/java/dev/modorid/helper/HeartbeatWatchdog.java
    if ($LASTEXITCODE -ne 0) { throw "HeartbeatWatchdog compile failed" }
    javac --release 17 -Xlint:all -Werror -cp "$androidJar;$fbJar;mirror-helper/build/classes/main;mirror-helper/build/classes/wire;mirror-helper/build/classes/android" -d mirror-helper/build/classes/android `
      mirror-helper/src/main/java/dev/modorid/helper/MirrorSession.java
  </verify>
  <done>`HeartbeatWatchdog.java` and updated `MirrorSession.java` compile cleanly with `javac --release 17 -Xlint:all -Werror`.</done>
</task>

<task type="auto">
  <name>Run `SecurityTransportTest` + Phase 1 JVM regressions + `d8.bat` DEX rebuild</name>
  <files>
    mirror-helper/src/test/java/dev/modorid/helper/SecurityTransportTest.java
  </files>
  <action>
    Write `SecurityTransportTest.java` (zero-dependency JVM test runner matching Phase 1 style) verifying:
    1. `TransportContracts.enforceNoPlaintextFallback`: allows `TLS13_PINNED` everywhere and `LOOPBACK_USB_DEV_ONLY` on loopback, throws `SecurityException` on non-loopback `LOOPBACK_USB_DEV_ONLY`.
    2. `PinnedKeyVerifier`:
       - Generates two real JCA `Ed25519` keypairs (`trusted`, `attacker`).
       - Round-trips `toSpkiDer` <-> `extractRawEd25519Key`.
       - Accepts `trusted` SPKI and valid `Ed25519` signature; rejects `attacker` SPKI; rejects tampered message/signature; rejects revoked key even when present in `pinned`; rejects truncated/wrong-prefix/RSA-like SPKI; rejects empty pin set.
       - Verifies `keyIdFingerprint` equals first 8 bytes of `SHA-256(raw32)` and `toString()` contains no hex key material.
    3. `EphemeralKeyMaterial`: active reads return cloned bytes; `wipe()` zeros every byte in place (`isWiped() == true`); post-wipe getter throws `IllegalStateException`; second `wipe()` is idempotent; `toString()` leaks zero secret bytes.
    4. `HeartbeatWatchdog`: deterministic clock checks (`1999 ms` alive, `2000 ms` timed out), `500 ms` send interval, monotonic sequence accepts `1 -> 2 -> 5` and rejects replay `5`, `4`, `0` without refreshing timeout deadline.
    5. `MirrorSession` integration over loopback `ServerSocket`/`Socket`:
       - **Replay rejection:** peer sends `Heartbeat(seq=5)` then `Heartbeat(seq=5)` -> session emits `DisconnectNotice(AUTH_FAILED)`, transitions to `STOPPED` (`HEARTBEAT_REPLAY`), and `session.isEphemeralKeysWiped() == true`!
       - **Real-time heartbeat timeout (`<= 3 s`):** peer reads `Handshake` + initial `Heartbeat` then stays completely silent (simulated cable pull!) -> measure wall-clock time via `System.nanoTime()` until `sessionDone` completes; assert `elapsedMs >= 1900 && elapsedMs <= 3000`, `stopReason == "HEARTBEAT_TIMEOUT"`, `session.isEphemeralKeysWiped() == true`, and `videoSource.closeCount == 1`!
    6. Re-run Phase 1 regressions (`CoreLogicTest`, `WireFramingTest` if cached vector/temp created, `MirrorSessionTest`) and rebuild `mirror-helper/build/mirror-helper.jar` via `jar cf` + `d8.bat --min-api 26` verifying `classes.dex` exists!
       - Watch classpath order: make sure stale `MirrorSession.class` isn't left in multiple class output dirs (verify `mirror-helper/build/classes/android` holds the updated `MirrorSession.class` and jar excludes duplicates).
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User")
    $androidJar = "C:\Users\Acer\AppData\Local\Android\Sdk\platforms\android-34\android.jar"
    $fbJar = ".tools/flatbuffers-java/flatbuffers-java.jar"
    $d8 = "C:\Users\Acer\AppData\Local\Android\Sdk\build-tools\36.0.0\d8.bat"
    $cp = "$androidJar;$fbJar;mirror-helper/build/classes/main;mirror-helper/build/classes/wire;mirror-helper/build/classes/android"
    javac --release 17 -Xlint:all -Werror -cp $cp -d mirror-helper/build/classes/test `
      mirror-helper/src/test/java/dev/modorid/helper/SecurityTransportTest.java
    java -cp "$cp;mirror-helper/build/classes/test" dev.modorid.helper.SecurityTransportTest
    if ($LASTEXITCODE -ne 0) { throw "SecurityTransportTest failed" }
    java -cp "$cp;mirror-helper/build/classes/test" dev.modorid.helper.CoreLogicTest
    if ($LASTEXITCODE -ne 0) { throw "CoreLogicTest failed" }
    java -cp "$cp;mirror-helper/build/classes/test" dev.modorid.helper.MirrorSessionTest
    if ($LASTEXITCODE -ne 0) { throw "MirrorSessionTest failed" }
    jar cf mirror-helper/build/mirror-helper-jvm.jar -C mirror-helper/build/classes/main . -C mirror-helper/build/classes/wire . -C mirror-helper/build/classes/android .
    if ($LASTEXITCODE -ne 0) { throw "jar packaging failed" }
    & $d8 --min-api 26 --lib $androidJar --output mirror-helper/build/mirror-helper.jar mirror-helper/build/mirror-helper-jvm.jar $fbJar
    if ($LASTEXITCODE -ne 0) { throw "d8 failed" }
    jar tf mirror-helper/build/mirror-helper.jar | Select-String "classes\.dex"
  </verify>
  <done>`SecurityTransportTest`, `CoreLogicTest`, and `MirrorSessionTest` all pass (including real-time `<= 3 s` heartbeat timeout + key zeroing and replay rejection), and `d8.bat` outputs `mirror-helper/build/mirror-helper.jar` containing `classes.dex`.</done>
</task>

## Must-Haves
- [ ] `TransportContracts`, `PinnedKeyVerifier`, `EphemeralKeyMaterial`, and `HeartbeatWatchdog` compile with `javac --release 17 -Xlint:all -Werror`.
- [ ] Real JCA `Ed25519` pinning rejects untrusted, revoked, and malformed SPKI DER keys and verifies signatures.
- [ ] `MirrorSession` wipes ephemeral key material on `DisconnectNotice`, replay, timeout, and EOF while preserving Phase 1 compatibility.
- [ ] Real-time JVM cable-pull test completes disconnect + key wipe in `<= 3000 ms`.
- [ ] `mirror-helper/build/mirror-helper.jar` rebuilds cleanly with `classes.dex`.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Zero `.jar` or `.bin` files committed to Git; note honestly in summary that Android API < 33 needs a JCA Ed25519 provider in Phase 3/4
