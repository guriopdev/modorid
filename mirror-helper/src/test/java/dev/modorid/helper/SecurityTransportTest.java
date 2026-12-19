package dev.modorid.helper;

import Modorid.Protocol.DisconnectReason;
import Modorid.Protocol.ScreenState;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Zero-dependency JVM test runner covering Phase 2 security transport primitives:
 * {@link TransportContracts}, {@link PinnedKeyVerifier} (real JCA Ed25519),
 * {@link EphemeralKeyMaterial}, {@link HeartbeatWatchdog}, and {@link MirrorSession} replay
 * rejection + real-time {@code <= 3 s} heartbeat timeout + key zeroization.
 */
public final class SecurityTransportTest {
    private static int checksPassed = 0;

    private SecurityTransportTest() {
    }

    public static void main(String[] args) throws Exception {
        testNoPlaintextFallbackEnforcement();
        testPinnedKeyVerifierWithRealEd25519();
        testEphemeralKeyMaterialZeroization();
        testHeartbeatWatchdogDeterministic();
        testMirrorSessionReplayRejectionAndKeyWipe();
        long timeoutElapsedMs = testMirrorSessionHeartbeatTimeoutAndKeyWipe();
        testMirrorSessionKeyWipeOnDisconnectMismatchAndEof();
        testMirrorSessionNullKeyMaterialReportsFalse();
        System.out.println(
                "PASS: SecurityTransportTest (" + checksPassed
                        + " checks passed; heartbeat timeout teardown="
                        + timeoutElapsedMs + " ms)");
    }

    private static void testNoPlaintextFallbackEnforcement() {
        TransportContracts.enforceNoPlaintextFallback(
                TransportContracts.SecurityMode.TLS13_PINNED, true);
        TransportContracts.enforceNoPlaintextFallback(
                TransportContracts.SecurityMode.TLS13_PINNED, false);
        TransportContracts.enforceNoPlaintextFallback(
                TransportContracts.SecurityMode.LOOPBACK_USB_DEV_ONLY, true);

        expectThrows(
                SecurityException.class,
                () -> TransportContracts.enforceNoPlaintextFallback(
                        TransportContracts.SecurityMode.LOOPBACK_USB_DEV_ONLY, false),
                "non-loopback LOOPBACK_USB_DEV_ONLY rejected");
        expectThrows(
                NullPointerException.class,
                () -> TransportContracts.enforceNoPlaintextFallback(null, true),
                "null security mode rejected");
        passed();
    }

    private static void testPinnedKeyVerifierWithRealEd25519() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Ed25519");
        KeyPair trustedPair = kpg.generateKeyPair();
        KeyPair attackerPair = kpg.generateKeyPair();

        byte[] trustedSpki = trustedPair.getPublic().getEncoded();
        byte[] attackerSpki = attackerPair.getPublic().getEncoded();
        assertEq(PinnedKeyVerifier.ED25519_SPKI_LEN, trustedSpki.length, "JDK Ed25519 SPKI length");
        assertEq(PinnedKeyVerifier.ED25519_SPKI_LEN, attackerSpki.length, "attacker SPKI length");

        byte[] trustedRaw = PinnedKeyVerifier.extractRawEd25519Key(trustedSpki);
        byte[] attackerRaw = PinnedKeyVerifier.extractRawEd25519Key(attackerSpki);
        assertTrue(
                Arrays.equals(trustedSpki, PinnedKeyVerifier.toSpkiDer(trustedRaw)),
                "toSpkiDer round-trips RFC 8410 DER");

        // SHA-256 truncated 8-byte fingerprint parity check.
        byte[] fullHash = MessageDigest.getInstance("SHA-256").digest(trustedRaw);
        byte[] expectedFp = Arrays.copyOf(fullHash, PinnedKeyVerifier.FINGERPRINT_LEN);
        byte[] actualFp = PinnedKeyVerifier.keyIdFingerprint(trustedRaw);
        assertTrue(Arrays.equals(expectedFp, actualFp), "fingerprint matches SHA-256[0..8]");

        // Signature verification (valid, tampered message, tampered signature, wrong key).
        byte[] msg = "modorid-phase2-ed25519-test".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(trustedPair.getPrivate());
        signer.update(msg);
        byte[] sig = signer.sign();
        assertTrue(
                PinnedKeyVerifier.verifyEd25519Signature(trustedRaw, msg, sig),
                "valid Ed25519 signature accepted");

        byte[] tamperedMsg = msg.clone();
        tamperedMsg[0] ^= 0x01;
        assertTrue(
                !PinnedKeyVerifier.verifyEd25519Signature(trustedRaw, tamperedMsg, sig),
                "tampered message rejected");

        byte[] tamperedSig = sig.clone();
        tamperedSig[0] ^= (byte) 0x80;
        assertTrue(
                !PinnedKeyVerifier.verifyEd25519Signature(trustedRaw, msg, tamperedSig),
                "tampered signature rejected");
        assertTrue(
                !PinnedKeyVerifier.verifyEd25519Signature(attackerRaw, msg, sig),
                "attacker key fails signature check");
        assertTrue(
                !PinnedKeyVerifier.verifyEd25519Signature(trustedRaw, msg, new byte[63]),
                "short signature rejected");
        passed();

        // Pin matching, revocation precedence, malformed SPKI, empty pins, and redacted toString.
        PinnedKeyVerifier verifier = new PinnedKeyVerifier(List.of(trustedRaw));
        verifier.requireNonEmpty();
        assertTrue(verifier.isTrustedEd25519Spki(trustedSpki), "trusted SPKI accepted");
        assertTrue(verifier.isTrustedRawKey(trustedRaw), "trusted raw key accepted");
        assertTrue(verifier.matchesFingerprint(expectedFp), "trusted fingerprint accepted");
        assertTrue(!verifier.isTrustedEd25519Spki(attackerSpki), "attacker SPKI rejected");
        assertTrue(!verifier.isTrustedRawKey(attackerRaw), "attacker raw key rejected");
        assertTrue(
                !verifier.matchesFingerprint(PinnedKeyVerifier.keyIdFingerprint(attackerRaw)),
                "attacker fingerprint rejected");

        String desc = verifier.toString();
        String keyHex = toHexLower(trustedRaw);
        String keyPrefixHex = keyHex.substring(0, 8);
        assertTrue(
                !desc.toLowerCase(java.util.Locale.ROOT).contains(keyPrefixHex)
                        && !desc.toLowerCase(java.util.Locale.ROOT).contains(keyHex),
                "toString omits key material");

        // Revoked ALWAYS overrides pinned.
        PinnedKeyVerifier revokedVerifier =
                new PinnedKeyVerifier(List.of(trustedRaw), List.of(trustedRaw));
        assertTrue(!revokedVerifier.isTrustedRawKey(trustedRaw), "revoked raw overrides pinned");
        assertTrue(!revokedVerifier.isTrustedEd25519Spki(trustedSpki), "revoked SPKI rejected");
        assertTrue(
                !revokedVerifier.matchesFingerprint(expectedFp),
                "revoked fingerprint overrides pinned");

        // PeerKeyStore factory check.
        TransportContracts.PeerKeyStore fakeStore = new TransportContracts.PeerKeyStore() {
            @Override
            public List<byte[]> loadPinnedPeerKeys() {
                return List.of(trustedRaw.clone());
            }

            @Override
            public List<byte[]> loadRevokedPeerKeys() {
                return Collections.emptyList();
            }

            @Override
            public void revokePeerKey(byte[] rawEd25519Pub32) {
                throw new UnsupportedOperationException("unused in test");
            }
        };
        assertTrue(
                PinnedKeyVerifier.fromPeerKeyStore(fakeStore).isTrustedRawKey(trustedRaw),
                "fromPeerKeyStore loads pins");

        // Malformed SPKI DER (null, truncated, oversized, wrong prefix / RSA-like / ECDSA-like).
        byte[] rsaLike = trustedSpki.clone();
        rsaLike[6] = 0x2A; // Not Ed25519 OID 1.3.101.112
        rsaLike[7] = (byte) 0x86;
        byte[] ecdsaLike = trustedSpki.clone();
        ecdsaLike[8] = 0x71; // 1.3.101.113 (Ed448 / non-Ed25519)
        byte[] truncated = Arrays.copyOf(trustedSpki, 43);
        byte[] oversized = Arrays.copyOf(trustedSpki, 45);
        for (byte[] bad : List.of(rsaLike, ecdsaLike, truncated, oversized)) {
            expectThrows(
                    IllegalArgumentException.class,
                    () -> PinnedKeyVerifier.extractRawEd25519Key(bad),
                    "malformed SPKI rejected");
            assertTrue(!verifier.isTrustedEd25519Spki(bad), "malformed SPKI untrusted");
        }
        expectThrows(
                IllegalArgumentException.class,
                () -> PinnedKeyVerifier.extractRawEd25519Key(null),
                "null SPKI rejected");
        assertTrue(!verifier.isTrustedEd25519Spki(null), "null SPKI untrusted");

        // Empty pin set fails closed.
        PinnedKeyVerifier empty = new PinnedKeyVerifier(Collections.emptyList());
        assertTrue(!empty.isTrustedRawKey(trustedRaw), "empty pins reject raw");
        assertTrue(!empty.isTrustedEd25519Spki(trustedSpki), "empty pins reject SPKI");
        assertTrue(!empty.matchesFingerprint(expectedFp), "empty pins reject fp");
        expectThrows(
                IllegalStateException.class,
                empty::requireNonEmpty,
                "requireNonEmpty rejects empty pin set");
        passed();
    }

    private static void testEphemeralKeyMaterialZeroization() {
        byte[] secret = filled(32, (byte) 0xA5);
        byte[] sessionKey = filled(32, (byte) 0x5C);
        byte[] nonce = filled(16, (byte) 0x3F);

        EphemeralKeyMaterial mat = new EphemeralKeyMaterial(secret, sessionKey, nonce);
        // Mutating caller inputs must not affect internal copy.
        secret[0] = 0x00;
        sessionKey[0] = 0x00;
        nonce[0] = 0x00;

        byte[] readSecret = mat.ephemeralSecret();
        assertEq((byte) 0xA5, readSecret[0], "constructor cloned secret");
        readSecret[0] = 0x77;
        assertEq((byte) 0xA5, mat.ephemeralSecret()[0], "getter cloned secret");
        assertEq((byte) 0x5C, mat.derivedSessionKey()[0], "constructor cloned session key");
        assertEq((byte) 0x3F, mat.nonce()[0], "constructor cloned nonce");
        assertTrue(!mat.isWiped(), "not wiped initially");

        String text = mat.toString();
        assertTrue(text.contains("wiped=false"), "toString includes wiped state");
        assertTrue(!text.contains("a5a5") && !text.contains("5c5c"), "toString leaks zero bytes");

        mat.wipe();
        assertTrue(mat.isWiped(), "isWiped true after wipe");
        assertTrue(mat.toString().contains("wiped=true"), "toString reflects wiped=true");
        expectThrows(IllegalStateException.class, mat::ephemeralSecret, "secret wiped");
        expectThrows(IllegalStateException.class, mat::derivedSessionKey, "sessionKey wiped");
        expectThrows(IllegalStateException.class, mat::nonce, "nonce wiped");

        // Idempotent second wipe and close().
        mat.wipe();
        mat.close();
        assertTrue(mat.isWiped(), "wipe/close idempotent");

        expectThrows(
                IllegalArgumentException.class,
                () -> new EphemeralKeyMaterial(new byte[0], filled(4, (byte) 1), filled(4, (byte) 2)),
                "empty secret rejected");
        passed();
    }

    private static void testHeartbeatWatchdogDeterministic() {
        expectThrows(
                IllegalArgumentException.class,
                () -> new HeartbeatWatchdog(0L, 2_000L, 0L),
                "zero interval rejected");
        expectThrows(
                IllegalArgumentException.class,
                () -> new HeartbeatWatchdog(500L, 500L, 0L),
                "timeout <= interval rejected");

        HeartbeatWatchdog wd = HeartbeatWatchdog.withDefaultTimers(10_000L);
        assertEq(500L, wd.intervalMs(), "default interval 500ms");
        assertEq(2_000L, wd.timeoutMs(), "default timeout 2000ms");
        assertEq(3_000L, HeartbeatWatchdog.TEARDOWN_DEADLINE_MS, "teardown deadline 3000ms");

        assertEq(1L, wd.nextOutboundSequence(), "seq 1");
        assertEq(2L, wd.nextOutboundSequence(), "seq 2");
        assertEq(3L, wd.nextOutboundSequence(), "seq 3");

        assertTrue(!wd.shouldSendHeartbeat(10_499L), "499ms not due");
        assertTrue(wd.shouldSendHeartbeat(10_500L), "500ms due");
        wd.markHeartbeatSent(10_500L);
        assertTrue(!wd.shouldSendHeartbeat(10_999L), "next interval 499ms not due");
        assertTrue(wd.shouldSendHeartbeat(11_000L), "next interval 500ms due");

        assertTrue(!wd.isTimedOut(11_999L), "1999ms alive");
        assertTrue(wd.isTimedOut(12_000L), "2000ms timed out");
        assertEq(1_999L, wd.elapsedSinceLastPeerMs(11_999L), "elapsed 1999ms");

        // Monotonic sequence acceptance and replay rejection without refreshing deadline.
        assertTrue(wd.recordPeerHeartbeat(1L, 10_500L), "seq 1 accepted");
        assertTrue(wd.recordPeerHeartbeat(2L, 11_000L), "seq 2 accepted");
        assertTrue(wd.recordPeerHeartbeat(5L, 11_500L), "seq 5 accepted");

        assertTrue(!wd.recordPeerHeartbeat(5L, 12_900L), "replay seq 5 rejected");
        assertTrue(!wd.recordPeerHeartbeat(4L, 12_900L), "decreasing seq 4 rejected");
        assertTrue(!wd.recordPeerHeartbeat(0L, 12_900L), "zero seq 0 rejected");
        assertTrue(!wd.recordPeerHeartbeat(-1L, 12_900L), "negative seq rejected");

        // Timeout remains anchored to seq=5 at 11_500L (NOT 12_900L).
        assertTrue(!wd.isTimedOut(13_499L), "still alive at 13499ms");
        assertTrue(wd.isTimedOut(13_500L), "timed out at 13500ms despite rejected replays");

        // Backward timestamp is clamped safely.
        assertTrue(wd.recordPeerHeartbeat(6L, 10_000L), "seq 6 accepted");
        assertEq(0L, wd.elapsedSinceLastPeerMs(11_400L), "backward query clamped to 0");
        assertTrue(!wd.isTimedOut(13_499L), "backward timestamp did not corrupt anchor");
        passed();
    }

    private static void testMirrorSessionReplayRejectionAndKeyWipe() throws Exception {
        EncoderConfig config = new EncoderConfig(640, 360, 30, 2_000_000, 1, 0, true, true);
        FakeVideoSource videoSource = new FakeVideoSource();
        EphemeralKeyMaterial keys = new EphemeralKeyMaterial(
                filled(32, (byte) 0x11), filled(32, (byte) 0x22), filled(16, (byte) 0x33));

        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            int port = server.getLocalPort();
            AtomicReference<MirrorSession> sessionRef = new AtomicReference<>();
            AtomicReference<Throwable> sessionError = new AtomicReference<>();
            CountDownLatch done = new CountDownLatch(1);

            Thread serverThread = new Thread(() -> {
                try (Socket accepted = server.accept()) {
                    accepted.setTcpNoDelay(true);
                    HeartbeatWatchdog wd =
                            HeartbeatWatchdog.withDefaultTimers(HeartbeatWatchdog.monotonicNowMs());
                    MirrorSession session = createSessionWithSecurity(accepted, config, videoSource, wd, keys);
                    sessionRef.set(session);
                    session.run();
                } catch (Throwable t) {
                    sessionError.set(t);
                } finally {
                    done.countDown();
                }
            }, "test-replay-session");
            serverThread.setDaemon(true);
            serverThread.start();

            try (Socket client = new Socket("127.0.0.1", port)) {
                client.setSoTimeout(5_000);
                client.setTcpNoDelay(true);

                // Read Handshake + initial Heartbeat.
                ProtocolCodec.DecodedControl hs = readControl(client);
                assertEq(ProtocolCodec.ControlKind.HANDSHAKE, hs.kind(), "replay test handshake");
                ProtocolCodec.DecodedControl initHb = readControl(client);
                assertEq(ProtocolCodec.ControlKind.HEARTBEAT, initHb.kind(), "replay test init hb");
                assertEq(1L, initHb.heartbeat().sequence(), "initial outbound heartbeat seq=1");

                byte[] hb5 = ProtocolCodec.encodeHeartbeat(5L, 100L, 80, true, ScreenState.ON);
                WireFraming.writeFrame(client.getOutputStream(), WireFraming.CHANNEL_CONTROL, hb5);
                WireFraming.writeFrame(client.getOutputStream(), WireFraming.CHANNEL_CONTROL, hb5);

                ProtocolCodec.DecodedControl disconnect = awaitDisconnectNotice(client);
                assertEq(
                        DisconnectReason.AUTH_FAILED,
                        disconnect.disconnectReason(),
                        "replay triggers AUTH_FAILED");
            }

            assertTrue(done.await(5, TimeUnit.SECONDS), "replay session terminated");
            assertTrue(sessionError.get() == null, "replay session clean: " + sessionError.get());
            MirrorSession session = sessionRef.get();
            assertEq(SessionState.Phase.STOPPED, session.phase(), "replay session stopped");
            assertEq("HEARTBEAT_REPLAY", session.stopReason(), "replay stopReason");
            assertTrue(session.isEphemeralKeysWiped(), "session reports keys wiped");
            assertTrue(keys.isWiped(), "key bytes zeroed on replay");
            assertEq(1, videoSource.closeCount.get(), "videoSource closed once on replay");
            passed();
        }
    }

    private static long testMirrorSessionHeartbeatTimeoutAndKeyWipe() throws Exception {
        EncoderConfig config = new EncoderConfig(640, 360, 30, 2_000_000, 1, 0, true, true);
        FakeVideoSource videoSource = new FakeVideoSource();
        EphemeralKeyMaterial keys = new EphemeralKeyMaterial(
                filled(32, (byte) 0x44), filled(32, (byte) 0x55), filled(16, (byte) 0x66));

        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            int port = server.getLocalPort();
            AtomicReference<MirrorSession> sessionRef = new AtomicReference<>();
            AtomicReference<Throwable> sessionError = new AtomicReference<>();
            AtomicReference<Long> startNsRef = new AtomicReference<>(0L);
            CountDownLatch done = new CountDownLatch(1);

            Thread serverThread = new Thread(() -> {
                try (Socket accepted = server.accept()) {
                    accepted.setTcpNoDelay(true);
                    long startNs = System.nanoTime();
                    startNsRef.set(startNs);
                    HeartbeatWatchdog wd = HeartbeatWatchdog.withDefaultTimers(startNs / 1_000_000L);
                    MirrorSession session = createSessionWithSecurity(accepted, config, videoSource, wd, keys);
                    sessionRef.set(session);
                    session.run();
                } catch (Throwable t) {
                    sessionError.set(t);
                } finally {
                    done.countDown();
                }
            }, "test-timeout-session");
            serverThread.setDaemon(true);
            serverThread.start();

            try (Socket client = new Socket("127.0.0.1", port)) {
                client.setSoTimeout(5_000);
                client.setTcpNoDelay(true);

                // Read Handshake + initial Heartbeat, then stay completely silent (cable pull).
                ProtocolCodec.DecodedControl hs = readControl(client);
                assertEq(ProtocolCodec.ControlKind.HANDSHAKE, hs.kind(), "timeout test handshake");
                ProtocolCodec.DecodedControl initHb = readControl(client);
                assertEq(ProtocolCodec.ControlKind.HEARTBEAT, initHb.kind(), "timeout test init hb");

                assertTrue(done.await(4, TimeUnit.SECONDS), "timeout session exited within 4s");
                long elapsedMs = (System.nanoTime() - startNsRef.get()) / 1_000_000L;

                assertTrue(sessionError.get() == null, "timeout session clean: " + sessionError.get());
                assertTrue(
                        elapsedMs >= 1_900L && elapsedMs <= 3_000L,
                        "expected timeout teardown in [1900, 3000] ms, got " + elapsedMs + " ms");

                MirrorSession session = sessionRef.get();
                assertEq(SessionState.Phase.STOPPED, session.phase(), "timeout session stopped");
                assertEq("HEARTBEAT_TIMEOUT", session.stopReason(), "timeout stopReason");
                assertTrue(session.isEphemeralKeysWiped(), "session reports keys wiped on timeout");
                assertTrue(keys.isWiped(), "key bytes zeroed on timeout");
                assertEq(1, videoSource.closeCount.get(), "videoSource closed once on timeout");
                passed();
                return elapsedMs;
            }
        }
    }

    private static void testMirrorSessionKeyWipeOnDisconnectMismatchAndEof() throws Exception {
        // 1. DisconnectNotice
        runTeardownTrigger("disconnect", client -> {
            byte[] disc = ProtocolCodec.encodeDisconnectNotice((byte) DisconnectReason.USER_CLOSED);
            WireFraming.writeFrame(client.getOutputStream(), WireFraming.CHANNEL_CONTROL, disc);
        }, "PEER_DISCONNECT_USER_CLOSED");

        // 2. PROTOCOL_MISMATCH
        runTeardownTrigger("mismatch", client -> {
            byte[] badHs = ProtocolCodec.encodeHandshake(
                    99, new byte[] {1, 2}, new byte[] {3, 4}, null, null, null);
            WireFraming.writeFrame(client.getOutputStream(), WireFraming.CHANNEL_CONTROL, badHs);
        }, "PROTOCOL_MISMATCH");

        // 3. EOF
        runTeardownTrigger("eof", Socket::shutdownOutput, "EOF");
        passed();
    }

    private static void runTeardownTrigger(
            String label, ClientTrigger trigger, String expectedStopReason) throws Exception {
        EncoderConfig config = new EncoderConfig(640, 360, 30, 2_000_000, 1, 0, true, true);
        FakeVideoSource videoSource = new FakeVideoSource();
        EphemeralKeyMaterial keys = new EphemeralKeyMaterial(
                filled(32, (byte) 0x77), filled(32, (byte) 0x88), filled(16, (byte) 0x99));

        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            int port = server.getLocalPort();
            AtomicReference<MirrorSession> sessionRef = new AtomicReference<>();
            AtomicReference<Throwable> sessionError = new AtomicReference<>();
            CountDownLatch done = new CountDownLatch(1);

            Thread serverThread = new Thread(() -> {
                try (Socket accepted = server.accept()) {
                    accepted.setTcpNoDelay(true);
                    MirrorSession session =
                            createSessionWithSecurity(accepted, config, videoSource, null, keys);
                    sessionRef.set(session);
                    session.run();
                } catch (Throwable t) {
                    sessionError.set(t);
                } finally {
                    done.countDown();
                }
            }, "test-wipe-" + label);
            serverThread.setDaemon(true);
            serverThread.start();

            try (Socket client = new Socket("127.0.0.1", port)) {
                client.setSoTimeout(5_000);
                assertEq(ProtocolCodec.ControlKind.HANDSHAKE, readControl(client).kind(), label + " hs");
                trigger.run(client);
                assertTrue(done.await(5, TimeUnit.SECONDS), label + " session exited");
            }

            assertTrue(sessionError.get() == null, label + " error: " + sessionError.get());
            MirrorSession session = sessionRef.get();
            assertEq(expectedStopReason, session.stopReason(), label + " stopReason");
            assertTrue(session.isEphemeralKeysWiped(), label + " session keys wiped");
            assertTrue(keys.isWiped(), label + " key bytes zeroed");
            assertEq(1, videoSource.closeCount.get(), label + " videoSource closed once");
        }
    }

    private static void testMirrorSessionNullKeyMaterialReportsFalse() throws Exception {
        EncoderConfig config = new EncoderConfig(640, 360, 30, 2_000_000, 1, 0, true, true);
        FakeVideoSource videoSource = new FakeVideoSource();

        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            int port = server.getLocalPort();
            AtomicReference<MirrorSession> sessionRef = new AtomicReference<>();
            CountDownLatch done = new CountDownLatch(1);

            Thread t = new Thread(() -> {
                try (Socket accepted = server.accept()) {
                    MirrorSession session = new MirrorSession(
                            accepted.getInputStream(),
                            accepted.getOutputStream(),
                            config,
                            videoSource,
                            input -> {});
                    sessionRef.set(session);
                    session.run();
                } catch (IOException ignored) {
                } finally {
                    done.countDown();
                }
            }, "test-5arg-compat");
            t.setDaemon(true);
            t.start();

            try (Socket client = new Socket("127.0.0.1", port)) {
                client.setSoTimeout(5_000);
                readControl(client);
                client.shutdownOutput();
            }

            assertTrue(done.await(5, TimeUnit.SECONDS), "5-arg session exited");
            assertTrue(
                    !sessionRef.get().isEphemeralKeysWiped(),
                    "isEphemeralKeysWiped false when no key material supplied");
            passed();
        }
    }

    private static MirrorSession createSessionWithSecurity(
            Socket accepted,
            EncoderConfig config,
            FakeVideoSource videoSource,
            HeartbeatWatchdog watchdog,
            EphemeralKeyMaterial keys)
            throws IOException {
        return new MirrorSession(
                accepted.getInputStream(),
                accepted.getOutputStream(),
                config,
                videoSource,
                input -> {},
                new HelperContracts.DisplayController() {},
                filled(8, (byte) 0x01),
                filled(32, (byte) 0x02),
                null,
                filled(16, (byte) 0x03),
                watchdog,
                keys);
    }

    private static ProtocolCodec.DecodedControl readControl(Socket client) throws IOException {
        WireFraming.Frame frame = WireFraming.readFrame(client.getInputStream());
        assertTrue(frame != null, "expected control frame");
        assertEq(WireFraming.CHANNEL_CONTROL, frame.channel(), "expected CHANNEL_CONTROL");
        return ProtocolCodec.decodeControlMessage(frame.payload());
    }

    private static ProtocolCodec.DecodedControl awaitDisconnectNotice(Socket client)
            throws IOException {
        for (int i = 0; i < 16; i++) {
            ProtocolCodec.DecodedControl ctrl = readControl(client);
            if (ctrl.kind() == ProtocolCodec.ControlKind.DISCONNECT_NOTICE) {
                return ctrl;
            }
        }
        throw new AssertionError("did not receive DisconnectNotice");
    }

    private static byte[] filled(int length, byte value) {
        byte[] out = new byte[length];
        Arrays.fill(out, value);
        return out;
    }

    private static String toHexLower(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }

    private static void passed() {
        checksPassed++;
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError("Assertion failed: " + message);
        }
    }

    private static void assertEq(Object expected, Object actual, String message) {
        if (!Objects.equals(expected, actual)) {
            throw new AssertionError(
                    "Assertion failed (" + message + "): expected=" + expected + ", actual=" + actual);
        }
    }

    private static void expectThrows(
            Class<? extends Throwable> expectedType, Runnable action, String message) {
        try {
            action.run();
        } catch (Throwable t) {
            if (expectedType.isInstance(t)) {
                return;
            }
            throw new AssertionError(
                    "Wrong exception (" + message + "): expected=" + expectedType.getSimpleName()
                            + ", actual=" + t.getClass().getSimpleName(),
                    t);
        }
        throw new AssertionError(
                "Expected exception " + expectedType.getSimpleName() + " (" + message + ")");
    }

    @FunctionalInterface
    private interface ClientTrigger {
        void run(Socket client) throws IOException;
    }

    private static final class FakeVideoSource implements HelperContracts.VideoSource {
        final AtomicInteger closeCount = new AtomicInteger(0);

        @Override
        public void start(EncoderConfig config, HelperContracts.PacketSink packetSink) {
        }

        @Override
        public void requestKeyframe() {
        }

        @Override
        public void close() {
            closeCount.incrementAndGet();
        }
    }
}
