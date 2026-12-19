package dev.modorid.app;

import dev.modorid.app.GoogleAuthSession.CredentialKind;
import dev.modorid.app.KeyStoreBackend.InMemoryKeyStoreBackend;
import dev.modorid.app.WifiDirectFallbackPolicy.ChannelPlan;
import dev.modorid.app.WifiDirectFallbackPolicy.EnvironmentSnapshot;
import dev.modorid.app.WifiDirectFallbackPolicy.FallbackReason;
import dev.modorid.app.WifiDirectFallbackPolicy.LaneState;
import dev.modorid.app.WifiDirectFallbackPolicy.SecurityPosture;
import dev.modorid.app.android.CredentialManagerAuthHelper;
import dev.modorid.app.android.DiscoveryCoordinator;
import dev.modorid.app.android.DiscoveryCoordinator.BeaconSink;
import dev.modorid.app.android.DiscoveryCoordinator.CoordinatorState;
import dev.modorid.app.android.DiscoveryCoordinator.TransportBridge;
import dev.modorid.app.android.DiscoveryCoordinator.TransportCallback;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Standalone JVM lifecycle test suite for {@link DiscoveryCoordinator} and token-only auth checks.
 *
 * <p>Runs strictly on desktop JDK without {@code android.jar} on the runtime classpath, proving
 * the coordinator facade contains zero runtime {@code android.*} dependencies.
 */
public final class CoordinatorTest {
    private static int checksPassed = 0;

    private static final long BASE_EPOCH_SECS = 1_766_158_200L; // bucket 5887194 (exact boundary)
    private static final String FAKE_OAUTH_TOKEN = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.fakeToken";
    private static final String TEST_EMAIL = "alice@example.com";
    private static final String TEST_DEVICE_NAME = "Pixel-8-Alice";
    private static final String TEST_MAC = "aa:bb:cc:dd:ee:ff";

    private CoordinatorTest() {
    }

    public static void main(String[] args) {
        testAuthGatingAndSessionExpiry();
        testPasswordCredentialResponseRejected();
        testBleStartAuditAndExactRotationBoundary();
        testChannelMatchedWifiDirectAndRuntimeFallback();
        testImmediateFallbackPoliciesPreserveTls13();
        testPlaintextAndUnpinnedNegotiationRejected();
        testStopAndWipeCleansVolatileStateOnly();
        testSanitizedToStringRedaction();
        System.out.println("COORDINATOR_TEST PASSED checks=" + checksPassed);
    }

    private static void testAuthGatingAndSessionExpiry() {
        AtomicLong clock = new AtomicLong(BASE_EPOCH_SECS);
        InMemoryKeyStoreBackend keyStore = new InMemoryKeyStoreBackend();
        FakeBeaconSink beacon = new FakeBeaconSink();
        FakeTransportBridge transport = new FakeTransportBridge();
        DiscoveryCoordinator coordinator =
                new DiscoveryCoordinator(keyStore, beacon, transport, clock::get);

        assertThrows(IllegalStateException.class, coordinator::startDiscovery,
                "startDiscovery must refuse missing auth session");
        assertTrue(!beacon.isAdvertising(), "beacon must stay stopped without auth");

        assertThrows(IllegalStateException.class, () -> coordinator.attachAuthSession(null),
                "attachAuthSession must refuse null");

        GoogleAuthSession cleared = newSession(BASE_EPOCH_SECS, BASE_EPOCH_SECS + 600L);
        cleared.clear();
        assertThrows(IllegalStateException.class, () -> coordinator.attachAuthSession(cleared),
                "attachAuthSession must refuse cleared session");

        GoogleAuthSession expired = newSession(BASE_EPOCH_SECS - 120L, BASE_EPOCH_SECS);
        assertThrows(IllegalStateException.class, () -> coordinator.attachAuthSession(expired),
                "attachAuthSession must refuse already-expired session");

        GoogleAuthSession shortLived = newSession(BASE_EPOCH_SECS, BASE_EPOCH_SECS + 60L);
        coordinator.attachAuthSession(shortLived);
        clock.set(BASE_EPOCH_SECS + 60L);
        assertThrows(IllegalStateException.class, coordinator::startDiscovery,
                "startDiscovery must refuse session that expired after attachment");
        assertTrue(!beacon.isAdvertising(), "beacon must stay stopped after session expiry");
    }

    private static void testPasswordCredentialResponseRejected() {
        assertThrows(SecurityException.class,
                () -> CredentialManagerAuthHelper.parseCredentialResponse(
                        CredentialManagerAuthHelper.PASSWORD_CREDENTIAL_TYPE,
                        FAKE_OAUTH_TOKEN,
                        BASE_EPOCH_SECS,
                        BASE_EPOCH_SECS + 3600L),
                "TYPE_PASSWORD_CREDENTIAL must be rejected with SecurityException");

        assertThrows(SecurityException.class,
                () -> CredentialManagerAuthHelper.parseCredentialResponse(
                        "custom.vendor.PasswordCredential",
                        FAKE_OAUTH_TOKEN,
                        BASE_EPOCH_SECS,
                        BASE_EPOCH_SECS + 3600L),
                "any password credential type must be rejected");

        assertThrows(SecurityException.class,
                () -> CredentialManagerAuthHelper.parseCredentialResponse(
                        "com.example.UNKNOWN_CREDENTIAL",
                        FAKE_OAUTH_TOKEN,
                        BASE_EPOCH_SECS,
                        BASE_EPOCH_SECS + 3600L),
                "unknown non-OAuth credential type must be rejected");

        GoogleAuthSession accepted = CredentialManagerAuthHelper.parseCredentialResponse(
                CredentialManagerAuthHelper.GOOGLE_ID_TOKEN_OPTION_TYPE,
                FAKE_OAUTH_TOKEN,
                BASE_EPOCH_SECS,
                BASE_EPOCH_SECS + 3600L);
        assertEquals(CredentialKind.OAUTH2_ID_TOKEN, accepted.getKind(),
                "OAuth ID token response must create OAUTH2_ID_TOKEN session");
        assertTrue(!accepted.isCleared(), "accepted OAuth session must be active");
        accepted.clear();
    }

    private static void testBleStartAuditAndExactRotationBoundary() {
        AtomicLong clock = new AtomicLong(BASE_EPOCH_SECS);
        InMemoryKeyStoreBackend keyStore = new InMemoryKeyStoreBackend();
        FakeBeaconSink beacon = new FakeBeaconSink();
        FakeTransportBridge transport = new FakeTransportBridge();
        List<CoordinatorState> observedStates = new ArrayList<>();
        DiscoveryCoordinator coordinator = new DiscoveryCoordinator(
                keyStore, beacon, transport, clock::get, (s, r) -> observedStates.add(s));

        GoogleAuthSession session = newSession(BASE_EPOCH_SECS, BASE_EPOCH_SECS + 3600L);
        coordinator.attachAuthSession(session);
        coordinator.startDiscovery();

        byte[] storedSecret = keyStore.loadBleSecret();
        assertTrue(storedSecret != null && storedSecret.length == KeyStoreBackend.BLE_SECRET_LEN,
                "startDiscovery must provision 32-byte BLE secret in keystore");
        assertEquals(CoordinatorState.DISCOVERING_BLE, coordinator.getState(),
                "state must transition to DISCOVERING_BLE");
        assertTrue(beacon.isAdvertising(), "beacon must be advertising after startDiscovery");
        assertEquals(1, beacon.startCount, "beacon must start exactly once");
        assertEquals(0, beacon.stopCount, "beacon must not stop on initial start");
        assertEquals(BleAdvertisementBuilder.EXPECTED_PAYLOAD_LEN, beacon.lastPayload.length,
                "BLE AD payload must be exactly 29 bytes");

        BleAdvertisementBuilder.auditNoStaticPii(
                beacon.lastPayload, storedSecret, TEST_EMAIL, TEST_DEVICE_NAME, TEST_MAC);
        checksPassed++;

        byte[] parsedToken0 = BleAdvertisementBuilder.parseServiceData(beacon.lastPayload);
        assertTrue(parsedToken0 != null, "AD payload must parse back rotating token");
        assertArrayEquals(beacon.lastToken, parsedToken0, "parsed token must match advertised token");

        RotatingBleToken verifier = new RotatingBleToken(storedSecret);
        assertArrayEquals(verifier.deriveForBucket(5_887_194L), beacon.lastToken,
                "initial beacon token must match bucket 5887194");

        // Advance to t + 299 s: still inside the same 300 s rotation bucket.
        clock.set(BASE_EPOCH_SECS + 299L);
        assertTrue(!coordinator.tickRotation(), "tickRotation must NOT rotate at t + 299 s");
        assertEquals(1, beacon.startCount, "startCount must stay 1 at t + 299 s");
        assertEquals(0, beacon.stopCount, "stopCount must stay 0 at t + 299 s");
        assertArrayEquals(parsedToken0, beacon.lastToken, "token must remain identical at t + 299 s");

        // Advance to exact boundary t + 300 s: bucket increments to 5887195.
        clock.set(BASE_EPOCH_SECS + 300L);
        assertTrue(coordinator.tickRotation(), "tickRotation MUST rotate at exact t + 300 s");
        assertEquals(2, beacon.startCount, "startCount must become 2 after rotation");
        assertEquals(1, beacon.stopCount, "stopCount must become 1 after rotation");
        assertEquals(5_887_195L, coordinator.getCurrentBucket(), "bucket must advance to 5887195");
        assertTrue(!Arrays.equals(parsedToken0, beacon.lastToken),
                "rotated token must differ from prior bucket token");
        assertArrayEquals(verifier.deriveForBucket(5_887_195L), beacon.lastToken,
                "rotated token must match bucket 5887195");
        BleAdvertisementBuilder.auditNoStaticPii(
                beacon.lastPayload, storedSecret, TEST_EMAIL, TEST_DEVICE_NAME, TEST_MAC);
        checksPassed++;

        assertTrue(observedStates.contains(CoordinatorState.AUTH_READY), "saw AUTH_READY");
        assertTrue(observedStates.contains(CoordinatorState.DISCOVERING_BLE), "saw DISCOVERING_BLE");

        verifier.clear();
        Arrays.fill(storedSecret, (byte) 0);
        coordinator.stopAndWipe();
    }

    private static void testChannelMatchedWifiDirectAndRuntimeFallback() {
        AtomicLong clock = new AtomicLong(BASE_EPOCH_SECS);
        InMemoryKeyStoreBackend keyStore = new InMemoryKeyStoreBackend();
        FakeBeaconSink beacon = new FakeBeaconSink();
        FakeTransportBridge transport = new FakeTransportBridge();
        DiscoveryCoordinator coordinator =
                new DiscoveryCoordinator(keyStore, beacon, transport, clock::get);

        coordinator.attachAuthSession(newSession(BASE_EPOCH_SECS, BASE_EPOCH_SECS + 3600L));
        coordinator.startDiscovery();

        EnvironmentSnapshot env5Ghz = new EnvironmentSnapshot(true, true, false, true, 5180, true);
        ChannelPlan plan = coordinator.negotiateTransport(env5Ghz, SecurityPosture.TLS13_PINNED);

        assertTrue(plan.useWifiDirect(), "5 GHz STA+P2P must select Wi-Fi Direct");
        assertEquals(5180, plan.targetFrequencyMhz(), "plan must match STA frequency 5180 MHz");
        assertEquals(5180, transport.lastPlan.targetFrequencyMhz(),
                "bridge must receive STA frequency 5180 MHz");
        assertEquals(1, transport.startP2pCount, "startWifiDirectGroup must be called once");
        assertEquals(CoordinatorState.WIFI_DIRECT_PROBING, coordinator.getState(),
                "coordinator must enter WIFI_DIRECT_PROBING");
        assertEquals(LaneState.PROBING_WIFI_DIRECT, coordinator.getLaneState(),
                "lane state must be PROBING_WIFI_DIRECT");

        transport.lastCallback.onWifiDirectConnected("fe80::1234%wlan0");
        assertEquals(CoordinatorState.WIFI_DIRECT_ACTIVE, coordinator.getState(),
                "valid link-local IPv6 must activate Wi-Fi Direct");
        assertEquals(LaneState.WIFI_DIRECT_ACTIVE, coordinator.getLaneState(),
                "lane state must be WIFI_DIRECT_ACTIVE");

        // Simulate runtime P2P group drop -> clean automatic encrypted LAN fallback.
        transport.lastCallback.onWifiDirectFailed(FallbackReason.P2P_GROUP_FAILED);
        assertEquals(CoordinatorState.LAN_FALLBACK_ACTIVE, coordinator.getState(),
                "runtime P2P failure must fall back to LAN_FALLBACK_ACTIVE");
        assertEquals(LaneState.LAN_FALLBACK_ACTIVE, coordinator.getLaneState(),
                "lane state must be LAN_FALLBACK_ACTIVE");
        assertEquals(FallbackReason.P2P_GROUP_FAILED, coordinator.getFallbackReason(),
                "fallback reason must be P2P_GROUP_FAILED");
        assertEquals(1, transport.stopP2pCount, "failed P2P group must be stopped");
        assertEquals(1, transport.startLanCount, "LAN fallback must be started");
        assertEquals(SecurityPosture.TLS13_PINNED, transport.lastLanPosture,
                "LAN fallback must keep TLS13_PINNED posture");
        assertEquals(SecurityPosture.TLS13_PINNED, coordinator.getSecurityPosture(),
                "coordinator security posture must remain TLS13_PINNED");

        coordinator.stopAndWipe();
    }

    private static void testImmediateFallbackPoliciesPreserveTls13() {
        assertImmediateFallback(
                new EnvironmentSnapshot(true, true, true, true, 5180, true),
                FallbackReason.HOTSPOT_ACTIVE);
        assertImmediateFallback(
                new EnvironmentSnapshot(true, false, false, true, 5180, true),
                FallbackReason.WIFI_DIRECT_DISABLED);
        assertImmediateFallback(
                new EnvironmentSnapshot(false, false, false, false, 0, true),
                FallbackReason.WIFI_DIRECT_UNSUPPORTED);
        assertImmediateFallback(
                new EnvironmentSnapshot(true, true, false, true, 5180, false),
                FallbackReason.CHANNEL_MATCH_UNSUPPORTED);
    }

    private static void assertImmediateFallback(
            EnvironmentSnapshot env, FallbackReason expectedReason) {
        AtomicLong clock = new AtomicLong(BASE_EPOCH_SECS);
        DiscoveryCoordinator coordinator = new DiscoveryCoordinator(
                new InMemoryKeyStoreBackend(),
                new FakeBeaconSink(),
                new FakeTransportBridge(),
                clock::get);
        coordinator.attachAuthSession(newSession(BASE_EPOCH_SECS, BASE_EPOCH_SECS + 3600L));
        ChannelPlan plan = coordinator.negotiateTransport(env, SecurityPosture.TLS13_PINNED);

        assertTrue(!plan.useWifiDirect(), "expected immediate LAN fallback for " + expectedReason);
        assertEquals(expectedReason, plan.fallbackReason(), "fallback reason mismatch");
        assertEquals(CoordinatorState.LAN_FALLBACK_ACTIVE, coordinator.getState(),
                "coordinator must immediately enter LAN_FALLBACK_ACTIVE");
        assertEquals(SecurityPosture.TLS13_PINNED, coordinator.getSecurityPosture(),
                "LAN fallback must keep TLS13_PINNED");
        coordinator.stopAndWipe();
    }

    private static void testPlaintextAndUnpinnedNegotiationRejected() {
        AtomicLong clock = new AtomicLong(BASE_EPOCH_SECS);
        FakeTransportBridge transport = new FakeTransportBridge();
        DiscoveryCoordinator coordinator = new DiscoveryCoordinator(
                new InMemoryKeyStoreBackend(), new FakeBeaconSink(), transport, clock::get);
        coordinator.attachAuthSession(newSession(BASE_EPOCH_SECS, BASE_EPOCH_SECS + 3600L));
        EnvironmentSnapshot env = new EnvironmentSnapshot(true, true, false, true, 5180, true);

        assertThrows(SecurityException.class,
                () -> coordinator.negotiateTransport(env, SecurityPosture.PLAINTEXT_FORBIDDEN),
                "PLAINTEXT_FORBIDDEN must be rejected with SecurityException");
        assertThrows(SecurityException.class,
                () -> coordinator.negotiateTransport(env, SecurityPosture.LOOPBACK_USB_DEV_ONLY),
                "LOOPBACK_USB_DEV_ONLY must be rejected on non-loopback coordinator");
        assertEquals(0, transport.startP2pCount, "rejected negotiation must not start P2P");
        assertEquals(0, transport.startLanCount, "rejected negotiation must not start LAN");
    }

    private static void testStopAndWipeCleansVolatileStateOnly() {
        AtomicLong clock = new AtomicLong(BASE_EPOCH_SECS);
        InMemoryKeyStoreBackend keyStore = new InMemoryKeyStoreBackend();
        byte[] peerKey = new byte[KeyStoreBackend.ED25519_PUBLIC_KEY_LEN];
        Arrays.fill(peerKey, (byte) 0x5A);
        keyStore.pinPeerKey("desktop-primary", peerKey);

        FakeBeaconSink beacon = new FakeBeaconSink();
        FakeTransportBridge transport = new FakeTransportBridge();
        DiscoveryCoordinator coordinator =
                new DiscoveryCoordinator(keyStore, beacon, transport, clock::get);

        GoogleAuthSession session = newSession(BASE_EPOCH_SECS, BASE_EPOCH_SECS + 3600L);
        coordinator.attachAuthSession(session);
        coordinator.startDiscovery();
        coordinator.negotiateTransport(
                new EnvironmentSnapshot(true, true, false, true, 5180, true),
                SecurityPosture.TLS13_PINNED);

        byte[] bleSecretBefore = keyStore.loadBleSecret();
        assertTrue(bleSecretBefore != null, "BLE secret exists prior to stopAndWipe");

        coordinator.stopAndWipe();

        assertEquals(CoordinatorState.STOPPED, coordinator.getState(), "state must be STOPPED");
        assertEquals(LaneState.STOPPED, coordinator.getLaneState(), "lane state must be STOPPED");
        assertTrue(!beacon.isAdvertising(), "BLE advertising must stop on stopAndWipe");
        assertEquals(1, beacon.stopCount, "beacon.stopAdvertising must be called");
        assertEquals(1, transport.stopP2pCount, "transport.stopWifiDirectGroup must be called");
        assertTrue(coordinator.isTokenCleared(), "RotatingBleToken must be cleared");
        assertTrue(coordinator.isAuthCleared(), "GoogleAuthSession flag must be cleared");
        assertTrue(session.isCleared(), "session object must be cleared");
        assertThrows(IllegalStateException.class,
                () -> session.copyTokenBytesForVerification(BASE_EPOCH_SECS),
                "cleared session must reject token access");
        assertThrows(IllegalStateException.class, coordinator::tickRotation,
                "tickRotation must throw after stopAndWipe");

        // Long-term keystore material must remain untouched unless explicitly revoked.
        assertArrayEquals(bleSecretBefore, keyStore.loadBleSecret(),
                "stopAndWipe must preserve keystore-sealed BLE secret");
        assertTrue(keyStore.isPeerTrusted(peerKey),
                "stopAndWipe must preserve pinned peer key");
        Arrays.fill(bleSecretBefore, (byte) 0);
    }

    private static void testSanitizedToStringRedaction() {
        AtomicLong clock = new AtomicLong(BASE_EPOCH_SECS);
        InMemoryKeyStoreBackend keyStore = new InMemoryKeyStoreBackend();
        FakeBeaconSink beacon = new FakeBeaconSink();
        FakeTransportBridge transport = new FakeTransportBridge();
        DiscoveryCoordinator coordinator =
                new DiscoveryCoordinator(keyStore, beacon, transport, clock::get);

        GoogleAuthSession session = newSession(BASE_EPOCH_SECS, BASE_EPOCH_SECS + 3600L);
        coordinator.attachAuthSession(session);
        coordinator.startDiscovery();
        coordinator.negotiateTransport(
                new EnvironmentSnapshot(true, true, false, true, 5180, true),
                SecurityPosture.TLS13_PINNED);
        transport.lastCallback.onWifiDirectConnected("fe80::1234%wlan0");

        String coordStr = coordinator.toString();
        assertTrue(!coordStr.contains(FAKE_OAUTH_TOKEN), "coordinator.toString must omit OAuth token");
        assertTrue(!coordStr.contains(RotatingBleToken.toHex(beacon.lastToken)),
                "coordinator.toString must omit BLE token hex");
        assertTrue(!coordStr.contains("fe80::1234"),
                "coordinator.toString must omit link-local peer IPv6");
        coordinator.stopAndWipe();

        CredentialManagerAuthHelper authHelper = new CredentialManagerAuthHelper((id, nonce, cb) -> {});
        String authStr = authHelper.toString();
        assertTrue(!authStr.contains(FAKE_OAUTH_TOKEN), "auth helper toString must omit tokens");
    }

    private static GoogleAuthSession newSession(long issuedAt, long expiresAt) {
        char[] chars = FAKE_OAUTH_TOKEN.toCharArray();
        try {
            return new GoogleAuthSession(CredentialKind.OAUTH2_ID_TOKEN, chars, issuedAt, expiresAt);
        } finally {
            Arrays.fill(chars, '\0');
        }
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
        checksPassed++;
    }

    private static void assertEquals(Object expected, Object actual, String message) {
        if (!java.util.Objects.equals(expected, actual)) {
            throw new AssertionError(message + " (expected=" + expected + ", actual=" + actual + ")");
        }
        checksPassed++;
    }

    private static void assertEquals(long expected, long actual, String message) {
        if (expected != actual) {
            throw new AssertionError(message + " (expected=" + expected + ", actual=" + actual + ")");
        }
        checksPassed++;
    }

    private static void assertArrayEquals(byte[] expected, byte[] actual, String message) {
        if (!Arrays.equals(expected, actual)) {
            throw new AssertionError(message);
        }
        checksPassed++;
    }

    private static void assertThrows(
            Class<? extends Throwable> expectedType, Runnable action, String message) {
        try {
            action.run();
        } catch (Throwable t) {
            if (expectedType.isInstance(t)) {
                checksPassed++;
                return;
            }
            throw new AssertionError(
                    message + " (expected=" + expectedType.getSimpleName()
                            + ", actual=" + t.getClass().getSimpleName() + ")",
                    t);
        }
        throw new AssertionError(message + " (expected " + expectedType.getSimpleName() + ")");
    }

    private static final class FakeBeaconSink implements BeaconSink {
        boolean advertising;
        int startCount;
        int stopCount;
        byte[] lastToken;
        byte[] lastPayload;

        @Override
        public void startAdvertising(byte[] token8, byte[] rawAdPayload29) {
            this.lastToken = token8.clone();
            this.lastPayload = rawAdPayload29.clone();
            this.advertising = true;
            this.startCount++;
        }

        @Override
        public void stopAdvertising() {
            this.advertising = false;
            this.stopCount++;
        }

        @Override
        public boolean isAdvertising() {
            return advertising;
        }
    }

    private static final class FakeTransportBridge implements TransportBridge {
        int startP2pCount;
        int stopP2pCount;
        int startLanCount;
        ChannelPlan lastPlan;
        TransportCallback lastCallback;
        FallbackReason lastLanReason;
        SecurityPosture lastLanPosture;

        @Override
        public void startWifiDirectGroup(ChannelPlan plan, TransportCallback callback) {
            this.startP2pCount++;
            this.lastPlan = plan;
            this.lastCallback = callback;
        }

        @Override
        public void stopWifiDirectGroup() {
            this.stopP2pCount++;
        }

        @Override
        public void startEncryptedLanFallback(FallbackReason reason, SecurityPosture posture) {
            this.startLanCount++;
            this.lastLanReason = reason;
            this.lastLanPosture = posture;
        }
    }
}
