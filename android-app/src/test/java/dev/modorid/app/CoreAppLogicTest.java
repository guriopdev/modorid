package dev.modorid.app;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Self-contained JVM test suite for {@code android-app/} pure-Java 17 core logic (no JUnit JAR
 * required, matching {@code mirror-helper/}'s {@code CoreLogicTest} pattern).
 */
public final class CoreAppLogicTest {
    private static int checksPassed = 0;

    private CoreAppLogicTest() {
    }

    public static void main(String[] args) {
        testGoldenHkdfVectorAndRotation();
        testSkewToleranceAndRejection();
        testTokenCollisions();
        testTokenClearAndRedaction();
        testBleAdvertisementFramingAndPrivacyAudit();
        testGoogleAuthSession();
        testWifiDirectFallbackPolicy();
        testInMemoryKeyStoreBackend();
        System.out.println("CORE_APP_LOGIC_TEST PASSED checks=" + checksPassed);
    }

    private static void testGoldenHkdfVectorAndRotation() {
        byte[] secret = sequentialBytes(RotatingBleToken.SECRET_LEN);
        byte[] originalSecretCopy = secret.clone();
        RotatingBleToken tokenGen = new RotatingBleToken(secret);

        // Mutating caller buffer after construction must not affect derived tokens.
        Arrays.fill(secret, (byte) 0xAA);

        long epochStart = 1_766_158_200L; // bucket 5_887_194
        long epochSameBucket = 1_766_158_499L; // bucket 5_887_194
        long epochNextBucket = 1_766_158_500L; // bucket 5_887_195
        long expectedBucket = 5_887_194L;

        assertEquals(expectedBucket, RotatingBleToken.bucketForEpoch(epochStart), "bucket start");
        assertEquals(expectedBucket, RotatingBleToken.bucketForEpoch(epochSameBucket), "bucket end");
        assertEquals(
                expectedBucket + 1L,
                RotatingBleToken.bucketForEpoch(epochNextBucket),
                "next bucket");

        byte[] t1 = tokenGen.deriveForEpoch(epochStart);
        byte[] t2 = tokenGen.deriveForEpoch(epochSameBucket);
        byte[] t3 = tokenGen.deriveForEpoch(epochNextBucket);
        byte[] tByBucket = tokenGen.deriveForBucket(expectedBucket);

        assertEquals(RotatingBleToken.TOKEN_LEN, t1.length, "token length");
        assertBytesEqual(t1, t2, "same bucket determinism");
        assertBytesEqual(t1, tByBucket, "deriveForEpoch == deriveForBucket");
        assertTrue(!Arrays.equals(t1, t3), "token must rotate across 300 s window");

        String shortId = RotatingBleToken.toShortDisplayId(t1);
        assertEquals(9, shortId.length(), "short display id length");
        assertEquals('-', shortId.charAt(4), "short display id separator");

        assertThrows(
                IllegalArgumentException.class,
                () -> RotatingBleToken.bucketForEpoch(-1L),
                "negative epoch rejected");
        assertThrows(
                IllegalArgumentException.class,
                () -> tokenGen.deriveForBucket(-1L),
                "negative bucket rejected");
        assertThrows(
                IllegalArgumentException.class,
                () -> new RotatingBleToken(new byte[31]),
                "short secret rejected");
        assertThrows(
                IllegalArgumentException.class,
                () -> new RotatingBleToken(null),
                "null secret rejected");

        // Verify internal constants remain isolated if caller mutates public static arrays.
        byte savedDomainByte = RotatingBleToken.BLE_DOMAIN_TAG[0];
        byte savedUuidByte = RotatingBleToken.BLE_SERVICE_UUID_LE[0];
        try {
            RotatingBleToken.BLE_DOMAIN_TAG[0] ^= (byte) 0xFF;
            RotatingBleToken.BLE_SERVICE_UUID_LE[0] ^= (byte) 0xFF;
            byte[] isolated = new RotatingBleToken(originalSecretCopy).deriveForEpoch(epochStart);
            assertBytesEqual(t1, isolated, "domain tag mutation isolation");
            byte[] payload = BleAdvertisementBuilder.buildPayload(t1);
            assertBytesEqual(t1, BleAdvertisementBuilder.parseServiceData(payload), "uuid mutation isolation");
        } finally {
            RotatingBleToken.BLE_DOMAIN_TAG[0] = savedDomainByte;
            RotatingBleToken.BLE_SERVICE_UUID_LE[0] = savedUuidByte;
        }

        String hex = RotatingBleToken.toHex(t1);
        assertEquals(16, hex.length(), "golden token hex length");
        System.out.println("GOLDEN_BLE_VECTOR bucket=" + expectedBucket + " token=" + hex);
    }

    private static void testSkewToleranceAndRejection() {
        byte[] secret = sequentialBytes(RotatingBleToken.SECRET_LEN);
        RotatingBleToken tokenGen = new RotatingBleToken(secret);

        long epoch = 1_766_158_200L; // bucket 5_887_194
        long bucket = RotatingBleToken.bucketForEpoch(epoch);

        assertTrue(tokenGen.matchesWithSkew(tokenGen.deriveForBucket(bucket - 1L), epoch), "skew -1 accepted");
        assertTrue(tokenGen.matchesWithSkew(tokenGen.deriveForBucket(bucket), epoch), "skew 0 accepted");
        assertTrue(tokenGen.matchesWithSkew(tokenGen.deriveForBucket(bucket + 1L), epoch), "skew +1 accepted");
        assertTrue(!tokenGen.matchesWithSkew(tokenGen.deriveForBucket(bucket - 2L), epoch), "skew -2 rejected");
        assertTrue(!tokenGen.matchesWithSkew(tokenGen.deriveForBucket(bucket + 2L), epoch), "skew +2 rejected");

        byte[] flippedSecret = secret.clone();
        flippedSecret[15] ^= 0x01;
        RotatingBleToken otherGen = new RotatingBleToken(flippedSecret);
        assertTrue(!tokenGen.matchesWithSkew(otherGen.deriveForBucket(bucket), epoch), "1-bit secret flip rejected");

        assertTrue(!tokenGen.matchesWithSkew(null, epoch), "null candidate rejected");
        assertTrue(!tokenGen.matchesWithSkew(new byte[7], epoch), "wrong-length candidate rejected");

        // Boundary at bucket 0 must not underflow.
        assertTrue(tokenGen.matchesWithSkew(tokenGen.deriveForBucket(0L), 0L), "bucket 0 matches epoch 0");
        assertTrue(tokenGen.matchesWithSkew(tokenGen.deriveForBucket(1L), 0L), "bucket 1 matches epoch 0");
        assertTrue(!tokenGen.matchesWithSkew(tokenGen.deriveForBucket(2L), 0L), "bucket 2 rejected at epoch 0");
    }

    private static void testTokenCollisions() {
        byte[] secret = sequentialBytes(RotatingBleToken.SECRET_LEN);
        RotatingBleToken tokenGen = new RotatingBleToken(secret);

        Set<String> bucketTokens = new HashSet<>();
        for (long bucket = 0L; bucket < 1_000L; bucket++) {
            bucketTokens.add(RotatingBleToken.toHex(tokenGen.deriveForBucket(bucket)));
        }
        assertEquals(1_000, bucketTokens.size(), "1000 consecutive bucket tokens unique");

        Set<String> secretTokens = new HashSet<>();
        long fixedBucket = 5_887_194L;
        for (int i = 0; i < 1_000; i++) {
            byte[] distinctSecret = new byte[RotatingBleToken.SECRET_LEN];
            distinctSecret[0] = (byte) (i & 0xFF);
            distinctSecret[1] = (byte) ((i >>> 8) & 0xFF);
            distinctSecret[31] = (byte) 0x5A;
            RotatingBleToken gen = new RotatingBleToken(distinctSecret);
            secretTokens.add(RotatingBleToken.toHex(gen.deriveForBucket(fixedBucket)));
            gen.clear();
        }
        assertEquals(1_000, secretTokens.size(), "1000 distinct secret tokens unique");
    }

    private static void testTokenClearAndRedaction() {
        byte[] secret = sequentialBytes(RotatingBleToken.SECRET_LEN);
        String secretHex = RotatingBleToken.toHex(secret);
        RotatingBleToken tokenGen = new RotatingBleToken(secret);
        byte[] derived = tokenGen.deriveForEpoch(1_766_158_200L);
        String tokenHex = RotatingBleToken.toHex(derived);

        String activeStr = tokenGen.toString();
        assertTrue(!activeStr.contains(secretHex), "toString omits secret hex");
        assertTrue(!activeStr.contains(tokenHex), "toString omits token hex");
        assertTrue(!activeStr.contains(secretHex.substring(0, 8)), "toString omits secret prefix");
        assertTrue(!tokenGen.isCleared(), "not cleared initially");

        tokenGen.clear();
        assertTrue(tokenGen.isCleared(), "cleared after clear()");
        assertTrue(!tokenGen.toString().contains(secretHex), "cleared toString omits secret hex");
        assertThrows(
                IllegalStateException.class,
                () -> tokenGen.deriveForEpoch(1_766_158_200L),
                "deriveForEpoch throws after clear");
        assertThrows(
                IllegalStateException.class,
                () -> tokenGen.deriveForBucket(1L),
                "deriveForBucket throws after clear");
        assertThrows(
                IllegalStateException.class,
                () -> tokenGen.matchesWithSkew(derived, 1_766_158_200L),
                "matchesWithSkew throws after clear");
    }

    private static void testBleAdvertisementFramingAndPrivacyAudit() {
        byte[] secret = sequentialBytes(RotatingBleToken.SECRET_LEN);
        RotatingBleToken tokenGen = new RotatingBleToken(secret);
        byte[] token = tokenGen.deriveForEpoch(1_766_158_200L);

        byte[] payload = BleAdvertisementBuilder.buildPayload(token);
        assertEquals(29, payload.length, "legacy BLE payload exactly 29 bytes");
        assertTrue(payload.length <= BleAdvertisementBuilder.MAX_LEGACY_ADV_BYTES, "payload <= 31 bytes");
        assertEquals(0x02, payload[0] & 0xFF, "AD1 length");
        assertEquals(0x01, payload[1] & 0xFF, "AD1 flags type");
        assertEquals(0x06, payload[2] & 0xFF, "AD1 flags value");
        assertEquals(25, payload[3] & 0xFF, "AD2 length");
        assertEquals(0x21, payload[4] & 0xFF, "AD2 service data 128-bit UUID type");

        assertThrows(
                IllegalArgumentException.class,
                () -> BleAdvertisementBuilder.buildPayload(new byte[7]),
                "buildPayload rejects 7-byte token");
        assertThrows(
                IllegalArgumentException.class,
                () -> BleAdvertisementBuilder.buildPayload(null),
                "buildPayload rejects null token");

        byte[] parsed = BleAdvertisementBuilder.parseServiceData(payload);
        assertBytesEqual(token, parsed, "parseServiceData round-trip");
        parsed[0] ^= (byte) 0xFF;
        assertBytesEqual(token, BleAdvertisementBuilder.parseServiceData(payload), "parseServiceData defensive copy");

        // Wrong UUID rejected.
        byte[] wrongUuid = payload.clone();
        wrongUuid[5] ^= 0x01;
        assertTrue(BleAdvertisementBuilder.parseServiceData(wrongUuid) == null, "wrong UUID rejected");

        // Truncated record rejected.
        assertTrue(
                BleAdvertisementBuilder.parseServiceData(Arrays.copyOf(payload, 28)) == null,
                "truncated payload rejected");

        // Zero-length record rejected.
        byte[] zeroLen = new byte[30];
        System.arraycopy(payload, 0, zeroLen, 0, payload.length);
        assertTrue(BleAdvertisementBuilder.parseServiceData(zeroLen) == null, "zero-length record rejected");

        // Trailing malformed record rejected.
        byte[] trailingMalformed = new byte[31];
        System.arraycopy(payload, 0, trailingMalformed, 0, payload.length);
        trailingMalformed[29] = 0x03; // declares 3 bytes, only 1 follows
        trailingMalformed[30] = 0x01;
        assertTrue(
                BleAdvertisementBuilder.parseServiceData(trailingMalformed) == null,
                "trailing malformed record rejected");

        // Oversized payload rejected.
        byte[] oversized = new byte[32];
        System.arraycopy(payload, 0, oversized, 0, payload.length);
        assertTrue(BleAdvertisementBuilder.parseServiceData(oversized) == null, "oversized payload rejected");

        // Clean advertisement passes PII audit.
        BleAdvertisementBuilder.auditNoStaticPii(
                payload, secret, "alice@example.com", "Pixel-9", "AA:BB:CC:DD:EE:FF");
        checksPassed++;

        // Forbidden AD types rejected.
        assertThrows(
                SecurityException.class,
                () -> BleAdvertisementBuilder.auditNoStaticPii(
                        new byte[] { 0x02, 0x01, 0x06, 0x05, 0x08, 'P', 'h', 'o', 'n' }, secret),
                "AD type 0x08 rejected");
        assertThrows(
                SecurityException.class,
                () -> BleAdvertisementBuilder.auditNoStaticPii(
                        new byte[] { 0x02, 0x01, 0x06, 0x06, 0x09, 'P', 'i', 'x', 'e', 'l' }, secret),
                "AD type 0x09 rejected");
        assertThrows(
                SecurityException.class,
                () -> BleAdvertisementBuilder.auditNoStaticPii(
                        new byte[] { 0x02, 0x01, 0x06, 0x02, 0x0A, 0x04 }, secret),
                "AD type 0x0A rejected");
        assertThrows(
                SecurityException.class,
                () -> BleAdvertisementBuilder.auditNoStaticPii(
                        new byte[] { 0x02, 0x01, 0x06, 0x03, (byte) 0xFF, 0x4C, 0x00 }, secret),
                "AD type 0xFF rejected");

        // Oversized / zero-length / truncated rejected by audit.
        assertThrows(
                SecurityException.class,
                () -> BleAdvertisementBuilder.auditNoStaticPii(oversized, secret),
                "audit rejects oversized");
        assertThrows(
                SecurityException.class,
                () -> BleAdvertisementBuilder.auditNoStaticPii(zeroLen, secret),
                "audit rejects zero-length record");
        assertThrows(
                SecurityException.class,
                () -> BleAdvertisementBuilder.auditNoStaticPii(Arrays.copyOf(payload, 28), secret),
                "audit rejects truncated record");

        // Email / MAC string / binary MAC / secret slice injected into token field rejected.
        byte[] emailToken = "a@b.com!".getBytes(StandardCharsets.US_ASCII);
        byte[] emailPayload = BleAdvertisementBuilder.buildPayload(emailToken);
        assertThrows(
                SecurityException.class,
                () -> BleAdvertisementBuilder.auditNoStaticPii(emailPayload, secret, "A@B.COM"),
                "email marker rejected case-insensitively");

        byte[] macBytes = new byte[] {
                (byte) 0xAA, (byte) 0xBB, (byte) 0xCC, (byte) 0xDD, (byte) 0xEE, (byte) 0xFF, 0x11, 0x22
        };
        byte[] macPayload = BleAdvertisementBuilder.buildPayload(macBytes);
        assertThrows(
                SecurityException.class,
                () -> BleAdvertisementBuilder.auditNoStaticPii(macPayload, secret, "aa:bb:cc:dd:ee:ff"),
                "binary MAC marker rejected");

        byte[] leakedSliceToken = Arrays.copyOfRange(secret, 12, 20);
        byte[] secretLeakPayload = BleAdvertisementBuilder.buildPayload(leakedSliceToken);
        assertThrows(
                SecurityException.class,
                () -> BleAdvertisementBuilder.auditNoStaticPii(secretLeakPayload, secret),
                "8-byte secret slice rejected");
    }

    private static void testGoogleAuthSession() {
        String sampleToken = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.sample-oauth-token";
        char[] rawChars = sampleToken.toCharArray();
        long issued = 1_766_158_000L;
        long expires = 1_766_161_600L;

        GoogleAuthSession session = new GoogleAuthSession(
                GoogleAuthSession.CredentialKind.OAUTH2_ID_TOKEN, rawChars, issued, expires);
        Arrays.fill(rawChars, 'x'); // defensive clone check

        assertEquals(GoogleAuthSession.AuthProvider.GOOGLE_CREDENTIAL_MANAGER, session.getProvider(), "provider");
        assertEquals(GoogleAuthSession.CredentialKind.OAUTH2_ID_TOKEN, session.getKind(), "kind");
        assertTrue(!session.isExpired(issued), "not expired at issue");
        assertTrue(!session.isExpired(expires - 1L), "not expired 1s before expiry");
        assertTrue(session.isExpired(expires), "expired at expiresAt");
        assertTrue(session.isExpired(expires + 10L), "expired after expiresAt");

        char[] copy = session.copyTokenBytesForVerification(issued + 10L);
        assertEquals(sampleToken, new String(copy), "copied token matches");
        Arrays.fill(copy, '\0');

        assertThrows(
                IllegalStateException.class,
                () -> session.copyTokenBytesForVerification(expires),
                "expired token access rejected");

        String str = session.toString();
        assertTrue(!str.contains(sampleToken), "toString redacts OAuth token");
        assertTrue(!str.contains("eyJhbGci"), "toString redacts JWT prefix");

        session.clear();
        assertTrue(session.isCleared(), "session cleared");
        assertTrue(session.isExpired(issued), "cleared session treated as expired");
        assertThrows(
                IllegalStateException.class,
                () -> session.copyTokenBytesForVerification(issued),
                "cleared session blocks copy");

        assertThrows(
                IllegalArgumentException.class,
                () -> new GoogleAuthSession(
                        GoogleAuthSession.CredentialKind.OAUTH2_ACCESS_TOKEN, null, issued, expires),
                "null token rejected");
        assertThrows(
                IllegalArgumentException.class,
                () -> new GoogleAuthSession(
                        GoogleAuthSession.CredentialKind.OAUTH2_ACCESS_TOKEN,
                        "                    ".toCharArray(),
                        issued,
                        expires),
                "blank token rejected");
        assertThrows(
                IllegalArgumentException.class,
                () -> new GoogleAuthSession(
                        GoogleAuthSession.CredentialKind.OAUTH2_ACCESS_TOKEN,
                        "short-token-15c".toCharArray(),
                        issued,
                        expires),
                "short token rejected");
        assertThrows(
                IllegalArgumentException.class,
                () -> new GoogleAuthSession(
                        GoogleAuthSession.CredentialKind.OAUTH2_ACCESS_TOKEN,
                        "a".repeat(8193).toCharArray(),
                        issued,
                        expires),
                "oversized token rejected");
        assertThrows(
                IllegalArgumentException.class,
                () -> new GoogleAuthSession(
                        GoogleAuthSession.CredentialKind.OAUTH2_ACCESS_TOKEN,
                        "valid-prefix\nline2".toCharArray(),
                        issued,
                        expires),
                "newline control char rejected");
        assertThrows(
                IllegalArgumentException.class,
                () -> new GoogleAuthSession(
                        GoogleAuthSession.CredentialKind.OAUTH2_ID_TOKEN,
                        sampleToken.toCharArray(),
                        expires,
                        expires),
                "expiresAt == issuedAt rejected");

        Map<String, Object> okAttrs = new HashMap<>();
        okAttrs.put("sub", "opaque-subject-id");
        okAttrs.put("scope", "openid");
        GoogleAuthSession.validateNoPasswordField(okAttrs);
        checksPassed++;

        for (String badKey : List.of("password", "userPassword", "device_passcode", "PIN", "secret_answer")) {
            Map<String, Object> badAttrs = Map.of(badKey, "value");
            assertThrows(
                    SecurityException.class,
                    () -> GoogleAuthSession.validateNoPasswordField(badAttrs),
                    "forbidden key rejected: " + badKey);
        }
    }

    private static void testWifiDirectFallbackPolicy() {
        assertTrue(WifiDirectFallbackPolicy.isValidWifiFrequencyMhz(2437), "2.4 GHz valid");
        assertTrue(WifiDirectFallbackPolicy.isValidWifiFrequencyMhz(5180), "5 GHz valid");
        assertTrue(WifiDirectFallbackPolicy.isValidWifiFrequencyMhz(5955), "6 GHz valid");
        assertTrue(!WifiDirectFallbackPolicy.isValidWifiFrequencyMhz(0), "0 MHz invalid");
        assertTrue(!WifiDirectFallbackPolicy.isValidWifiFrequencyMhz(2400), "2400 MHz invalid");
        assertTrue(!WifiDirectFallbackPolicy.isValidWifiFrequencyMhz(7200), "7200 MHz invalid");

        // Channel matching on 2.4 GHz and 5 GHz STA.
        var sta24 = new WifiDirectFallbackPolicy.EnvironmentSnapshot(true, true, false, true, 2437, true);
        var plan24 = WifiDirectFallbackPolicy.selectChannelPlan(sta24);
        assertTrue(plan24.useWifiDirect(), "2.4 GHz STA+P2P allowed");
        assertEquals(2437, plan24.targetFrequencyMhz(), "2.4 GHz channel matched");
        assertEquals(WifiDirectFallbackPolicy.FallbackReason.NONE, plan24.fallbackReason(), "no fallback reason");

        var sta5 = new WifiDirectFallbackPolicy.EnvironmentSnapshot(true, true, false, true, 5180, true);
        var plan5 = WifiDirectFallbackPolicy.selectChannelPlan(sta5);
        assertTrue(plan5.useWifiDirect(), "5 GHz STA+P2P allowed");
        assertEquals(5180, plan5.targetFrequencyMhz(), "5 GHz channel matched");

        var noSta = new WifiDirectFallbackPolicy.EnvironmentSnapshot(true, true, false, false, 0, true);
        var planNoSta = WifiDirectFallbackPolicy.selectChannelPlan(noSta);
        assertTrue(planNoSta.useWifiDirect(), "no STA allows Wi-Fi Direct");
        assertEquals(0, planNoSta.targetFrequencyMhz(), "OS auto-select frequency");

        // Immediate fallbacks.
        assertFallback(
                new WifiDirectFallbackPolicy.EnvironmentSnapshot(false, true, false, true, 5180, true),
                WifiDirectFallbackPolicy.FallbackReason.WIFI_DIRECT_UNSUPPORTED);
        assertFallback(
                new WifiDirectFallbackPolicy.EnvironmentSnapshot(true, false, false, true, 5180, true),
                WifiDirectFallbackPolicy.FallbackReason.WIFI_DIRECT_DISABLED);
        assertFallback(
                new WifiDirectFallbackPolicy.EnvironmentSnapshot(true, true, true, true, 5180, true),
                WifiDirectFallbackPolicy.FallbackReason.HOTSPOT_ACTIVE);
        assertFallback(
                new WifiDirectFallbackPolicy.EnvironmentSnapshot(true, true, false, true, 5180, false),
                WifiDirectFallbackPolicy.FallbackReason.CHANNEL_MATCH_UNSUPPORTED);
        assertFallback(
                new WifiDirectFallbackPolicy.EnvironmentSnapshot(true, true, false, true, 0, true),
                WifiDirectFallbackPolicy.FallbackReason.CHANNEL_MATCH_UNSUPPORTED);

        // Runtime failure fallbacks.
        WifiDirectFallbackPolicy policy = new WifiDirectFallbackPolicy();
        policy.beginNegotiation(sta5, WifiDirectFallbackPolicy.SecurityPosture.TLS13_PINNED);
        assertEquals(WifiDirectFallbackPolicy.LaneState.PROBING_WIFI_DIRECT, policy.getState(), "probing");
        policy.onWifiDirectFailure(WifiDirectFallbackPolicy.FallbackReason.PROBE_TIMEOUT);
        assertEquals(WifiDirectFallbackPolicy.LaneState.LAN_FALLBACK_ACTIVE, policy.getState(), "timeout fallback");
        assertEquals(
                WifiDirectFallbackPolicy.FallbackReason.PROBE_TIMEOUT,
                policy.getFallbackReason(),
                "timeout reason");
        policy.onLanFallbackConnected();
        assertEquals(WifiDirectFallbackPolicy.LaneState.LAN_FALLBACK_ACTIVE, policy.getState(), "lan confirmed");

        policy.beginNegotiation(sta24, WifiDirectFallbackPolicy.SecurityPosture.TLS13_PINNED);
        policy.onWifiDirectConnected("fe80::1%wlan0");
        assertEquals(WifiDirectFallbackPolicy.LaneState.WIFI_DIRECT_ACTIVE, policy.getState(), "p2p active");
        assertEquals("fe80::1%wlan0", policy.getPeerLinkLocalIpv6(), "link-local ipv6 stored");
        assertTrue(!policy.toString().contains("fe80::1%wlan0"), "toString omits link-local ipv6");
        policy.onWifiDirectFailure(WifiDirectFallbackPolicy.FallbackReason.P2P_GROUP_FAILED);
        assertEquals(WifiDirectFallbackPolicy.LaneState.LAN_FALLBACK_ACTIVE, policy.getState(), "group failed fallback");
        assertEquals(
                WifiDirectFallbackPolicy.FallbackReason.P2P_GROUP_FAILED,
                policy.getFallbackReason(),
                "group failed reason");

        // Link-local IPv6 validation.
        policy.beginNegotiation(sta5, WifiDirectFallbackPolicy.SecurityPosture.TLS13_PINNED);
        assertThrows(
                IllegalArgumentException.class,
                () -> policy.onWifiDirectConnected("192.168.1.5"),
                "IPv4 rejected for P2P");
        assertThrows(
                IllegalArgumentException.class,
                () -> policy.onWifiDirectConnected("2001:db8::1"),
                "global IPv6 rejected for P2P");
        assertThrows(
                IllegalArgumentException.class,
                () -> policy.onWifiDirectConnected("fe80::1%"),
                "empty zone ID rejected for P2P");
        assertThrows(
                IllegalArgumentException.class,
                () -> policy.onWifiDirectConnected("fe80:not-valid"),
                "malformed fe80 literal rejected");
        assertThrows(
                IllegalArgumentException.class,
                () -> policy.onWifiDirectConnected(""),
                "empty address rejected");
        policy.onWifiDirectConnected("FE80:0:0:0:1234:5678:9abc:def0");
        assertEquals(WifiDirectFallbackPolicy.LaneState.WIFI_DIRECT_ACTIVE, policy.getState(), "full fe80 accepted");
        policy.stop();
        assertEquals(WifiDirectFallbackPolicy.LaneState.STOPPED, policy.getState(), "stopped");
        assertTrue(policy.getPeerLinkLocalIpv6() == null, "peer cleared on stop");

        // CON-04 enforcement.
        WifiDirectFallbackPolicy.enforceEncryptedLane(WifiDirectFallbackPolicy.SecurityPosture.TLS13_PINNED, false);
        WifiDirectFallbackPolicy.enforceEncryptedLane(
                WifiDirectFallbackPolicy.SecurityPosture.LOOPBACK_USB_DEV_ONLY, true);
        checksPassed += 2;
        assertThrows(
                SecurityException.class,
                () -> WifiDirectFallbackPolicy.enforceEncryptedLane(
                        WifiDirectFallbackPolicy.SecurityPosture.PLAINTEXT_FORBIDDEN, false),
                "plaintext non-loopback rejected");
        assertThrows(
                SecurityException.class,
                () -> WifiDirectFallbackPolicy.enforceEncryptedLane(
                        WifiDirectFallbackPolicy.SecurityPosture.PLAINTEXT_FORBIDDEN, true),
                "plaintext loopback rejected");
        assertThrows(
                SecurityException.class,
                () -> WifiDirectFallbackPolicy.enforceEncryptedLane(
                        WifiDirectFallbackPolicy.SecurityPosture.LOOPBACK_USB_DEV_ONLY, false),
                "loopback-only rejected off-loopback");
        assertThrows(
                SecurityException.class,
                () -> policy.beginNegotiation(sta5, WifiDirectFallbackPolicy.SecurityPosture.PLAINTEXT_FORBIDDEN),
                "beginNegotiation rejects plaintext");
        assertThrows(
                SecurityException.class,
                () -> policy.beginNegotiation(sta5, WifiDirectFallbackPolicy.SecurityPosture.LOOPBACK_USB_DEV_ONLY),
                "beginNegotiation rejects loopback-only on non-loopback");
    }

    private static void assertFallback(
            WifiDirectFallbackPolicy.EnvironmentSnapshot env,
            WifiDirectFallbackPolicy.FallbackReason expectedReason) {
        WifiDirectFallbackPolicy policy = new WifiDirectFallbackPolicy();
        var plan = policy.beginNegotiation(env, WifiDirectFallbackPolicy.SecurityPosture.TLS13_PINNED);
        assertTrue(!plan.useWifiDirect(), "fallback expected for " + expectedReason);
        assertEquals(expectedReason, plan.fallbackReason(), "plan fallback reason");
        assertEquals(WifiDirectFallbackPolicy.LaneState.LAN_FALLBACK_ACTIVE, policy.getState(), "LAN_FALLBACK_ACTIVE");
        assertEquals(expectedReason, policy.getFallbackReason(), "policy fallback reason");
    }

    private static void testInMemoryKeyStoreBackend() {
        KeyStoreBackend.InMemoryKeyStoreBackend store = new KeyStoreBackend.InMemoryKeyStoreBackend();
        assertEquals(KeyStoreBackend.KeyBackingLevel.IN_MEMORY_TEST, store.backingLevel(), "backing level");
        assertTrue(store.loadBleSecret() == null, "empty secret initially");

        byte[] secret = sequentialBytes(KeyStoreBackend.BLE_SECRET_LEN);
        byte[] expectedSecret = secret.clone();
        store.storeBleSecret(secret);
        Arrays.fill(secret, (byte) 0xFF);
        byte[] loaded = store.loadBleSecret();
        assertBytesEqual(expectedSecret, loaded, "BLE secret defensive store/load");
        loaded[0] ^= 0x55;
        assertBytesEqual(expectedSecret, store.loadBleSecret(), "BLE secret load defensive copy");

        byte[] keyA = sequentialBytes(KeyStoreBackend.ED25519_PUBLIC_KEY_LEN);
        byte[] keyB = sequentialBytes(KeyStoreBackend.ED25519_PUBLIC_KEY_LEN);
        keyB[0] = 0x7F;
        byte[] keyAOrig = keyA.clone();

        store.pinPeerKey("desktop-1", keyA);
        Arrays.fill(keyA, (byte) 0x11);
        assertTrue(store.isPeerTrusted(keyAOrig), "pinned key trusted");
        assertTrue(!store.isPeerTrusted(keyB), "unpinned key rejected");

        // Mutating returned pinned list entry must not affect stored key.
        List<byte[]> pinned = store.loadPinnedPeerKeys();
        assertEquals(1, pinned.size(), "one pinned key");
        pinned.get(0)[0] ^= 0x77;
        assertTrue(store.isPeerTrusted(keyAOrig), "pinned list defensive copy");
        assertThrows(
                UnsupportedOperationException.class,
                () -> pinned.add(keyB),
                "pinned list unmodifiable");

        // Revocation overrides pinned key (even if re-pinned).
        store.revokePeerKey(keyAOrig);
        assertEquals(1, store.loadRevokedPeerKeys().size(), "one revoked key");
        store.revokePeerKey(keyAOrig);
        assertEquals(1, store.loadRevokedPeerKeys().size(), "duplicate revoke deduplicated");
        assertTrue(!store.isPeerTrusted(keyAOrig), "revoked key untrusted");
        store.pinPeerKey("desktop-1-repin", keyAOrig);
        assertTrue(!store.isPeerTrusted(keyAOrig), "revocation precedes re-pin");

        String str = store.toString();
        assertTrue(!str.contains(RotatingBleToken.toHex(expectedSecret)), "keystore toString omits secret");
        assertTrue(!str.contains(RotatingBleToken.toHex(keyAOrig)), "keystore toString omits peer key");

        store.clearBleSecret();
        assertTrue(store.loadBleSecret() == null, "BLE secret cleared");

        store.clearAll();
        assertTrue(store.loadPinnedPeerKeys().isEmpty(), "pinned cleared");
        assertTrue(store.loadRevokedPeerKeys().isEmpty(), "revoked cleared");
        assertTrue(!store.isPeerTrusted(keyAOrig), "empty store rejects all");

        assertThrows(
                IllegalArgumentException.class,
                () -> store.storeBleSecret(new byte[16]),
                "bad secret length rejected");
        assertThrows(
                IllegalArgumentException.class,
                () -> store.pinPeerKey(" ", keyAOrig),
                "blank peerId rejected");
        assertThrows(
                IllegalArgumentException.class,
                () -> store.revokePeerKey(new byte[31]),
                "bad revoked key length rejected");
    }

    private static byte[] sequentialBytes(int len) {
        byte[] out = new byte[len];
        for (int i = 0; i < len; i++) {
            out[i] = (byte) i;
        }
        return out;
    }

    private static void assertTrue(boolean condition, String label) {
        if (!condition) {
            throw new AssertionError("assertion failed: " + label);
        }
        checksPassed++;
    }

    private static void assertEquals(Object expected, Object actual, String label) {
        if (!java.util.Objects.equals(expected, actual)) {
            throw new AssertionError(label + ": expected=" + expected + " actual=" + actual);
        }
        checksPassed++;
    }

    private static void assertBytesEqual(byte[] expected, byte[] actual, String label) {
        if (!Arrays.equals(expected, actual)) {
            throw new AssertionError(
                    label
                            + ": expected=" + (expected == null ? "null" : RotatingBleToken.toHex(expected))
                            + " actual=" + (actual == null ? "null" : RotatingBleToken.toHex(actual)));
        }
        checksPassed++;
    }

    private static void assertThrows(
            Class<? extends Throwable> expectedType, Runnable action, String label) {
        try {
            action.run();
        } catch (Throwable t) {
            if (expectedType.isInstance(t)) {
                checksPassed++;
                return;
            }
            throw new AssertionError(
                    label + ": expected " + expectedType.getSimpleName() + " but got " + t, t);
        }
        throw new AssertionError(label + ": expected " + expectedType.getSimpleName() + " but nothing thrown");
    }
}
