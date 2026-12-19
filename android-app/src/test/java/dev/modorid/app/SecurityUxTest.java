package dev.modorid.app;

import dev.modorid.app.BiometricSessionGate.GateResult;
import dev.modorid.app.BiometricSessionGate.PromptOutcome;
import dev.modorid.app.BiometricSessionGate.SessionGrant;
import dev.modorid.app.ClipboardSyncPolicy.SanitizedClipboardResult;
import dev.modorid.app.SanitizedJsonLogger.CodecTag;
import dev.modorid.app.SanitizedJsonLogger.Component;
import dev.modorid.app.SanitizedJsonLogger.EventCode;
import dev.modorid.app.SanitizedJsonLogger.ExportResult;
import dev.modorid.app.SanitizedJsonLogger.Level;
import dev.modorid.app.SanitizedJsonLogger.LogRecord;
import dev.modorid.app.SanitizedJsonLogger.RedactionResult;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileTime;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

/**
 * Standalone zero-dependency JVM test suite verifying Phase 4 pure-Java security/privacy logic:
 * {@link BiometricSessionGate}, {@link SanitizedJsonLogger}, and {@link ClipboardSyncPolicy}.
 */
public final class SecurityUxTest {
    private static int checks = 0;

    private SecurityUxTest() {
    }

    public static void main(String[] args) throws Exception {
        testBiometricSessionGate();
        testSanitizedJsonLoggerRedactionAndFormat();
        testSanitizedJsonLoggerRotationAgeAndExport();
        testClipboardSyncPolicy();
        System.out.println("SECURITY_UX_TEST PASSED checks=" + checks);
    }

    private static void testBiometricSessionGate() {
        expectThrows(
                NullPointerException.class,
                () -> new BiometricSessionGate(null, null),
                "null backend rejected");

        BiometricSessionGate defaultGate =
                new BiometricSessionGate((title, subtitle) -> PromptOutcome.AUTHENTICATED, () -> true);
        assertTrue(defaultGate.isRequired(), "default gate is required");
        expectThrows(
                IllegalArgumentException.class,
                () -> defaultGate.requestSessionStart("alice@example.com"),
                "PII sessionTag rejected");
        expectThrows(
                IllegalArgumentException.class,
                () -> defaultGate.requestSessionStart("short"),
                "short sessionTag rejected");

        PromptOutcome[] blockedOutcomes = {
            PromptOutcome.CANCELLED,
            PromptOutcome.ERROR,
            PromptOutcome.TIMEOUT,
            PromptOutcome.LOCKOUT,
            PromptOutcome.NOT_ENROLLED,
            PromptOutcome.UNAVAILABLE
        };
        for (PromptOutcome outcome : blockedOutcomes) {
            BiometricSessionGate gate =
                    new BiometricSessionGate((title, subtitle) -> outcome, () -> true);
            GateResult result = gate.requestSessionStart("0123456789abcdef");
            assertFalse(result.isAllowed(), "outcome blocks session: " + outcome);
            assertNull(result.getGrant(), "grant must be null on " + outcome);
            assertEquals(outcome, result.getOutcome(), "outcome matches " + outcome);
            assertEquals(outcome.name(), result.getReasonCode(), "reasonCode matches " + outcome);
        }

        BiometricSessionGate nullOutcomeGate =
                new BiometricSessionGate((title, subtitle) -> null, () -> true);
        GateResult nullOutcomeResult = nullOutcomeGate.requestSessionStart("aabbccdd");
        assertFalse(nullOutcomeResult.isAllowed(), "null backend outcome fails closed");
        assertEquals(PromptOutcome.UNAVAILABLE, nullOutcomeResult.getOutcome(), "null -> UNAVAILABLE");
        assertNull(nullOutcomeResult.getGrant(), "null outcome has no grant");

        BiometricSessionGate throwingBackendGate = new BiometricSessionGate(
                (title, subtitle) -> {
                    throw new IllegalStateException("SECRET_EXCEPTION_DETAIL");
                },
                () -> true);
        GateResult throwingResult = throwingBackendGate.requestSessionStart("aabbccdd");
        assertFalse(throwingResult.isAllowed(), "backend exception fails closed");
        assertEquals(PromptOutcome.ERROR, throwingResult.getOutcome(), "exception -> ERROR");
        assertEquals("BACKEND_EXCEPTION", throwingResult.getReasonCode(), "BACKEND_EXCEPTION code");
        assertNull(throwingResult.getGrant(), "exception grants nothing");
        assertFalse(throwingResult.toString().contains("SECRET_EXCEPTION_DETAIL"),
                "result toString omits exception message");

        BiometricSessionGate lockedKeystoreGate = new BiometricSessionGate(
                (title, subtitle) -> PromptOutcome.AUTHENTICATED, () -> false);
        GateResult lockedResult = lockedKeystoreGate.requestSessionStart("deadbeef");
        assertFalse(lockedResult.isAllowed(), "locked keystore hook blocks session");
        assertEquals(PromptOutcome.ERROR, lockedResult.getOutcome(), "locked hook -> ERROR");
        assertEquals("KEYSTORE_LOCKED", lockedResult.getReasonCode(), "KEYSTORE_LOCKED code");
        assertNull(lockedResult.getGrant(), "locked hook yields null grant");

        BiometricSessionGate throwingHookGate = new BiometricSessionGate(
                (title, subtitle) -> PromptOutcome.AUTHENTICATED,
                () -> {
                    throw new RuntimeException("keystore boom");
                });
        GateResult hookErr = throwingHookGate.requestSessionStart("deadbeef");
        assertFalse(hookErr.isAllowed(), "throwing hook fails closed");
        assertEquals("KEYSTORE_ERROR", hookErr.getReasonCode(), "KEYSTORE_ERROR code");
        assertNull(hookErr.getGrant(), "throwing hook yields null grant");

        // 50/50 repeated cancellations strictly blocked.
        BiometricSessionGate cancelGate =
                new BiometricSessionGate((title, subtitle) -> PromptOutcome.CANCELLED, () -> true);
        int blockedCount = 0;
        for (int i = 0; i < 50; i++) {
            GateResult res = cancelGate.requestSessionStart(String.format("%08x", i));
            if (!res.isAllowed() && res.getGrant() == null) {
                blockedCount++;
            }
        }
        assertEquals(50, blockedCount, "50/50 cancellations blocked");

        // Authenticated + unlocked yields single-use non-replayable grant.
        GateResult ok = defaultGate.requestSessionStart("ABCDEF0123456789");
        assertTrue(ok.isAllowed(), "authenticated + unlocked allowed");
        assertEquals(PromptOutcome.AUTHENTICATED, ok.getOutcome(), "outcome AUTHENTICATED");
        assertEquals("OK", ok.getReasonCode(), "reasonCode OK");
        SessionGrant grant = ok.getGrant();
        assertTrue(grant != null, "grant issued");
        assertEquals("abcdef0123456789", grant.getSessionTag(), "sessionTag lowercased");
        assertFalse(grant.isConsumed(), "grant initially unconsumed");
        assertTrue(grant.consume(), "first consume succeeds");
        assertTrue(grant.isConsumed(), "grant marked consumed");
        assertFalse(grant.consume(), "second consume blocked (no replay)");

        BiometricSessionGate disabledGate = new BiometricSessionGate(
                (title, subtitle) -> PromptOutcome.CANCELLED, () -> false, false);
        assertFalse(disabledGate.isRequired(), "disabled gate reports required=false");
        GateResult disabledRes = disabledGate.requestSessionStart("00112233");
        assertTrue(disabledRes.isAllowed(), "disabled gate allows with explicit reason");
        assertEquals("GATE_DISABLED", disabledRes.getReasonCode(), "GATE_DISABLED reasonCode");
        assertTrue(disabledRes.getGrant().consume(), "disabled gate grant single-use");
        assertFalse(disabledRes.getGrant().consume(), "disabled gate grant cannot replay");
    }

    private static void testSanitizedJsonLoggerRedactionAndFormat() {
        assertEquals(
                "1970-01-01T00:00:00.000Z",
                SanitizedJsonLogger.formatUtcRfc3339Millis(0L),
                "epoch 0 UTC format");
        assertEquals(
                "2024-02-29T23:59:59.500Z",
                SanitizedJsonLogger.formatUtcRfc3339Millis(1_709_251_199_500L),
                "leap day UTC format");
        assertEquals(
                "2026-12-19T12:34:56.789Z",
                SanitizedJsonLogger.formatUtcRfc3339Millis(1_797_683_696_789L),
                "2026 UTC format");

        assertEquals(4, Level.values().length, "Level enum size");
        assertEquals(10, Component.values().length, "Component enum size");
        assertEquals(19, EventCode.values().length, "EventCode enum parity size");

        String hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        String jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6y";
        String pem = "-----BEGIN " + "PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEISECRETKEYDATA\n-----END PRIVATE KEY-----";
        String unclosedPem = "-----BEGIN EC " + "PRIVATE KEY-----\nTRAILING_SECRET_MATERIAL";
        String sample = "hdr=Bearer ya29.SUPER_SECRET_OAUTH_99 "
                + "basic=Basic dXNlcjpwYXNzd29yZA== "
                + "jwt=" + jwt + " "
                + "email=alice@example.com "
                + "mac1=AA:BB:CC:DD:EE:FF mac2=aa-bb-cc-dd-ee-ff "
                + "v4=192.168.1.42 v6a=fe80::1%12 v6b=fe80::abcd:1234 v6c=::1 "
                + "hex=" + hex64 + " "
                + "password=hunter2 oauth_token=ya29.abc123 "
                + "clipboard_text=SECRET_CLIPBOARD_99 "
                + "pin=9876 "
                + "Authorization: Bearer ya29.HDR_SECRET_88 "
                + "pem=" + pem + " "
                + "ctrl=A\u0000\u0007\u001BB "
                + "ver=1.2.3 ts=2026-12-19T12:34:56.789Z";

        RedactionResult scrubbed = SanitizedJsonLogger.redactSensitiveText(sample);
        assertTrue(scrubbed.getRedactionCount() >= 14, "multiple redactions counted");
        String[] sentinels = {
            "ya29.SUPER_SECRET_OAUTH_99",
            "dXNlcjpwYXNzd29yZA==",
            "eyJhbGciOiJIUzI1NiJ9",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6y",
            "alice@example.com",
            "AA:BB:CC:DD:EE:FF",
            "aa-bb-cc-dd-ee-ff",
            "192.168.1.42",
            "fe80::1%12",
            "fe80::abcd:1234",
            hex64,
            "hunter2",
            "ya29.abc123",
            "SECRET_CLIPBOARD_99",
            "9876",
            "ya29.HDR_SECRET_88",
            "MC4CAQAwBQYDK2VwBCIEISECRETKEYDATA",
            "\u0000",
            "\u0007",
            "\u001B"
        };
        for (String sentinel : sentinels) {
            assertFalse(scrubbed.getText().contains(sentinel), "sentinel removed: " + sentinel);
        }
        assertTrue(scrubbed.getText().contains("[REDACTED_TOKEN]"), "token marker present");
        assertTrue(scrubbed.getText().contains("[REDACTED_JWT]"), "jwt marker present");
        assertTrue(scrubbed.getText().contains("[REDACTED_EMAIL]"), "email marker present");
        assertTrue(scrubbed.getText().contains("[REDACTED_MAC]"), "mac marker present");
        assertTrue(scrubbed.getText().contains("[REDACTED_IP]"), "ip marker present");
        assertTrue(scrubbed.getText().contains("[REDACTED_HEX]"), "hex marker present");
        assertTrue(scrubbed.getText().contains("[REDACTED_PEM]"), "pem marker present");
        assertTrue(scrubbed.getText().contains("ver=1.2.3"), "semver preserved");
        assertTrue(scrubbed.getText().contains("2026-12-19T12:34:56.789Z"), "timestamp preserved");

        RedactionResult secondPass = SanitizedJsonLogger.redactSensitiveText(scrubbed.getText());
        assertEquals(0, secondPass.getRedactionCount(), "redaction idempotent");
        assertEquals(scrubbed.getText(), secondPass.getText(), "redaction stable on re-scrub");

        RedactionResult unclosedRes = SanitizedJsonLogger.redactSensitiveText(unclosedPem);
        assertFalse(unclosedRes.getText().contains("TRAILING_SECRET_MATERIAL"), "unclosed PEM scrubbed");
        assertTrue(unclosedRes.getText().contains("[REDACTED_PEM]"), "unclosed PEM marker");

        assertEquals("\"a\\\"b\\\\c\\n\\u0007\"",
                SanitizedJsonLogger.escapeJsonString("a\"b\\c\n\u0007"),
                "RFC 8259 string escaping");

        expectThrows(
                IllegalArgumentException.class,
                () -> LogRecord.builder(Level.INFO, Component.AUTH, EventCode.POLICY_VIOLATION)
                        .sessionTag("alice@example.com")
                        .build(),
                "non-hex sessionTag rejected");
        expectThrows(
                IllegalArgumentException.class,
                () -> LogRecord.builder(Level.INFO, Component.AUTH, EventCode.POLICY_VIOLATION)
                        .sessionTag("ABCDEF01")
                        .build(),
                "uppercase sessionTag rejected in LogRecord");
        expectThrows(
                IllegalArgumentException.class,
                () -> LogRecord.builder(Level.INFO, Component.CODEC, EventCode.SESSION_STREAMING)
                        .frameCount(-1L)
                        .build(),
                "negative frameCount rejected");
    }

    private static void testSanitizedJsonLoggerRotationAgeAndExport() throws IOException {
        Path tempRoot = Files.createTempDirectory("modorid-secux-log-");
        try {
            String[] badStems = {"../evil", "a/b", "a\\b", "", null, "bad.stem"};
            for (String bad : badStems) {
                expectThrows(
                        IllegalArgumentException.class,
                        () -> new SanitizedJsonLogger(tempRoot, bad, 512L, 3, 60_000L),
                        "invalid fileStem rejected: " + bad);
            }

            // Rotation: maxFileBytes=256, maxFiles=3, 30 records.
            Path rotateDir = tempRoot.resolve("rotate");
            AtomicLong clock = new AtomicLong(1_797_683_696_000L);
            SanitizedJsonLogger rotating =
                    new SanitizedJsonLogger(rotateDir, "modorid", 256L, 3, 86_400_000L, clock::get);
            for (int i = 0; i < 30; i++) {
                LogRecord rec = LogRecord.builder(Level.INFO, Component.TRANSPORT, EventCode.SESSION_STREAMING)
                        .tsEpochMillis(clock.getAndAdd(100L))
                        .protocolVersion(1)
                        .codec(CodecTag.H264)
                        .heartbeatSeq(i)
                        .rttMs(12L)
                        .sessionTag("0123456789abcdef")
                        .build();
                rotating.log(rec);
            }
            List<Path> files = rotating.listLogFilesOldestFirst();
            assertTrue(files.size() <= 3 && files.size() >= 1, "rotated file count <= 3");
            for (Path file : files) {
                assertTrue(Files.size(file) <= 256L, "rotated file size <= 256 bytes");
            }
            ExportResult rotatedExport = rotating.exportSanitized();
            assertTrue(rotatedExport.getRecordCount() >= 1, "rotated export contains retained records");
            assertEquals(0, rotatedExport.getDroppedLineCount(), "clean rotated records not dropped");
            assertTrue(rotatedExport.getJsonl().contains("\"heartbeat_seq\":29"),
                    "newest record retained");
            assertFalse(rotatedExport.getJsonl().contains("\"heartbeat_seq\":0"),
                    "oldest record evicted");

            // Pre-export re-scrubbing & poisoned line dropping.
            Path poisonDir = tempRoot.resolve("poison");
            SanitizedJsonLogger poisonLogger =
                    new SanitizedJsonLogger(poisonDir, "diag", 4096L, 3, 86_400_000L, clock::get);
            poisonLogger.log(LogRecord.builder(Level.INFO, Component.BIOMETRIC, EventCode.BIOMETRIC_BLOCKED)
                    .tsEpochMillis(clock.get())
                    .sessionTag("deadbeef")
                    .errorCode("USER_CANCELLED")
                    .build());
            Path active = poisonDir.resolve("diag.jsonl");
            String poisonedLines = ""
                    + "{\"ts\":\"2026-12-19T12:00:00.000Z\",\"level\":\"WARN\",\"component\":\"auth\",\"event\":\"policy_violation\",\"oauth_token\":\"ya29.POISON_OAUTH\"}\n"
                    + "{\"ts\":\"2026-12-19T12:00:01.000Z\",\"level\":\"WARN\",\"component\":\"auth\",\"event\":\"policy_violation\",\"email\":\"poison@example.com\"}\n"
                    + "{\"ts\":\"2026-12-19T12:00:02.000Z\",\"level\":\"WARN\",\"component\":\"clipboard\",\"event\":\"clipboard_sync_dropped\",\"clipboard_text\":\"POISON_CLIPBOARD\"}\n"
                    + "{\"ts\":\"2026-12-19T12:00:03.000Z\",\"level\":\"INFO\",\"component\":\"ui\",\"event\":\"log_exported\",\"ts\":\"2026-12-19T12:00:03.000Z\"}\n"
                    + "NOT_JSON_POISON_LINE\n"
                    + "{\"ts\":\"2026-12-19T12:00:04.000Z\",\"level\":\"ERROR\",\"component\":\"transport\",\"event\":\"transport_error\",\"error_code\":\"Bearer ya29.ERR_SECRET_42\"}\n";
            Files.writeString(active, poisonedLines, StandardCharsets.UTF_8, StandardOpenOption.APPEND);

            ExportResult export = poisonLogger.exportSanitized();
            assertEquals(2, export.getRecordCount(), "valid + re-scrubbed lines exported");
            assertEquals(5, export.getDroppedLineCount(), "all 5 poisoned/malformed lines dropped");
            assertTrue(export.getRedactionCount() >= 1, "secret in error_code re-scrubbed");
            String[] poisonedSentinels = {
                "ya29.POISON_OAUTH",
                "poison@example.com",
                "POISON_CLIPBOARD",
                "NOT_JSON_POISON_LINE",
                "ya29.ERR_SECRET_42",
                "oauth_token",
                "clipboard_text"
            };
            for (String sentinel : poisonedSentinels) {
                assertFalse(export.getJsonl().contains(sentinel),
                        "export omits poisoned sentinel: " + sentinel);
            }
            assertTrue(export.getJsonl().contains("\"biometric_blocked\""), "valid event kept");

            // Age pruning.
            Path ageDir = tempRoot.resolve("age");
            long now = 1_797_683_696_000L;
            SanitizedJsonLogger ageLogger =
                    new SanitizedJsonLogger(ageDir, "app", 4096L, 3, 10_000L, () -> now);
            ageLogger.log(LogRecord.builder(Level.INFO, Component.LOGGING, EventCode.LOG_ROTATED)
                    .tsEpochMillis(now)
                    .build());
            Path expired = ageDir.resolve("app.1.jsonl");
            Files.writeString(expired,
                    "{\"ts\":\"2026-12-19T12:00:00.000Z\",\"level\":\"INFO\",\"component\":\"logging\",\"event\":\"log_rotated\"}\n",
                    StandardCharsets.UTF_8);
            Files.setLastModifiedTime(expired, FileTime.fromMillis(now - 20_000L));

            int pruned = ageLogger.pruneExpired(now);
            assertEquals(1, pruned, "expired rotated file pruned");
            assertFalse(Files.exists(expired), "expired file removed");
            assertTrue(Files.exists(ageDir.resolve("app.jsonl")), "fresh active file retained");

            assertFalse(ageLogger.toString().contains(ageDir.toString()),
                    "logger toString omits directory path");
        } finally {
            deleteRecursively(tempRoot);
        }
    }

    private static void testClipboardSyncPolicy() {
        ClipboardSyncPolicy policy = new ClipboardSyncPolicy();
        assertFalse(policy.isEnabled(), "clipboard sync disabled by default");

        String secretSentinel = "MY_SUPER_PRIVATE_CLIPBOARD_TEXT_77";
        SanitizedClipboardResult disabledOut =
                policy.prepareOutgoingText(ClipboardSyncPolicy.MIME_TEXT_PLAIN, secretSentinel);
        assertFalse(disabledOut.isAccepted(), "outgoing blocked when disabled");
        assertEquals(ClipboardSyncPolicy.DROP_DISABLED, disabledOut.getDropReason(), "DROP_DISABLED out");
        assertNull(disabledOut.getUtf8Bytes(), "no bytes when dropped");

        SanitizedClipboardResult disabledIn =
                policy.prepareIncomingBytes(secretSentinel.getBytes(StandardCharsets.UTF_8));
        assertFalse(disabledIn.isAccepted(), "incoming blocked when disabled");
        assertEquals(ClipboardSyncPolicy.DROP_DISABLED, disabledIn.getDropReason(), "DROP_DISABLED in");

        policy.setEnabled(true);
        assertTrue(policy.isEnabled(), "clipboard sync enabled after opt-in");

        String[] badMimes = {"image/png", "text/html", "text/uri-list", "application/octet-stream", null};
        for (String mime : badMimes) {
            SanitizedClipboardResult res = policy.prepareOutgoingText(mime, "hello");
            assertFalse(res.isAccepted(), "non-text MIME rejected: " + mime);
            assertEquals(ClipboardSyncPolicy.DROP_NON_TEXT_MIME, res.getDropReason(),
                    "DROP_NON_TEXT_MIME for " + mime);
        }

        assertEquals(ClipboardSyncPolicy.DROP_EMPTY,
                policy.prepareOutgoingText("text/plain", "").getDropReason(),
                "empty outgoing rejected");
        assertEquals(ClipboardSyncPolicy.DROP_EMPTY,
                policy.prepareIncomingBytes(new byte[0]).getDropReason(),
                "empty incoming rejected");
        assertEquals(ClipboardSyncPolicy.DROP_EMPTY,
                policy.prepareIncomingBytes(null).getDropReason(),
                "null incoming rejected");

        SanitizedClipboardResult stripped =
                policy.prepareOutgoingText("text/plain", "hi\u0000\u0007\u007F\n\tthere");
        assertTrue(stripped.isAccepted(), "control chars stripped safely on outgoing");
        assertEquals("hi\n\tthere",
                new String(stripped.getUtf8Bytes(), StandardCharsets.UTF_8),
                "expected stripped outgoing text");

        assertEquals(ClipboardSyncPolicy.DROP_EMPTY_AFTER_STRIP,
                policy.prepareOutgoingText("text/plain", "\u0000\u0001\u007F").getDropReason(),
                "empty after strip rejected");
        assertEquals(ClipboardSyncPolicy.DROP_INVALID_UTF8,
                policy.prepareOutgoingText("text/plain", "bad\uD800pair").getDropReason(),
                "unpaired high surrogate rejected");
        assertEquals(ClipboardSyncPolicy.DROP_INVALID_UTF8,
                policy.prepareOutgoingText("text/plain", "bad\uDC00pair").getDropReason(),
                "unpaired low surrogate rejected");

        assertEquals(ClipboardSyncPolicy.DROP_BINARY_REJECTED,
                policy.prepareIncomingBytes(new byte[] {'h', 'i', 0x00, '!'}).getDropReason(),
                "NUL byte rejected on incoming");
        assertEquals(ClipboardSyncPolicy.DROP_BINARY_REJECTED,
                policy.prepareIncomingBytes(new byte[] {'h', 'i', 0x07, '!'}).getDropReason(),
                "control byte rejected on incoming");
        assertEquals(ClipboardSyncPolicy.DROP_INVALID_UTF8,
                policy.prepareIncomingBytes(new byte[] {(byte) 0xFF, (byte) 0xFE}).getDropReason(),
                "invalid UTF-8 rejected on incoming");

        String exactMax = "a".repeat(ClipboardSyncPolicy.MAX_CLIPBOARD_BYTES);
        String overMax = "a".repeat(ClipboardSyncPolicy.MAX_CLIPBOARD_BYTES + 1);
        assertTrue(policy.prepareOutgoingText("text/plain", exactMax).isAccepted(),
                "65536 bytes accepted outgoing");
        assertEquals(ClipboardSyncPolicy.DROP_EXCEEDS_MAX_BYTES,
                policy.prepareOutgoingText("text/plain", overMax).getDropReason(),
                "65537 bytes rejected outgoing");
        assertTrue(policy.prepareIncomingBytes(exactMax.getBytes(StandardCharsets.UTF_8)).isAccepted(),
                "65536 bytes accepted incoming");
        assertEquals(ClipboardSyncPolicy.DROP_EXCEEDS_MAX_BYTES,
                policy.prepareIncomingBytes(overMax.getBytes(StandardCharsets.UTF_8)).getDropReason(),
                "65537 bytes rejected incoming");

        SanitizedClipboardResult accepted = policy.prepareOutgoingText("text/plain", secretSentinel);
        assertTrue(accepted.isAccepted(), "valid opted-in text accepted");
        assertFalse(policy.toString().contains(secretSentinel), "policy toString never leaks text");
        assertFalse(accepted.toString().contains(secretSentinel), "result toString never leaks text");

        byte[] copy = accepted.getUtf8Bytes();
        copy[0] = 'X';
        assertEquals(secretSentinel,
                new String(accepted.getUtf8Bytes(), StandardCharsets.UTF_8),
                "defensive copy isolates internal buffer");
        accepted.wipe();
        for (byte b : accepted.getUtf8Bytes()) {
            assertEquals((byte) 0, b, "wiped buffer zeroed");
        }
    }

    private static void deleteRecursively(Path root) throws IOException {
        if (!Files.exists(root)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(root)) {
            List<Path> sorted = walk.sorted(Comparator.reverseOrder()).toList();
            for (Path path : sorted) {
                Files.deleteIfExists(path);
            }
        }
    }

    private static void assertTrue(boolean condition, String label) {
        checks++;
        if (!condition) {
            throw new AssertionError("Expected true: " + label);
        }
    }

    private static void assertFalse(boolean condition, String label) {
        checks++;
        if (condition) {
            throw new AssertionError("Expected false: " + label);
        }
    }

    private static void assertNull(Object value, String label) {
        checks++;
        if (value != null) {
            throw new AssertionError("Expected null (" + label + "), got: " + value);
        }
    }

    private static void assertEquals(Object expected, Object actual, String label) {
        checks++;
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError(
                    "Mismatch for " + label + ": expected=" + expected + ", actual=" + actual);
        }
    }

    private static void expectThrows(
            Class<? extends Throwable> expectedType, Runnable action, String label) {
        checks++;
        try {
            action.run();
        } catch (Throwable ex) {
            if (expectedType.isInstance(ex)) {
                return;
            }
            throw new AssertionError(
                    "Wrong exception for " + label + ": expected=" + expectedType.getSimpleName()
                            + ", got=" + ex.getClass().getSimpleName(),
                    ex);
        }
        throw new AssertionError("Expected exception " + expectedType.getSimpleName() + ": " + label);
    }
}
