package dev.modorid.app;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * Legacy BLE advertising packet builder, parser, and privacy auditor ({@code CON-02}, {@code T-04}).
 *
 * <p>Emits exactly 29 bytes ({@code <= 31} legacy limit) carrying ONLY:
 * <ul>
 *   <li>AD 1 (3 bytes): Flags ({@code 0x02, 0x01, 0x06})</li>
 *   <li>AD 2 (26 bytes): Service Data 128-bit UUID ({@code 0x19, 0x21, <16-byte LE UUID>, <8-byte token>})</li>
 * </ul>
 *
 * <p>Zero email, static device name, TX power, manufacturer data, static MAC, or raw secret bytes.
 * Pure JDK 17 implementation with zero {@code android.*} dependencies.
 */
public final class BleAdvertisementBuilder {
    public static final int MAX_LEGACY_ADV_BYTES = 31;
    public static final int EXPECTED_PAYLOAD_LEN = 29;

    public static final int AD_TYPE_FLAGS = 0x01;
    public static final int AD_TYPE_SHORT_LOCAL_NAME = 0x08;
    public static final int AD_TYPE_COMPLETE_LOCAL_NAME = 0x09;
    public static final int AD_TYPE_TX_POWER_LEVEL = 0x0A;
    public static final int AD_TYPE_SERVICE_DATA_128 = 0x21;
    public static final int AD_TYPE_MANUFACTURER_DATA = 0xFF;

    public static final byte FLAGS_VALUE = 0x06;
    private static final int SERVICE_DATA_AD_LEN = 25; // 1 (type) + 16 (UUID) + 8 (token)
    private static final int UUID_LEN = 16;
    private static final int SECRET_SLICE_LEN = 8;

    private BleAdvertisementBuilder() {
    }

    /** Builds the canonical 29-byte legacy BLE advertisement carrying {@code token8}. */
    public static byte[] buildPayload(byte[] token8) {
        if (token8 == null || token8.length != RotatingBleToken.TOKEN_LEN) {
            throw new IllegalArgumentException(
                    "BLE token must be exactly " + RotatingBleToken.TOKEN_LEN + " bytes");
        }
        byte[] uuidLe = RotatingBleToken.serviceUuidLeCopy();
        byte[] payload = new byte[EXPECTED_PAYLOAD_LEN];
        payload[0] = 0x02;
        payload[1] = AD_TYPE_FLAGS;
        payload[2] = FLAGS_VALUE;
        payload[3] = (byte) SERVICE_DATA_AD_LEN;
        payload[4] = AD_TYPE_SERVICE_DATA_128;
        System.arraycopy(uuidLe, 0, payload, 5, UUID_LEN);
        System.arraycopy(token8, 0, payload, 5 + UUID_LEN, RotatingBleToken.TOKEN_LEN);
        return payload;
    }

    /**
     * Parses a legacy BLE AD payload using a bounds-checked LTV walker.
     *
     * @return a defensive clone of the 8-byte rotating token iff {@code adPayload} is well-formed
     *         ({@code <= 31} bytes with no zero-length or truncated records) and contains exactly
     *         one {@code 0x21} Service Data record of length {@code 25} matching Modorid's 128-bit
     *         UUID; {@code null} otherwise
     */
    public static byte[] parseServiceData(byte[] adPayload) {
        if (adPayload == null || adPayload.length == 0 || adPayload.length > MAX_LEGACY_ADV_BYTES) {
            return null;
        }
        byte[] expectedUuid = RotatingBleToken.serviceUuidLeCopy();
        byte[] matchedToken = null;
        int offset = 0;
        while (offset < adPayload.length) {
            int fieldLen = adPayload[offset] & 0xFF;
            if (fieldLen == 0) {
                return null;
            }
            int nextOffset = offset + 1 + fieldLen;
            if (nextOffset > adPayload.length) {
                return null;
            }
            int adType = adPayload[offset + 1] & 0xFF;
            int valueStart = offset + 2;
            if (adType == AD_TYPE_SERVICE_DATA_128 && fieldLen == SERVICE_DATA_AD_LEN) {
                byte[] uuidCandidate = Arrays.copyOfRange(adPayload, valueStart, valueStart + UUID_LEN);
                if (MessageDigest.isEqual(uuidCandidate, expectedUuid)) {
                    if (matchedToken != null) {
                        // Reject ambiguous duplicate Modorid service data records.
                        return null;
                    }
                    matchedToken = Arrays.copyOfRange(
                            adPayload,
                            valueStart + UUID_LEN,
                            valueStart + UUID_LEN + RotatingBleToken.TOKEN_LEN);
                }
            }
            offset = nextOffset;
        }
        return matchedToken;
    }

    /**
     * Enforces {@code CON-02} / {@code T-04}: rejects oversized/malformed packets, identifying AD
     * types ({@code 0x08}, {@code 0x09}, {@code 0x0A}, {@code 0xFF}), any 8-byte slice of
     * {@code rawSecret}, and any non-empty forbidden marker (case-insensitive ASCII or 6-byte MAC).
     *
     * @throws SecurityException if any privacy or framing violation is detected
     */
    public static void auditNoStaticPii(
            byte[] adPayload, byte[] rawSecret, String... forbiddenMarkers) {
        if (adPayload == null) {
            throw new SecurityException("BLE advertisement payload is null");
        }
        if (adPayload.length > MAX_LEGACY_ADV_BYTES) {
            throw new SecurityException(
                    "BLE advertisement exceeds legacy 31-byte limit: " + adPayload.length);
        }

        int offset = 0;
        while (offset < adPayload.length) {
            int fieldLen = adPayload[offset] & 0xFF;
            if (fieldLen == 0) {
                throw new SecurityException("BLE advertisement contains zero-length AD record");
            }
            int nextOffset = offset + 1 + fieldLen;
            if (nextOffset > adPayload.length) {
                throw new SecurityException("BLE advertisement contains truncated AD record");
            }
            int adType = adPayload[offset + 1] & 0xFF;
            if (adType == AD_TYPE_SHORT_LOCAL_NAME
                    || adType == AD_TYPE_COMPLETE_LOCAL_NAME
                    || adType == AD_TYPE_TX_POWER_LEVEL
                    || adType == AD_TYPE_MANUFACTURER_DATA) {
                throw new SecurityException(
                        String.format("forbidden BLE AD type 0x%02X detected", adType));
            }
            offset = nextOffset;
        }

        if (rawSecret != null && rawSecret.length > 0) {
            if (rawSecret.length >= SECRET_SLICE_LEN) {
                for (int i = 0; i <= rawSecret.length - SECRET_SLICE_LEN; i++) {
                    if (containsBytes(adPayload, rawSecret, i, SECRET_SLICE_LEN)) {
                        throw new SecurityException(
                                "BLE advertisement leaks an 8-byte slice of raw secret");
                    }
                }
            } else if (containsBytes(adPayload, rawSecret, 0, rawSecret.length)) {
                throw new SecurityException("BLE advertisement leaks raw secret bytes");
            }
        }

        if (forbiddenMarkers != null) {
            for (String marker : forbiddenMarkers) {
                if (marker == null || marker.isEmpty()) {
                    continue;
                }
                byte[] markerAscii = marker.getBytes(StandardCharsets.US_ASCII);
                if (containsAsciiIgnoreCase(adPayload, markerAscii)) {
                    throw new SecurityException(
                            "BLE advertisement leaks forbidden static marker");
                }
                byte[] macBytes = tryParseMacBytes(marker);
                if (macBytes != null && containsBytes(adPayload, macBytes, 0, macBytes.length)) {
                    throw new SecurityException(
                            "BLE advertisement leaks forbidden binary MAC address");
                }
            }
        }
    }

    private static boolean containsBytes(
            byte[] haystack, byte[] needle, int needleOffset, int needleLen) {
        if (needleLen == 0 || needleLen > haystack.length) {
            return false;
        }
        for (int i = 0; i <= haystack.length - needleLen; i++) {
            boolean match = true;
            for (int j = 0; j < needleLen; j++) {
                if (haystack[i + j] != needle[needleOffset + j]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsAsciiIgnoreCase(byte[] haystack, byte[] needle) {
        if (needle.length == 0 || needle.length > haystack.length) {
            return false;
        }
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            boolean match = true;
            for (int j = 0; j < needle.length; j++) {
                if (asciiLower(haystack[i + j]) != asciiLower(needle[j])) {
                    match = false;
                    break;
                }
            }
            if (match) {
                return true;
            }
        }
        return false;
    }

    private static int asciiLower(byte value) {
        int b = value & 0xFF;
        return (b >= 'A' && b <= 'Z') ? (b + 32) : b;
    }

    private static byte[] tryParseMacBytes(String candidate) {
        if (candidate.length() != 17) {
            return null;
        }
        char sep = candidate.charAt(2);
        if (sep != ':' && sep != '-') {
            return null;
        }
        byte[] mac = new byte[6];
        for (int i = 0; i < 6; i++) {
            int base = i * 3;
            if (i < 5 && candidate.charAt(base + 2) != sep) {
                return null;
            }
            int hi = Character.digit(candidate.charAt(base), 16);
            int lo = Character.digit(candidate.charAt(base + 1), 16);
            if (hi < 0 || lo < 0) {
                return null;
            }
            mac[i] = (byte) ((hi << 4) | lo);
        }
        return mac;
    }
}
