package dev.modorid.app;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * RFC 5869 HKDF-SHA256 rotating BLE discovery beacon generator and matcher ({@code CON-02},
 * {@code T-04}).
 *
 * <p>Derivation matches Rust {@code modorid-discovery::beacon} byte-for-byte:
 * <ul>
 *   <li>{@code salt = "modorid-ble-beacon-v1"} (US-ASCII)</li>
 *   <li>{@code IKM = 32-byte paired BLE derivation secret}</li>
 *   <li>{@code PRK = HMAC-SHA256(salt, IKM)}</li>
 *   <li>{@code info = big_endian_u64(floor(unix_epoch_secs / 300))}</li>
 *   <li>{@code token = HMAC-SHA256(PRK, info || 0x01)[0..8]}</li>
 * </ul>
 *
 * <p>Pure JDK 17 implementation with zero {@code android.*} dependencies.
 */
public final class RotatingBleToken {
    public static final String BLE_SERVICE_UUID_STRING = "6d6f646f-7269-6431-8000-00805f9b34fb";

    /** 128-bit {@link #BLE_SERVICE_UUID_STRING} in BLE advertising little-endian byte order. */
    public static final byte[] BLE_SERVICE_UUID_LE = new byte[] {
            (byte) 0xfb, 0x34, (byte) 0x9b, 0x5f, (byte) 0x80, 0x00, 0x00, (byte) 0x80,
            0x31, 0x64, 0x69, 0x72, 0x6f, 0x64, 0x6f, 0x6d
    };

    public static final byte[] BLE_DOMAIN_TAG =
            "modorid-ble-beacon-v1".getBytes(StandardCharsets.US_ASCII);

    public static final int SECRET_LEN = 32;
    public static final int TOKEN_LEN = 8;
    public static final long ROTATION_WINDOW_SECS = 300L;

    // Private immutable copies guard internal crypto and framing even if callers mutate public arrays.
    private static final byte[] INTERNAL_UUID_LE = BLE_SERVICE_UUID_LE.clone();
    private static final byte[] INTERNAL_DOMAIN_TAG = BLE_DOMAIN_TAG.clone();
    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();

    private final byte[] secret;
    private boolean cleared;

    public RotatingBleToken(byte[] secret32) {
        if (secret32 == null || secret32.length != SECRET_LEN) {
            throw new IllegalArgumentException(
                    "BLE derivation secret must be exactly " + SECRET_LEN + " bytes");
        }
        this.secret = secret32.clone();
        this.cleared = false;
    }

    static byte[] serviceUuidLeCopy() {
        return INTERNAL_UUID_LE.clone();
    }

    /** Computes the discrete 300-second rotation bucket for a non-negative Unix timestamp. */
    public static long bucketForEpoch(long unixEpochSecs) {
        if (unixEpochSecs < 0L) {
            throw new IllegalArgumentException("unixEpochSecs must be non-negative");
        }
        return Math.floorDiv(unixEpochSecs, ROTATION_WINDOW_SECS);
    }

    /** Derives the 8-byte truncated rotating beacon token for {@code unixEpochSecs}. */
    public byte[] deriveForEpoch(long unixEpochSecs) {
        return deriveForBucket(bucketForEpoch(unixEpochSecs));
    }

    /** Derives the 8-byte truncated rotating beacon token for a non-negative rotation bucket. */
    public synchronized byte[] deriveForBucket(long bucket) {
        if (bucket < 0L) {
            throw new IllegalArgumentException("bucket must be non-negative");
        }
        requireNotCleared();
        return deriveTokenInternal(bucket);
    }

    /**
     * Checks {@code candidate8} against buckets {@code [bucket - 1, bucket, bucket + 1]} (skipping
     * negative buckets and avoiding overflow) without early exit, using constant-time byte
     * equality ({@link MessageDigest#isEqual(byte[], byte[])}).
     */
    public synchronized boolean matchesWithSkew(byte[] candidate8, long unixEpochSecs) {
        long bucket = bucketForEpoch(unixEpochSecs);
        requireNotCleared();
        if (candidate8 == null || candidate8.length != TOKEN_LEN) {
            return false;
        }
        boolean matched = false;
        if (bucket > 0L) {
            matched |= checkBucketConstantTime(bucket - 1L, candidate8);
        }
        matched |= checkBucketConstantTime(bucket, candidate8);
        if (bucket < Long.MAX_VALUE) {
            matched |= checkBucketConstantTime(bucket + 1L, candidate8);
        }
        return matched;
    }

    /** Wipes the secret material in memory and prevents further token derivations. */
    public synchronized void clear() {
        Arrays.fill(secret, (byte) 0);
        cleared = true;
    }

    public synchronized boolean isCleared() {
        return cleared;
    }

    @Override
    public String toString() {
        // Omit secret bytes and derived token history per T-08.
        return "RotatingBleToken{windowSecs=" + ROTATION_WINDOW_SECS
                + ", cleared=" + isCleared() + "}";
    }

    public static String toHex(byte[] bytes) {
        Objects.requireNonNull(bytes, "bytes");
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = HEX_DIGITS[v >>> 4];
            out[i * 2 + 1] = HEX_DIGITS[v & 0x0F];
        }
        return new String(out);
    }

    /**
     * Formats an 8-byte token as a shortened UI identifier ({@code "a1b2-c3d4"}) using only the
     * first two and last two bytes.
     */
    public static String toShortDisplayId(byte[] token8) {
        if (token8 == null || token8.length != TOKEN_LEN) {
            throw new IllegalArgumentException(
                    "token must be exactly " + TOKEN_LEN + " bytes");
        }
        return String.format(
                Locale.ROOT,
                "%02x%02x-%02x%02x",
                token8[0] & 0xFF,
                token8[1] & 0xFF,
                token8[6] & 0xFF,
                token8[7] & 0xFF);
    }

    private boolean checkBucketConstantTime(long bucket, byte[] candidate8) {
        byte[] expected = deriveTokenInternal(bucket);
        try {
            return MessageDigest.isEqual(expected, candidate8);
        } finally {
            Arrays.fill(expected, (byte) 0);
        }
    }

    private byte[] deriveTokenInternal(long bucket) {
        byte[] prk = null;
        byte[] expandInput = new byte[9];
        byte[] okm = null;
        try {
            prk = hmacSha256(INTERNAL_DOMAIN_TAG, secret);
            writeLongBigEndian(bucket, expandInput);
            expandInput[8] = 0x01;
            okm = hmacSha256(prk, expandInput);
            return Arrays.copyOf(okm, TOKEN_LEN);
        } finally {
            if (prk != null) {
                Arrays.fill(prk, (byte) 0);
            }
            Arrays.fill(expandInput, (byte) 0);
            if (okm != null) {
                Arrays.fill(okm, (byte) 0);
            }
        }
    }

    private void requireNotCleared() {
        if (cleared) {
            throw new IllegalStateException("RotatingBleToken has been cleared");
        }
    }

    private static void writeLongBigEndian(long value, byte[] dest) {
        for (int i = 7; i >= 0; i--) {
            dest[i] = (byte) (value & 0xFFL);
            value >>>= 8;
        }
    }

    private static byte[] hmacSha256(byte[] key, byte[] message) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(key, HMAC_ALGORITHM));
            return mac.doFinal(message);
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("HmacSHA256 unavailable in JCA runtime", e);
        }
    }
}
