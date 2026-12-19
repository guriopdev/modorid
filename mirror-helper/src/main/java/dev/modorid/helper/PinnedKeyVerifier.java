package dev.modorid.helper;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Pure-Java Ed25519 pinned-key verifier matching Rust {@code modorid-transport::crypto}
 * ({@code T-02}, {@code CON-03}).
 *
 * <p>Validates strict 44-byte RFC 8410 SubjectPublicKeyInfo (SPKI) DER encodings, compares pinned
 * and revoked keys in constant time via {@link MessageDigest#isEqual(byte[], byte[])} with revoked
 * keys always overriding pinned keys, and computes 8-byte SHA-256 key fingerprints.
 *
 * <p><strong>Android API note:</strong> Standard JCA {@code "Ed25519"} requires JDK 15+ and
 * Android API 33+ (Android 13+). When Phase 3 introduces Gradle for {@code minSdk = 26}, devices
 * running API 26&ndash;32 will require a bundled JCA provider (such as Conscrypt, BouncyCastle, or
 * Tink) to execute {@link #verifyEd25519Signature(byte[], byte[], byte[])}.
 */
public final class PinnedKeyVerifier implements TransportContracts.KeyPinVerifier {
    public static final int ED25519_PUBLIC_KEY_LEN = 32;
    public static final int ED25519_SPKI_LEN = 44;
    public static final int ED25519_SIGNATURE_LEN = 64;
    public static final int FINGERPRINT_LEN = 8;

    /**
     * Exact 12-byte RFC 8410 Section 3 DER prefix for an Ed25519 SubjectPublicKeyInfo:
     * {@code SEQUENCE (42) { SEQUENCE (5) { OID 1.3.101.112 }, BIT STRING (33, 0 unused) }}.
     */
    private static final byte[] ED25519_SPKI_PREFIX = new byte[] {
            0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00
    };

    private final List<byte[]> pinnedKeys;
    private final List<byte[]> revokedKeys;

    public PinnedKeyVerifier(Collection<byte[]> pinnedKeys) {
        this(pinnedKeys, Collections.emptyList());
    }

    public PinnedKeyVerifier(Collection<byte[]> pinnedKeys, Collection<byte[]> revokedKeys) {
        this.pinnedKeys = copyAndValidateKeys(pinnedKeys, "pinnedKeys");
        this.revokedKeys = copyAndValidateKeys(revokedKeys, "revokedKeys");
    }

    public static PinnedKeyVerifier fromPeerKeyStore(TransportContracts.PeerKeyStore store) {
        Objects.requireNonNull(store, "store");
        return new PinnedKeyVerifier(store.loadPinnedPeerKeys(), store.loadRevokedPeerKeys());
    }

    /** Fails closed if no peer keys are pinned. */
    public PinnedKeyVerifier requireNonEmpty() {
        if (pinnedKeys.isEmpty()) {
            throw new IllegalStateException("pinned Ed25519 key set must not be empty");
        }
        return this;
    }

    /**
     * Extracts the raw 32-byte Ed25519 public key from a strict 44-byte RFC 8410 SPKI DER array.
     *
     * @throws IllegalArgumentException if {@code spkiDer} is null, wrong length, or carries a
     *                                  non-Ed25519/malformed prefix (e.g., RSA or ECDSA)
     */
    public static byte[] extractRawEd25519Key(byte[] spkiDer) {
        if (spkiDer == null || spkiDer.length != ED25519_SPKI_LEN) {
            throw new IllegalArgumentException(
                    "invalid Ed25519 SPKI DER length: "
                            + (spkiDer == null ? "null" : spkiDer.length));
        }
        byte[] prefix = new byte[ED25519_SPKI_PREFIX.length];
        System.arraycopy(spkiDer, 0, prefix, 0, ED25519_SPKI_PREFIX.length);
        if (!MessageDigest.isEqual(prefix, ED25519_SPKI_PREFIX)) {
            throw new IllegalArgumentException("invalid RFC 8410 Ed25519 SPKI DER prefix");
        }
        byte[] raw = new byte[ED25519_PUBLIC_KEY_LEN];
        System.arraycopy(spkiDer, ED25519_SPKI_PREFIX.length, raw, 0, ED25519_PUBLIC_KEY_LEN);
        return raw;
    }

    /** Wraps a raw 32-byte Ed25519 public key into canonical 44-byte RFC 8410 SPKI DER. */
    public static byte[] toSpkiDer(byte[] rawEd25519Pub32) {
        validateRawKeyLength(rawEd25519Pub32, "rawEd25519Pub32");
        byte[] spki = new byte[ED25519_SPKI_LEN];
        System.arraycopy(ED25519_SPKI_PREFIX, 0, spki, 0, ED25519_SPKI_PREFIX.length);
        System.arraycopy(
                rawEd25519Pub32, 0, spki, ED25519_SPKI_PREFIX.length, ED25519_PUBLIC_KEY_LEN);
        return spki;
    }

    /** Computes the 8-byte truncated {@code SHA-256} fingerprint matching Rust. */
    public static byte[] keyIdFingerprint(byte[] rawEd25519Pub32) {
        validateRawKeyLength(rawEd25519Pub32, "rawEd25519Pub32");
        byte[] digest = sha256(rawEd25519Pub32);
        byte[] fp = new byte[FINGERPRINT_LEN];
        System.arraycopy(digest, 0, fp, 0, FINGERPRINT_LEN);
        return fp;
    }

    /**
     * Verifies a detached Ed25519 signature using standard JCA {@code "Ed25519"} (fails closed).
     *
     * <p>Requires JDK 15+ or Android API 33+ unless a bundled JCA provider is registered (planned
     * in Phase 3/4 for Android API 26&ndash;32).
     */
    public static boolean verifyEd25519Signature(
            byte[] rawEd25519Pub32, byte[] message, byte[] signature) {
        if (rawEd25519Pub32 == null
                || message == null
                || signature == null
                || rawEd25519Pub32.length != ED25519_PUBLIC_KEY_LEN
                || signature.length != ED25519_SIGNATURE_LEN) {
            return false;
        }
        try {
            byte[] spki = toSpkiDer(rawEd25519Pub32);
            KeyFactory keyFactory = KeyFactory.getInstance("Ed25519");
            PublicKey publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(spki));
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(publicKey);
            verifier.update(message);
            return verifier.verify(signature);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
    }

    @Override
    public boolean isTrustedEd25519Spki(byte[] spkiDer) {
        try {
            return isTrustedRawKey(extractRawEd25519Key(spkiDer));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    @Override
    public boolean isTrustedRawKey(byte[] rawEd25519Pub32) {
        if (rawEd25519Pub32 == null
                || rawEd25519Pub32.length != ED25519_PUBLIC_KEY_LEN
                || pinnedKeys.isEmpty()) {
            return false;
        }
        boolean revoked = false;
        for (byte[] candidate : revokedKeys) {
            revoked |= MessageDigest.isEqual(candidate, rawEd25519Pub32);
        }
        boolean pinned = false;
        for (byte[] candidate : pinnedKeys) {
            pinned |= MessageDigest.isEqual(candidate, rawEd25519Pub32);
        }
        return pinned && !revoked;
    }

    @Override
    public boolean matchesFingerprint(byte[] fingerprint8) {
        if (fingerprint8 == null
                || fingerprint8.length != FINGERPRINT_LEN
                || pinnedKeys.isEmpty()) {
            return false;
        }
        boolean revoked = false;
        for (byte[] candidate : revokedKeys) {
            revoked |= MessageDigest.isEqual(keyIdFingerprint(candidate), fingerprint8);
        }
        boolean pinned = false;
        for (byte[] candidate : pinnedKeys) {
            pinned |= MessageDigest.isEqual(keyIdFingerprint(candidate), fingerprint8);
        }
        return pinned && !revoked;
    }

    @Override
    public String toString() {
        // Omit all raw key material and fingerprints per T-08.
        return "PinnedKeyVerifier{pinnedCount=" + pinnedKeys.size()
                + ", revokedCount=" + revokedKeys.size() + "}";
    }

    private static List<byte[]> copyAndValidateKeys(Collection<byte[]> keys, String name) {
        Objects.requireNonNull(keys, name);
        List<byte[]> copies = new ArrayList<>(keys.size());
        for (byte[] key : keys) {
            validateRawKeyLength(key, name + " entry");
            copies.add(key.clone());
        }
        return Collections.unmodifiableList(copies);
    }

    private static void validateRawKeyLength(byte[] key, String name) {
        if (key == null || key.length != ED25519_PUBLIC_KEY_LEN) {
            throw new IllegalArgumentException(
                    name + " must be exactly " + ED25519_PUBLIC_KEY_LEN + " bytes");
        }
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable in JCA runtime", e);
        }
    }
}
