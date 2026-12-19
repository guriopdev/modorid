package dev.modorid.helper;

import java.util.Arrays;
import java.util.Objects;

/**
 * Container for per-session ephemeral secret bytes guaranteeing explicit zeroization on teardown
 * ({@code NFR-06}, {@code docs/THREAT_MODEL.md} &sect;4.2).
 *
 * <p>Input buffers are defensively cloned during construction so this instance owns its backing
 * arrays exclusively. Callers remain responsible for zeroing their own source buffers and any
 * cloned arrays obtained before {@link #wipe()}.
 */
public final class EphemeralKeyMaterial implements AutoCloseable {
    private final byte[] ephemeralSecret;
    private final byte[] derivedSessionKey;
    private final byte[] nonce;
    private final int ephemeralSecretLength;
    private final int derivedSessionKeyLength;
    private final int nonceLength;
    private volatile boolean wiped;

    public EphemeralKeyMaterial(byte[] ephemeralSecret, byte[] derivedSessionKey, byte[] nonce) {
        this.ephemeralSecret = requireNonEmptyCopy(ephemeralSecret, "ephemeralSecret");
        this.derivedSessionKey = requireNonEmptyCopy(derivedSessionKey, "derivedSessionKey");
        this.nonce = requireNonEmptyCopy(nonce, "nonce");
        this.ephemeralSecretLength = this.ephemeralSecret.length;
        this.derivedSessionKeyLength = this.derivedSessionKey.length;
        this.nonceLength = this.nonce.length;
    }

    /** Returns a defensive clone of the ephemeral secret while active. */
    public synchronized byte[] ephemeralSecret() {
        ensureActive();
        return ephemeralSecret.clone();
    }

    /** Returns a defensive clone of the derived session key while active. */
    public synchronized byte[] derivedSessionKey() {
        ensureActive();
        return derivedSessionKey.clone();
    }

    /** Returns a defensive clone of the session nonce while active. */
    public synchronized byte[] nonce() {
        ensureActive();
        return nonce.clone();
    }

    /**
     * Idempotently overwrites every byte of all backing secret arrays with {@code 0x00} and marks
     * this container wiped.
     */
    public synchronized void wipe() {
        Arrays.fill(ephemeralSecret, (byte) 0);
        Arrays.fill(derivedSessionKey, (byte) 0);
        Arrays.fill(nonce, (byte) 0);
        wiped = true;
    }

    /**
     * Returns {@code true} only if {@link #wipe()} has run and every single byte in all backing
     * arrays actually equals {@code 0x00}.
     */
    public synchronized boolean isWiped() {
        return wiped
                && allZeros(ephemeralSecret)
                && allZeros(derivedSessionKey)
                && allZeros(nonce);
    }

    @Override
    public void close() {
        wipe();
    }

    @Override
    public String toString() {
        // Never leak secret byte contents (T-08).
        return "EphemeralKeyMaterial{wiped=" + wiped
                + ", ephemeralSecretLen=" + ephemeralSecretLength
                + ", derivedSessionKeyLen=" + derivedSessionKeyLength
                + ", nonceLen=" + nonceLength + "}";
    }

    private void ensureActive() {
        if (wiped) {
            throw new IllegalStateException("ephemeral key material has already been wiped");
        }
    }

    private static byte[] requireNonEmptyCopy(byte[] src, String name) {
        Objects.requireNonNull(src, name);
        if (src.length == 0) {
            throw new IllegalArgumentException(name + " must not be empty");
        }
        return src.clone();
    }

    private static boolean allZeros(byte[] bytes) {
        int acc = 0;
        for (byte b : bytes) {
            acc |= b;
        }
        return acc == 0;
    }
}
