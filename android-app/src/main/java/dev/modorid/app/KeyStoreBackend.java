package dev.modorid.app;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Hardware-backed key and BLE secret storage boundary ({@code CON-03}).
 *
 * <p>Android runtime builds back this interface with {@code AndroidKeyStore} (StrongBox preferred,
 * TEE fallback). Implementations must return defensive copies, wipe secret buffers on clear, keep
 * revocation overriding pinned keys, and never expose private key bytes. Pure JDK 17 interface
 * with zero {@code android.*} dependencies.
 */
public interface KeyStoreBackend {
    int BLE_SECRET_LEN = 32;
    int ED25519_PUBLIC_KEY_LEN = 32;

    enum KeyBackingLevel {
        STRONGBOX,
        TEE,
        IN_MEMORY_TEST
    }

    KeyBackingLevel backingLevel();

    void storeBleSecret(byte[] secret32);

    byte[] loadBleSecret();

    void clearBleSecret();

    void pinPeerKey(String peerId, byte[] rawEd25519Pub32);

    List<byte[]> loadPinnedPeerKeys();

    void revokePeerKey(byte[] rawEd25519Pub32);

    List<byte[]> loadRevokedPeerKeys();

    boolean isPeerTrusted(byte[] rawEd25519Pub32);

    /** Deterministic in-memory {@link KeyStoreBackend} for unit tests only. */
    final class InMemoryKeyStoreBackend implements KeyStoreBackend {
        private byte[] bleSecret;
        private final Map<String, byte[]> pinnedByPeerId = new LinkedHashMap<>();
        private final List<byte[]> revokedKeys = new ArrayList<>();

        @Override
        public KeyBackingLevel backingLevel() {
            return KeyBackingLevel.IN_MEMORY_TEST;
        }

        @Override
        public synchronized void storeBleSecret(byte[] secret32) {
            validateLength(secret32, BLE_SECRET_LEN, "BLE secret");
            if (bleSecret != null) {
                Arrays.fill(bleSecret, (byte) 0);
            }
            bleSecret = secret32.clone();
        }

        @Override
        public synchronized byte[] loadBleSecret() {
            return bleSecret == null ? null : bleSecret.clone();
        }

        @Override
        public synchronized void clearBleSecret() {
            if (bleSecret != null) {
                Arrays.fill(bleSecret, (byte) 0);
                bleSecret = null;
            }
        }

        @Override
        public synchronized void pinPeerKey(String peerId, byte[] rawEd25519Pub32) {
            if (peerId == null || peerId.isBlank()) {
                throw new IllegalArgumentException("peerId must not be null or blank");
            }
            validateLength(rawEd25519Pub32, ED25519_PUBLIC_KEY_LEN, "rawEd25519Pub32");
            byte[] previous = pinnedByPeerId.put(peerId, rawEd25519Pub32.clone());
            if (previous != null) {
                Arrays.fill(previous, (byte) 0);
            }
        }

        @Override
        public synchronized List<byte[]> loadPinnedPeerKeys() {
            List<byte[]> copies = new ArrayList<>(pinnedByPeerId.size());
            for (byte[] key : pinnedByPeerId.values()) {
                copies.add(key.clone());
            }
            return Collections.unmodifiableList(copies);
        }

        @Override
        public synchronized void revokePeerKey(byte[] rawEd25519Pub32) {
            validateLength(rawEd25519Pub32, ED25519_PUBLIC_KEY_LEN, "rawEd25519Pub32");
            boolean alreadyPresent = false;
            for (byte[] existing : revokedKeys) {
                alreadyPresent |= MessageDigest.isEqual(existing, rawEd25519Pub32);
            }
            if (!alreadyPresent) {
                revokedKeys.add(rawEd25519Pub32.clone());
            }
        }

        @Override
        public synchronized List<byte[]> loadRevokedPeerKeys() {
            List<byte[]> copies = new ArrayList<>(revokedKeys.size());
            for (byte[] key : revokedKeys) {
                copies.add(key.clone());
            }
            return Collections.unmodifiableList(copies);
        }

        @Override
        public synchronized boolean isPeerTrusted(byte[] rawEd25519Pub32) {
            if (rawEd25519Pub32 == null
                    || rawEd25519Pub32.length != ED25519_PUBLIC_KEY_LEN
                    || pinnedByPeerId.isEmpty()) {
                return false;
            }
            boolean revoked = false;
            for (byte[] candidate : revokedKeys) {
                revoked |= MessageDigest.isEqual(candidate, rawEd25519Pub32);
            }
            boolean pinned = false;
            for (byte[] candidate : pinnedByPeerId.values()) {
                pinned |= MessageDigest.isEqual(candidate, rawEd25519Pub32);
            }
            return pinned && !revoked;
        }

        /** Wipes the BLE secret and all stored peer keys from memory. */
        public synchronized void clearAll() {
            clearBleSecret();
            for (byte[] key : pinnedByPeerId.values()) {
                Arrays.fill(key, (byte) 0);
            }
            pinnedByPeerId.clear();
            for (byte[] key : revokedKeys) {
                Arrays.fill(key, (byte) 0);
            }
            revokedKeys.clear();
        }

        @Override
        public synchronized String toString() {
            // Omit all secret/key bytes per T-08.
            return "InMemoryKeyStoreBackend{backing=" + backingLevel()
                    + ", hasBleSecret=" + (bleSecret != null)
                    + ", pinnedCount=" + pinnedByPeerId.size()
                    + ", revokedCount=" + revokedKeys.size() + "}";
        }

        private static void validateLength(byte[] value, int expectedLen, String label) {
            if (value == null || value.length != expectedLen) {
                throw new IllegalArgumentException(
                        label + " must be exactly " + expectedLen + " bytes");
            }
        }
    }
}
