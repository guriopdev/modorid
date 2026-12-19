package dev.modorid.app.android;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;
import android.util.Base64;
import dev.modorid.app.KeyStoreBackend;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Hardware-backed {@link KeyStoreBackend} wrapping {@code AndroidKeyStore} ({@code CON-03}).
 *
 * <p>Generates a non-exportable AES-256-GCM master key (StrongBox preferred on API 28+, clean TEE
 * fallback on {@link StrongBoxUnavailableException}) and seals the BLE derivation secret and
 * pinned/revoked peer public keys as Base64-encoded {@code IV (12 B) || ciphertext || tag (16 B)}
 * records inside an injected {@link EncryptedBlobStore}. Plaintext secrets are never persisted.
 */
public final class AndroidKeyStoreWrapper implements KeyStoreBackend {
    public static final String ANDROID_KEY_STORE = "AndroidKeyStore";
    public static final String MASTER_KEY_ALIAS = "dev.modorid.app.master_aes_key";

    private static final String CIPHER_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int AES_KEY_BITS = 256;
    private static final int GCM_IV_LEN = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int GCM_TAG_LEN = GCM_TAG_BITS / 8;

    private static final String BLOB_BLE_SECRET = "ble_derivation_secret_v1";
    private static final String BLOB_PINNED_KEYS = "pinned_peer_keys_v1";
    private static final String BLOB_REVOKED_KEYS = "revoked_peer_keys_v1";

    private static final int MAX_PEER_RECORDS = 1024;
    private static final int MAX_PEER_ID_BYTES = 256;

    /** Persistence boundary storing ciphertext-only Base64 blobs (never plaintext key material). */
    public interface EncryptedBlobStore {
        void putCiphertext(String key, String base64IvAndCiphertext);

        String getCiphertext(String key);

        void remove(String key);

        /**
         * Creates a {@link Context#MODE_PRIVATE} {@link SharedPreferences}-backed ciphertext store.
         */
        static EncryptedBlobStore fromPrivateContext(Context context, String prefsName) {
            Objects.requireNonNull(context, "context");
            if (prefsName == null || prefsName.isBlank()) {
                throw new IllegalArgumentException("prefsName must not be null or blank");
            }
            SharedPreferences prefs = context.getSharedPreferences(prefsName, Context.MODE_PRIVATE);
            return fromSharedPreferences(prefs);
        }

        /** Wraps a caller-supplied {@link Context#MODE_PRIVATE} {@link SharedPreferences}. */
        static EncryptedBlobStore fromSharedPreferences(SharedPreferences prefs) {
            Objects.requireNonNull(prefs, "prefs");
            return new EncryptedBlobStore() {
                @Override
                public void putCiphertext(String key, String base64IvAndCiphertext) {
                    prefs.edit().putString(key, base64IvAndCiphertext).apply();
                }

                @Override
                public String getCiphertext(String key) {
                    return prefs.getString(key, null);
                }

                @Override
                public void remove(String key) {
                    prefs.edit().remove(key).apply();
                }
            };
        }
    }

    private final EncryptedBlobStore blobStore;
    private final boolean requireUserAuthenticationPerUse;
    private KeyBackingLevel resolvedBackingLevel;
    private SecretKey masterKey;

    public AndroidKeyStoreWrapper(EncryptedBlobStore blobStore) {
        this(blobStore, false);
    }

    /**
     * @param blobStore ciphertext-only persistence layer (e.g., {@code MODE_PRIVATE} prefs)
     * @param requireUserAuthenticationPerUse when {@code true}, binds master key usage to
     *        per-use strong biometric auth (ready for Phase 4 {@code BiometricPrompt} CryptoObject)
     */
    public AndroidKeyStoreWrapper(
            EncryptedBlobStore blobStore, boolean requireUserAuthenticationPerUse) {
        this.blobStore = Objects.requireNonNull(blobStore, "blobStore");
        this.requireUserAuthenticationPerUse = requireUserAuthenticationPerUse;
    }

    public boolean isUserAuthenticationRequiredPerUse() {
        return requireUserAuthenticationPerUse;
    }

    @Override
    public synchronized KeyBackingLevel backingLevel() {
        ensureMasterKey();
        return resolvedBackingLevel;
    }

    @Override
    public synchronized void storeBleSecret(byte[] secret32) {
        validateLength(secret32, BLE_SECRET_LEN, "BLE secret");
        byte[] copy = secret32.clone();
        try {
            sealAndStore(BLOB_BLE_SECRET, copy);
        } finally {
            Arrays.fill(copy, (byte) 0);
        }
    }

    @Override
    public synchronized byte[] loadBleSecret() {
        byte[] secret = loadAndUnseal(BLOB_BLE_SECRET);
        if (secret == null) {
            return null;
        }
        if (secret.length != BLE_SECRET_LEN) {
            Arrays.fill(secret, (byte) 0);
            throw new IllegalStateException("corrupted sealed BLE secret length");
        }
        return secret;
    }

    @Override
    public synchronized void clearBleSecret() {
        blobStore.remove(BLOB_BLE_SECRET);
    }

    @Override
    public synchronized void pinPeerKey(String peerId, byte[] rawEd25519Pub32) {
        if (peerId == null || peerId.isBlank()) {
            throw new IllegalArgumentException("peerId must not be null or blank");
        }
        byte[] idBytes = peerId.getBytes(StandardCharsets.UTF_8);
        if (idBytes.length > MAX_PEER_ID_BYTES) {
            throw new IllegalArgumentException("peerId exceeds maximum UTF-8 length");
        }
        validateLength(rawEd25519Pub32, ED25519_PUBLIC_KEY_LEN, "rawEd25519Pub32");

        Map<String, byte[]> pinned = readPinnedMap();
        byte[] encoded = null;
        try {
            if (!pinned.containsKey(peerId) && pinned.size() >= MAX_PEER_RECORDS) {
                throw new IllegalStateException("maximum pinned peer record count exceeded");
            }
            byte[] previous = pinned.put(peerId, rawEd25519Pub32.clone());
            if (previous != null) {
                Arrays.fill(previous, (byte) 0);
            }
            encoded = encodePinnedMap(pinned);
            sealAndStore(BLOB_PINNED_KEYS, encoded);
        } finally {
            wipeMapValues(pinned);
            if (encoded != null) {
                Arrays.fill(encoded, (byte) 0);
            }
        }
    }

    @Override
    public synchronized List<byte[]> loadPinnedPeerKeys() {
        Map<String, byte[]> pinned = readPinnedMap();
        List<byte[]> copies = new ArrayList<>(pinned.size());
        try {
            for (byte[] key : pinned.values()) {
                copies.add(key.clone());
            }
            return Collections.unmodifiableList(copies);
        } finally {
            wipeMapValues(pinned);
        }
    }

    @Override
    public synchronized void revokePeerKey(byte[] rawEd25519Pub32) {
        validateLength(rawEd25519Pub32, ED25519_PUBLIC_KEY_LEN, "rawEd25519Pub32");
        List<byte[]> revoked = readRevokedList();
        byte[] encoded = null;
        try {
            boolean alreadyPresent = false;
            for (byte[] existing : revoked) {
                alreadyPresent |= MessageDigest.isEqual(existing, rawEd25519Pub32);
            }
            if (alreadyPresent) {
                return;
            }
            if (revoked.size() >= MAX_PEER_RECORDS) {
                throw new IllegalStateException("maximum revoked peer record count exceeded");
            }
            revoked.add(rawEd25519Pub32.clone());
            encoded = encodeRevokedList(revoked);
            sealAndStore(BLOB_REVOKED_KEYS, encoded);
        } finally {
            wipeList(revoked);
            if (encoded != null) {
                Arrays.fill(encoded, (byte) 0);
            }
        }
    }

    @Override
    public synchronized List<byte[]> loadRevokedPeerKeys() {
        List<byte[]> revoked = readRevokedList();
        List<byte[]> copies = new ArrayList<>(revoked.size());
        try {
            for (byte[] key : revoked) {
                copies.add(key.clone());
            }
            return Collections.unmodifiableList(copies);
        } finally {
            wipeList(revoked);
        }
    }

    @Override
    public synchronized boolean isPeerTrusted(byte[] rawEd25519Pub32) {
        if (rawEd25519Pub32 == null || rawEd25519Pub32.length != ED25519_PUBLIC_KEY_LEN) {
            return false;
        }
        List<byte[]> revoked = readRevokedList();
        Map<String, byte[]> pinned = readPinnedMap();
        try {
            if (pinned.isEmpty()) {
                return false;
            }
            // Check every record in constant time; revocation always overrides pinned keys.
            boolean isRevoked = false;
            for (byte[] candidate : revoked) {
                isRevoked |= MessageDigest.isEqual(candidate, rawEd25519Pub32);
            }
            boolean isPinned = false;
            for (byte[] candidate : pinned.values()) {
                isPinned |= MessageDigest.isEqual(candidate, rawEd25519Pub32);
            }
            return isPinned && !isRevoked;
        } finally {
            wipeList(revoked);
            wipeMapValues(pinned);
        }
    }

    @Override
    public synchronized String toString() {
        // Omit key aliases, blob identifiers, peer IDs, and secret/key bytes per T-08.
        return "AndroidKeyStoreWrapper{backing=" + resolvedBackingLevel
                + ", requireAuthPerUse=" + requireUserAuthenticationPerUse + "}";
    }

    private void ensureMasterKey() {
        if (masterKey != null) {
            return;
        }
        try {
            KeyStore keyStore = KeyStore.getInstance(ANDROID_KEY_STORE);
            keyStore.load(null);
            if (keyStore.containsAlias(MASTER_KEY_ALIAS)) {
                KeyStore.Entry entry = keyStore.getEntry(MASTER_KEY_ALIAS, null);
                if (entry instanceof KeyStore.SecretKeyEntry secretEntry) {
                    masterKey = secretEntry.getSecretKey();
                    resolvedBackingLevel = detectExistingBackingLevel(masterKey);
                    return;
                }
                throw new IllegalStateException("existing keystore entry is not a SecretKeyEntry");
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                try {
                    masterKey = generateAesMasterKey(true);
                    resolvedBackingLevel = KeyBackingLevel.STRONGBOX;
                    return;
                } catch (StrongBoxUnavailableException unavailable) {
                    // Fall through to TEE-backed key generation on devices without StrongBox.
                }
            }
            masterKey = generateAesMasterKey(false);
            resolvedBackingLevel = KeyBackingLevel.TEE;
        } catch (GeneralSecurityException | IOException e) {
            throw new IllegalStateException("failed to initialize AndroidKeyStore master key", e);
        }
    }

    private SecretKey generateAesMasterKey(boolean strongBoxBacked)
            throws GeneralSecurityException {
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
                MASTER_KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(AES_KEY_BITS)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true);

        if (strongBoxBacked && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            Api28StrongBox.enableStrongBox(builder);
        }
        if (requireUserAuthenticationPerUse) {
            builder.setUserAuthenticationRequired(true);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                Api30Auth.setPerUseBiometricStrong(builder);
            } else {
                LegacyAuth.setPerUseValidity(builder);
            }
        }

        KeyGenerator keyGenerator =
                KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEY_STORE);
        keyGenerator.init(builder.build());
        return keyGenerator.generateKey();
    }

    private KeyBackingLevel detectExistingBackingLevel(SecretKey key) {
        try {
            SecretKeyFactory factory =
                    SecretKeyFactory.getInstance(key.getAlgorithm(), ANDROID_KEY_STORE);
            KeyInfo keyInfo = (KeyInfo) factory.getKeySpec(key, KeyInfo.class);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                return Api31KeyLevel.fromKeyInfo(keyInfo);
            }
            return KeyBackingLevel.TEE;
        } catch (GeneralSecurityException e) {
            return KeyBackingLevel.TEE;
        }
    }

    private void sealAndStore(String blobKey, byte[] plaintext) {
        ensureMasterKey();
        byte[] iv = null;
        byte[] ciphertext = null;
        byte[] packet = null;
        try {
            Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, masterKey);
            iv = cipher.getIV();
            if (iv == null || iv.length != GCM_IV_LEN) {
                throw new IllegalStateException("unexpected AES-GCM IV length");
            }
            ciphertext = cipher.doFinal(plaintext);
            packet = new byte[GCM_IV_LEN + ciphertext.length];
            System.arraycopy(iv, 0, packet, 0, GCM_IV_LEN);
            System.arraycopy(ciphertext, 0, packet, GCM_IV_LEN, ciphertext.length);
            String encoded = Base64.encodeToString(packet, Base64.NO_WRAP);
            blobStore.putCiphertext(blobKey, encoded);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("failed to seal keystore record", e);
        } finally {
            if (iv != null) {
                Arrays.fill(iv, (byte) 0);
            }
            if (ciphertext != null) {
                Arrays.fill(ciphertext, (byte) 0);
            }
            if (packet != null) {
                Arrays.fill(packet, (byte) 0);
            }
        }
    }

    private byte[] loadAndUnseal(String blobKey) {
        String encoded = blobStore.getCiphertext(blobKey);
        if (encoded == null || encoded.isEmpty()) {
            return null;
        }
        ensureMasterKey();
        byte[] packet = null;
        byte[] iv = null;
        byte[] ciphertext = null;
        try {
            packet = Base64.decode(encoded, Base64.NO_WRAP);
            if (packet.length < GCM_IV_LEN + GCM_TAG_LEN) {
                throw new IllegalStateException("corrupted sealed keystore blob");
            }
            iv = Arrays.copyOfRange(packet, 0, GCM_IV_LEN);
            ciphertext = Arrays.copyOfRange(packet, GCM_IV_LEN, packet.length);
            Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, masterKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            return cipher.doFinal(ciphertext);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalStateException("failed to unseal keystore record", e);
        } finally {
            if (packet != null) {
                Arrays.fill(packet, (byte) 0);
            }
            if (iv != null) {
                Arrays.fill(iv, (byte) 0);
            }
            if (ciphertext != null) {
                Arrays.fill(ciphertext, (byte) 0);
            }
        }
    }

    private Map<String, byte[]> readPinnedMap() {
        byte[] plain = loadAndUnseal(BLOB_PINNED_KEYS);
        if (plain == null) {
            return new LinkedHashMap<>();
        }
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain));
            int count = in.readInt();
            if (count < 0 || count > MAX_PEER_RECORDS) {
                throw new IllegalStateException("corrupted pinned peer record count");
            }
            Map<String, byte[]> result = new LinkedHashMap<>(count);
            for (int i = 0; i < count; i++) {
                int idLen = in.readInt();
                if (idLen <= 0 || idLen > MAX_PEER_ID_BYTES) {
                    throw new IllegalStateException("corrupted pinned peer id length");
                }
                byte[] idBytes = new byte[idLen];
                in.readFully(idBytes);
                String peerId = new String(idBytes, StandardCharsets.UTF_8);
                byte[] keyBytes = new byte[ED25519_PUBLIC_KEY_LEN];
                in.readFully(keyBytes);
                result.put(peerId, keyBytes);
            }
            if (in.available() != 0) {
                wipeMapValues(result);
                throw new IllegalStateException("trailing bytes in pinned peer record blob");
            }
            return result;
        } catch (IOException e) {
            throw new IllegalStateException("corrupted pinned peer record blob", e);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    private byte[] encodePinnedMap(Map<String, byte[]> pinned) {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.writeInt(pinned.size());
            for (Map.Entry<String, byte[]> entry : pinned.entrySet()) {
                byte[] idBytes = entry.getKey().getBytes(StandardCharsets.UTF_8);
                out.writeInt(idBytes.length);
                out.write(idBytes);
                out.write(entry.getValue());
            }
            out.flush();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("failed to encode pinned peer records", e);
        }
    }

    private List<byte[]> readRevokedList() {
        byte[] plain = loadAndUnseal(BLOB_REVOKED_KEYS);
        if (plain == null) {
            return new ArrayList<>();
        }
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain));
            int count = in.readInt();
            if (count < 0 || count > MAX_PEER_RECORDS) {
                throw new IllegalStateException("corrupted revoked peer record count");
            }
            List<byte[]> result = new ArrayList<>(count);
            for (int i = 0; i < count; i++) {
                byte[] keyBytes = new byte[ED25519_PUBLIC_KEY_LEN];
                in.readFully(keyBytes);
                result.add(keyBytes);
            }
            if (in.available() != 0) {
                wipeList(result);
                throw new IllegalStateException("trailing bytes in revoked peer record blob");
            }
            return result;
        } catch (IOException e) {
            throw new IllegalStateException("corrupted revoked peer record blob", e);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    private byte[] encodeRevokedList(List<byte[]> revoked) {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.writeInt(revoked.size());
            for (byte[] keyBytes : revoked) {
                out.write(keyBytes);
            }
            out.flush();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("failed to encode revoked peer records", e);
        }
    }

    private static void validateLength(byte[] value, int expectedLen, String label) {
        if (value == null || value.length != expectedLen) {
            throw new IllegalArgumentException(
                    label + " must be exactly " + expectedLen + " bytes");
        }
    }

    private static void wipeMapValues(Map<String, byte[]> map) {
        for (byte[] key : map.values()) {
            if (key != null) {
                Arrays.fill(key, (byte) 0);
            }
        }
        map.clear();
    }

    private static void wipeList(List<byte[]> list) {
        for (byte[] key : list) {
            if (key != null) {
                Arrays.fill(key, (byte) 0);
            }
        }
        list.clear();
    }

    private static final class Api28StrongBox {
        private Api28StrongBox() {
        }

        static void enableStrongBox(KeyGenParameterSpec.Builder builder) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(true);
            }
        }
    }

    private static final class Api30Auth {
        private Api30Auth() {
        }

        static void setPerUseBiometricStrong(KeyGenParameterSpec.Builder builder) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
            }
        }
    }

    private static final class LegacyAuth {
        private LegacyAuth() {
        }

        @SuppressWarnings("deprecation")
        static void setPerUseValidity(KeyGenParameterSpec.Builder builder) {
            builder.setUserAuthenticationValidityDurationSeconds(-1);
        }
    }

    private static final class Api31KeyLevel {
        private Api31KeyLevel() {
        }

        static KeyBackingLevel fromKeyInfo(KeyInfo keyInfo) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
                    && keyInfo.getSecurityLevel() == KeyProperties.SECURITY_LEVEL_STRONGBOX) {
                return KeyBackingLevel.STRONGBOX;
            }
            return KeyBackingLevel.TEE;
        }
    }
}
