package dev.modorid.app.android;

import dev.modorid.app.BleAdvertisementBuilder;
import dev.modorid.app.GoogleAuthSession;
import dev.modorid.app.KeyStoreBackend;
import dev.modorid.app.RotatingBleToken;
import dev.modorid.app.WifiDirectFallbackPolicy;
import dev.modorid.app.WifiDirectFallbackPolicy.ChannelPlan;
import dev.modorid.app.WifiDirectFallbackPolicy.EnvironmentSnapshot;
import dev.modorid.app.WifiDirectFallbackPolicy.FallbackReason;
import dev.modorid.app.WifiDirectFallbackPolicy.LaneState;
import dev.modorid.app.WifiDirectFallbackPolicy.SecurityPosture;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * Pure coordination facade linking OAuth 2.0 auth gating, keystore-backed BLE rotating beacon
 * advertising, and channel-matched Wi-Fi Direct / encrypted LAN fallback ({@code CON-01}..
 * {@code CON-04}).
 *
 * <p>Intentionally contains ZERO {@code android.*} imports so full lifecycle testing runs directly
 * on a desktop JVM without radio hardware.
 */
public final class DiscoveryCoordinator {
    /** Allowlisted lifecycle states safe for structured diagnostic logging ({@code THREAT_MODEL} §5.1). */
    public enum CoordinatorState {
        IDLE,
        AUTH_READY,
        DISCOVERING_BLE,
        WIFI_DIRECT_PROBING,
        WIFI_DIRECT_ACTIVE,
        LAN_FALLBACK_ACTIVE,
        STOPPED
    }

    /** BLE advertising sink abstraction implemented by {@link BleAdvertiserManager} or test fakes. */
    public interface BeaconSink {
        void startAdvertising(byte[] token8, byte[] rawAdPayload29);

        void stopAdvertising();

        boolean isAdvertising();
    }

    /** Callback invoked asynchronously by {@link TransportBridge} during Wi-Fi Direct setup. */
    public interface TransportCallback {
        void onWifiDirectConnected(String linkLocalIpv6);

        void onWifiDirectFailed(FallbackReason reason);
    }

    /** Transport bridge abstraction implemented by {@link WifiDirectManager} or test fakes. */
    public interface TransportBridge {
        void startWifiDirectGroup(ChannelPlan plan, TransportCallback callback);

        void stopWifiDirectGroup();

        void startEncryptedLanFallback(FallbackReason reason, SecurityPosture posture);
    }

    /** Optional listener receiving allowlisted state transitions only (no PII, tokens, or keys). */
    public interface StateListener {
        void onStateChanged(CoordinatorState state, FallbackReason reason);
    }

    private final KeyStoreBackend keyStore;
    private final BeaconSink beaconSink;
    private final TransportBridge transportBridge;
    private final LongSupplier epochSecsClock;
    private final StateListener stateListener;
    private final SecureRandom secureRandom;
    private final WifiDirectFallbackPolicy fallbackPolicy = new WifiDirectFallbackPolicy();

    private GoogleAuthSession authSession;
    private RotatingBleToken rotatingToken;
    private CoordinatorState state = CoordinatorState.IDLE;
    private long currentBucket = -1L;

    public DiscoveryCoordinator(
            KeyStoreBackend keyStore,
            BeaconSink beaconSink,
            TransportBridge transportBridge,
            LongSupplier epochSecsClock) {
        this(keyStore, beaconSink, transportBridge, epochSecsClock, null);
    }

    public DiscoveryCoordinator(
            KeyStoreBackend keyStore,
            BeaconSink beaconSink,
            TransportBridge transportBridge,
            LongSupplier epochSecsClock,
            StateListener stateListener) {
        this.keyStore = Objects.requireNonNull(keyStore, "keyStore");
        this.beaconSink = Objects.requireNonNull(beaconSink, "beaconSink");
        this.transportBridge = Objects.requireNonNull(transportBridge, "transportBridge");
        this.epochSecsClock = Objects.requireNonNull(epochSecsClock, "epochSecsClock");
        this.stateListener = stateListener;
        this.secureRandom = new SecureRandom();
    }

    /**
     * Attaches an active, unexpired OAuth 2.0 token-only session ({@code CON-01}).
     *
     * @throws IllegalStateException if {@code session} is null, cleared, or expired
     */
    public synchronized void attachAuthSession(GoogleAuthSession session) {
        long now = epochSecsClock.getAsLong();
        if (session == null || session.isExpired(now)) {
            throw new IllegalStateException("valid unexpired GoogleAuthSession required");
        }
        this.authSession = session;
        if (state == CoordinatorState.IDLE || state == CoordinatorState.STOPPED) {
            transition(CoordinatorState.AUTH_READY, FallbackReason.NONE);
        }
    }

    /**
     * Loads or provisions the 32-byte BLE derivation secret inside {@link KeyStoreBackend},
     * validates the 29-byte AD payload against {@link BleAdvertisementBuilder#auditNoStaticPii},
     * and begins rotating BLE beacon advertising.
     *
     * @throws IllegalStateException if no valid unexpired {@link GoogleAuthSession} is attached
     */
    public synchronized void startDiscovery() {
        long now = epochSecsClock.getAsLong();
        requireValidAuthSession(now);

        byte[] secret = keyStore.loadBleSecret();
        if (secret == null) {
            secret = new byte[KeyStoreBackend.BLE_SECRET_LEN];
            secureRandom.nextBytes(secret);
            keyStore.storeBleSecret(secret);
        }
        try {
            if (rotatingToken != null && !rotatingToken.isCleared()) {
                rotatingToken.clear();
            }
            rotatingToken = new RotatingBleToken(secret);
            long bucket = RotatingBleToken.bucketForEpoch(now);
            publishBucket(bucket, secret);
            currentBucket = bucket;
            transition(CoordinatorState.DISCOVERING_BLE, FallbackReason.NONE);
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    /**
     * Advances the advertised BLE beacon only when the 300-second rotation bucket changes.
     *
     * @return {@code true} if advertising was rotated to a new bucket, {@code false} if unchanged
     */
    public synchronized boolean tickRotation() {
        if (rotatingToken == null || rotatingToken.isCleared()) {
            throw new IllegalStateException("discovery has not been started or has been wiped");
        }
        long now = epochSecsClock.getAsLong();
        if (authSession == null || authSession.isExpired(now)) {
            stopAndWipe();
            throw new IllegalStateException("GoogleAuthSession expired during BLE discovery");
        }
        long nextBucket = RotatingBleToken.bucketForEpoch(now);
        if (nextBucket == currentBucket) {
            return false;
        }
        byte[] secret = keyStore.loadBleSecret();
        try {
            beaconSink.stopAdvertising();
            publishBucket(nextBucket, secret);
            currentBucket = nextBucket;
            return true;
        } finally {
            if (secret != null) {
                Arrays.fill(secret, (byte) 0);
            }
        }
    }

    /**
     * Negotiates STA+P2P channel-matched Wi-Fi Direct or automatic encrypted LAN fallback.
     * Plaintext or unpinned non-loopback postures fail closed with {@link SecurityException}
     * ({@code CON-04}).
     */
    public synchronized ChannelPlan negotiateTransport(
            EnvironmentSnapshot env, SecurityPosture posture) {
        WifiDirectFallbackPolicy.enforceEncryptedLane(posture, false);
        long now = epochSecsClock.getAsLong();
        requireValidAuthSession(now);

        ChannelPlan plan = fallbackPolicy.beginNegotiation(env, posture, false);
        if (plan.useWifiDirect()) {
            transition(CoordinatorState.WIFI_DIRECT_PROBING, FallbackReason.NONE);
            transportBridge.startWifiDirectGroup(plan, new TransportCallback() {
                @Override
                public void onWifiDirectConnected(String linkLocalIpv6) {
                    handleWifiDirectConnected(linkLocalIpv6);
                }

                @Override
                public void onWifiDirectFailed(FallbackReason reason) {
                    handleWifiDirectFailed(reason, posture);
                }
            });
        } else {
            transition(CoordinatorState.LAN_FALLBACK_ACTIVE, plan.fallbackReason());
            transportBridge.startEncryptedLanFallback(plan.fallbackReason(), posture);
        }
        return plan;
    }

    /**
     * Halts BLE advertising, tears down any active Wi-Fi Direct group, and wipes volatile session
     * credentials ({@link RotatingBleToken} and {@link GoogleAuthSession}). Long-term keystore
     * secrets and pinned keys remain preserved until explicitly revoked.
     */
    public synchronized void stopAndWipe() {
        try {
            beaconSink.stopAdvertising();
        } finally {
            try {
                transportBridge.stopWifiDirectGroup();
            } finally {
                fallbackPolicy.stop();
                if (rotatingToken != null) {
                    rotatingToken.clear();
                }
                if (authSession != null) {
                    authSession.clear();
                }
                currentBucket = -1L;
                transition(CoordinatorState.STOPPED, FallbackReason.NONE);
            }
        }
    }

    public synchronized CoordinatorState getState() {
        return state;
    }

    public synchronized LaneState getLaneState() {
        return fallbackPolicy.getState();
    }

    public synchronized FallbackReason getFallbackReason() {
        return fallbackPolicy.getFallbackReason();
    }

    public synchronized SecurityPosture getSecurityPosture() {
        return fallbackPolicy.getActiveSecurityPosture();
    }

    public synchronized int getTargetFrequencyMhz() {
        return fallbackPolicy.getTargetFrequencyMhz();
    }

    public synchronized long getCurrentBucket() {
        return currentBucket;
    }

    public synchronized boolean isTokenCleared() {
        return rotatingToken == null || rotatingToken.isCleared();
    }

    public synchronized boolean isAuthCleared() {
        return authSession == null || authSession.isCleared();
    }

    @Override
    public synchronized String toString() {
        // Allowlisted state enums and numeric bucket only per THREAT_MODEL.md §5.1.
        return "DiscoveryCoordinator{state=" + state
                + ", laneState=" + fallbackPolicy.getState()
                + ", fallbackReason=" + fallbackPolicy.getFallbackReason()
                + ", bucket=" + currentBucket + "}";
    }

    private void publishBucket(long bucket, byte[] secret) {
        byte[] token8 = rotatingToken.deriveForBucket(bucket);
        byte[] adPayload = BleAdvertisementBuilder.buildPayload(token8);
        try {
            BleAdvertisementBuilder.auditNoStaticPii(adPayload, secret);
            beaconSink.startAdvertising(token8.clone(), adPayload.clone());
        } finally {
            Arrays.fill(token8, (byte) 0);
            Arrays.fill(adPayload, (byte) 0);
        }
    }

    private synchronized void handleWifiDirectConnected(String linkLocalIpv6) {
        if (state == CoordinatorState.STOPPED
                || fallbackPolicy.getState() != LaneState.PROBING_WIFI_DIRECT) {
            return;
        }
        fallbackPolicy.onWifiDirectConnected(linkLocalIpv6);
        transition(CoordinatorState.WIFI_DIRECT_ACTIVE, FallbackReason.NONE);
    }

    private synchronized void handleWifiDirectFailed(
            FallbackReason reason, SecurityPosture posture) {
        if (state == CoordinatorState.STOPPED) {
            return;
        }
        LaneState laneState = fallbackPolicy.getState();
        if (laneState != LaneState.PROBING_WIFI_DIRECT
                && laneState != LaneState.WIFI_DIRECT_ACTIVE) {
            return;
        }
        WifiDirectFallbackPolicy.enforceEncryptedLane(posture, false);
        fallbackPolicy.onWifiDirectFailure(reason);
        transportBridge.stopWifiDirectGroup();
        transition(CoordinatorState.LAN_FALLBACK_ACTIVE, reason);
        transportBridge.startEncryptedLanFallback(reason, posture);
    }

    private void requireValidAuthSession(long nowEpochSecs) {
        if (authSession == null || authSession.isExpired(nowEpochSecs)) {
            throw new IllegalStateException(
                    "valid unexpired GoogleAuthSession required before discovery or transport");
        }
    }

    private void transition(CoordinatorState nextState, FallbackReason reason) {
        this.state = nextState;
        if (stateListener != null) {
            stateListener.onStateChanged(nextState, reason);
        }
    }
}
