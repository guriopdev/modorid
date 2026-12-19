package dev.modorid.app.android;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothManager;
import android.bluetooth.le.AdvertiseCallback;
import android.bluetooth.le.AdvertiseData;
import android.bluetooth.le.AdvertiseSettings;
import android.bluetooth.le.BluetoothLeAdvertiser;
import android.content.Context;
import android.os.ParcelUuid;
import dev.modorid.app.BleAdvertisementBuilder;
import dev.modorid.app.RotatingBleToken;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * Privacy-hardened wrapper over {@link BluetoothLeAdvertiser} ({@code CON-02}, {@code NFR-07}).
 *
 * <p>Broadcasts a non-connectable low-latency beacon carrying strictly the 128-bit Modorid Service
 * Data UUID and 8-byte {@link RotatingBleToken} (device name and TX power disabled). Never logs
 * secrets or token history ({@code T-08}).
 */
public final class BleAdvertiserManager implements DiscoveryCoordinator.BeaconSink {
    private static final ParcelUuid SERVICE_PARCEL_UUID =
            ParcelUuid.fromString(RotatingBleToken.BLE_SERVICE_UUID_STRING);

    /** Callback reporting sanitized advertising lifecycle outcomes. */
    public interface StatusListener {
        void onAdvertisingStarted();

        void onAdvertisingFailure(int errorCode);
    }

    private final BluetoothLeAdvertiser advertiser;
    private final DiscoveryCoordinator.BeaconSink delegateSink;
    private final StatusListener statusListener;
    private final String[] forbiddenPiiMarkers;

    private RotatingBleToken boundRotatingToken;
    private AdvertiseCallback activeCallback;
    private byte[] activeToken;
    private long activeBucket = -1L;
    private boolean advertising;

    public BleAdvertiserManager(BluetoothLeAdvertiser advertiser) {
        this(advertiser, null, null);
    }

    public BleAdvertiserManager(
            BluetoothLeAdvertiser advertiser,
            DiscoveryCoordinator.BeaconSink delegateSink,
            StatusListener statusListener,
            String... forbiddenPiiMarkers) {
        this.advertiser = advertiser;
        this.delegateSink = delegateSink;
        this.statusListener = statusListener;
        this.forbiddenPiiMarkers =
                forbiddenPiiMarkers == null ? new String[0] : forbiddenPiiMarkers.clone();
    }

    /** Creates a {@link BleAdvertiserManager} from the system {@link BluetoothManager}. */
    public static BleAdvertiserManager fromContext(
            Context context, StatusListener statusListener, String... forbiddenPiiMarkers) {
        BluetoothManager manager =
                (BluetoothManager) context.getSystemService(Context.BLUETOOTH_SERVICE);
        BluetoothAdapter adapter = manager == null ? null : manager.getAdapter();
        BluetoothLeAdvertiser leAdvertiser =
                adapter == null ? null : adapter.getBluetoothLeAdvertiser();
        return new BleAdvertiserManager(leAdvertiser, null, statusListener, forbiddenPiiMarkers);
    }

    public synchronized void bindRotatingToken(RotatingBleToken rotatingToken) {
        this.boundRotatingToken = rotatingToken;
        this.activeBucket = -1L;
    }

    @Override
    public synchronized void startAdvertising(byte[] token8, byte[] rawAdPayload29) {
        byte[] expectedPayload = BleAdvertisementBuilder.buildPayload(token8);
        if (rawAdPayload29 != null && !MessageDigest.isEqual(expectedPayload, rawAdPayload29)) {
            Arrays.fill(expectedPayload, (byte) 0);
            throw new SecurityException("supplied BLE advertisement payload does not match token");
        }
        try {
            BleAdvertisementBuilder.auditNoStaticPii(expectedPayload, null, forbiddenPiiMarkers);
            stopInternal();

            if (delegateSink != null) {
                delegateSink.startAdvertising(token8.clone(), expectedPayload.clone());
            }
            if (advertiser != null) {
                AdvertiseSettings settings = new AdvertiseSettings.Builder()
                        .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
                        .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
                        .setConnectable(false)
                        .setTimeout(0)
                        .build();

                AdvertiseData data = new AdvertiseData.Builder()
                        .setIncludeDeviceName(false)
                        .setIncludeTxPowerLevel(false)
                        .addServiceData(SERVICE_PARCEL_UUID, token8.clone())
                        .build();

                AdvertiseCallback callback = new AdvertiseCallback() {
                    @Override
                    public void onStartSuccess(AdvertiseSettings settingsInEffect) {
                        if (statusListener != null) {
                            statusListener.onAdvertisingStarted();
                        }
                    }

                    @Override
                    public void onStartFailure(int errorCode) {
                        markStoppedOnFailure();
                        if (statusListener != null) {
                            statusListener.onAdvertisingFailure(errorCode);
                        }
                    }
                };

                try {
                    advertiser.startAdvertising(settings, data, callback);
                    activeCallback = callback;
                } catch (SecurityException e) {
                    markStoppedOnFailure();
                    throw e;
                }
            }
            activeToken = token8.clone();
            advertising = (advertiser != null || delegateSink != null);
        } finally {
            Arrays.fill(expectedPayload, (byte) 0);
        }
    }

    /** Rotates the beacon only when the 300-second time bucket advances. */
    public synchronized boolean rotateIfNeeded(long unixEpochSecs) {
        if (boundRotatingToken == null || boundRotatingToken.isCleared()) {
            throw new IllegalStateException("no active RotatingBleToken bound");
        }
        long nextBucket = RotatingBleToken.bucketForEpoch(unixEpochSecs);
        if (advertising && nextBucket == activeBucket) {
            return false;
        }
        byte[] nextToken = boundRotatingToken.deriveForBucket(nextBucket);
        byte[] nextPayload = BleAdvertisementBuilder.buildPayload(nextToken);
        try {
            stopInternal();
            startAdvertising(nextToken, nextPayload);
            activeBucket = nextBucket;
            return true;
        } finally {
            Arrays.fill(nextToken, (byte) 0);
            Arrays.fill(nextPayload, (byte) 0);
        }
    }

    /** Stops BLE advertising and clears cached token material. */
    public synchronized void stop() {
        stopInternal();
        activeBucket = -1L;
    }

    @Override
    public synchronized void stopAdvertising() {
        stop();
    }

    @Override
    public synchronized boolean isAdvertising() {
        return advertising;
    }

    @Override
    public synchronized String toString() {
        // Omit token bytes and history per T-08.
        return "BleAdvertiserManager{advertising=" + advertising
                + ", activeBucket=" + activeBucket + "}";
    }

    private void stopInternal() {
        if (advertiser != null && activeCallback != null) {
            try {
                advertiser.stopAdvertising(activeCallback);
            } catch (SecurityException ignored) {
                // Permission may have been revoked at runtime; continue wiping local token state.
            } finally {
                activeCallback = null;
            }
        }
        if (delegateSink != null && delegateSink.isAdvertising()) {
            delegateSink.stopAdvertising();
        }
        if (activeToken != null) {
            Arrays.fill(activeToken, (byte) 0);
            activeToken = null;
        }
        advertising = false;
    }

    private synchronized void markStoppedOnFailure() {
        activeCallback = null;
        if (activeToken != null) {
            Arrays.fill(activeToken, (byte) 0);
            activeToken = null;
        }
        advertising = false;
    }
}
