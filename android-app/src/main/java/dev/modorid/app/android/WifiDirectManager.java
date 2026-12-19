package dev.modorid.app.android;

import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.net.wifi.p2p.WifiP2pConfig;
import android.net.wifi.p2p.WifiP2pManager;
import android.os.Build;
import dev.modorid.app.WifiDirectFallbackPolicy;
import dev.modorid.app.WifiDirectFallbackPolicy.ChannelPlan;
import dev.modorid.app.WifiDirectFallbackPolicy.EnvironmentSnapshot;
import dev.modorid.app.WifiDirectFallbackPolicy.FallbackReason;
import dev.modorid.app.WifiDirectFallbackPolicy.SecurityPosture;
import java.net.InetAddress;
import java.security.SecureRandom;
import java.util.Objects;
import java.util.function.IntSupplier;

/**
 * Channel-matched Wi-Fi Direct (STA+P2P) wrapper over {@link WifiP2pManager} delegating all lane
 * selection, fallback, link-local IPv6, and {@code CON-04} enforcement to
 * {@link WifiDirectFallbackPolicy}.
 *
 * <p>Avoids hidden APIs (e.g. {@code WifiManager.isWifiApEnabled()}) via injectable
 * {@link HotspotStateProvider} and uses strictly ephemeral random non-PII group names and
 * passphrases when creating autonomous groups ({@code CON-02}).
 */
public final class WifiDirectManager implements DiscoveryCoordinator.TransportBridge {
    private static final String PASSPHRASE_ALPHABET =
            "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    private static final int EPHEMERAL_PASSPHRASE_LEN = 16;
    private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();

    /** Supplies hotspot state without calling hidden {@code WifiManager.isWifiApEnabled()}. */
    public interface HotspotStateProvider {
        boolean isHotspotActive();
    }

    /** Hook launching the encrypted QUIC/TLS 1.3 LAN fallback listener ({@code CON-04}). */
    public interface EncryptedLanFallbackHandler {
        void onStartFallback(FallbackReason reason, SecurityPosture posture);
    }

    private final WifiP2pManager p2pManager;
    private final WifiP2pManager.Channel p2pChannel;
    private final WifiManager wifiManager;
    private final HotspotStateProvider hotspotStateProvider;
    private final EncryptedLanFallbackHandler lanFallbackHandler;
    private final IntSupplier staFrequencyOverride;
    private final SecureRandom secureRandom = new SecureRandom();

    private volatile boolean p2pEnabled = true;

    public WifiDirectManager(
            WifiP2pManager p2pManager,
            WifiP2pManager.Channel p2pChannel,
            WifiManager wifiManager,
            HotspotStateProvider hotspotStateProvider,
            EncryptedLanFallbackHandler lanFallbackHandler) {
        this(p2pManager, p2pChannel, wifiManager, hotspotStateProvider, lanFallbackHandler, null);
    }

    public WifiDirectManager(
            WifiP2pManager p2pManager,
            WifiP2pManager.Channel p2pChannel,
            WifiManager wifiManager,
            HotspotStateProvider hotspotStateProvider,
            EncryptedLanFallbackHandler lanFallbackHandler,
            IntSupplier staFrequencyOverride) {
        this.p2pManager = p2pManager;
        this.p2pChannel = p2pChannel;
        this.wifiManager = wifiManager;
        this.hotspotStateProvider =
                Objects.requireNonNull(hotspotStateProvider, "hotspotStateProvider");
        this.lanFallbackHandler =
                Objects.requireNonNull(lanFallbackHandler, "lanFallbackHandler");
        this.staFrequencyOverride = staFrequencyOverride;
    }

    /** Updates Wi-Fi P2P enabled status received from {@code WIFI_P2P_STATE_CHANGED_ACTION}. */
    public void setP2pEnabled(boolean enabled) {
        this.p2pEnabled = enabled;
    }

    /** Captures current radio capabilities and STA operating frequency for fallback planning. */
    public EnvironmentSnapshot snapshotEnvironment() {
        boolean supported = p2pManager != null && wifiManager != null && safeIsP2pSupported();
        boolean enabled = p2pEnabled && wifiManager != null && safeIsWifiEnabled();
        boolean hotspot = hotspotStateProvider.isHotspotActive();
        int staFreq = readStaFrequencyMhz();
        boolean staConnected = WifiDirectFallbackPolicy.isValidWifiFrequencyMhz(staFreq);
        boolean supportsFreqApi = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q;
        return new EnvironmentSnapshot(
                supported, enabled, hotspot, staConnected, staConnected ? staFreq : 0, supportsFreqApi);
    }

    /**
     * Builds an ephemeral, non-persistent, non-PII {@link WifiP2pConfig} applying STA+P2P channel
     * matching on API 29+ when {@link ChannelPlan#targetFrequencyMhz()} is positive.
     */
    public WifiP2pConfig buildChannelMatchedConfig(ChannelPlan plan) {
        Objects.requireNonNull(plan, "plan");
        String ephemeralName = "DIRECT-md-" + randomHex(4);
        String ephemeralPassphrase = randomPassphrase(EPHEMERAL_PASSPHRASE_LEN);
        WifiP2pConfig.Builder builder = new WifiP2pConfig.Builder()
                .setNetworkName(ephemeralName)
                .setPassphrase(ephemeralPassphrase)
                .enablePersistentMode(false);
        if (plan.targetFrequencyMhz() > 0 && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            Api29OperatingFrequency.apply(builder, plan.targetFrequencyMhz());
        }
        return builder.build();
    }

    @Override
    public void startWifiDirectGroup(
            ChannelPlan plan, DiscoveryCoordinator.TransportCallback callback) {
        Objects.requireNonNull(plan, "plan");
        Objects.requireNonNull(callback, "callback");
        if (!plan.useWifiDirect()) {
            callback.onWifiDirectFailed(plan.fallbackReason());
            return;
        }
        if (hotspotStateProvider.isHotspotActive()) {
            callback.onWifiDirectFailed(FallbackReason.HOTSPOT_ACTIVE);
            return;
        }
        if (p2pManager == null || p2pChannel == null) {
            callback.onWifiDirectFailed(FallbackReason.WIFI_DIRECT_UNSUPPORTED);
            return;
        }

        WifiP2pConfig config = buildChannelMatchedConfig(plan);
        try {
            p2pManager.createGroup(p2pChannel, config, new WifiP2pManager.ActionListener() {
                @Override
                public void onSuccess() {
                    requestPeerLinkLocalAddress(callback);
                }

                @Override
                public void onFailure(int reasonCode) {
                    callback.onWifiDirectFailed(mapFailureReason(reasonCode));
                }
            });
        } catch (SecurityException e) {
            callback.onWifiDirectFailed(FallbackReason.WIFI_DIRECT_DISABLED);
        }
    }

    @Override
    public void stopWifiDirectGroup() {
        if (p2pManager == null || p2pChannel == null) {
            return;
        }
        try {
            p2pManager.removeGroup(p2pChannel, new WifiP2pManager.ActionListener() {
                @Override
                public void onSuccess() {
                }

                @Override
                public void onFailure(int reason) {
                }
            });
        } catch (SecurityException ignored) {
            // Permission may have been revoked; group teardown remains best-effort.
        }
    }

    @Override
    public void startEncryptedLanFallback(FallbackReason reason, SecurityPosture posture) {
        WifiDirectFallbackPolicy.enforceEncryptedLane(posture, false);
        lanFallbackHandler.onStartFallback(reason, posture);
    }

    @Override
    public String toString() {
        // Omit ephemeral group name, passphrase, and link-local addresses per T-08.
        return "WifiDirectManager{hasP2pManager=" + (p2pManager != null)
                + ", p2pEnabled=" + p2pEnabled + "}";
    }

    private void requestPeerLinkLocalAddress(DiscoveryCoordinator.TransportCallback callback) {
        try {
            p2pManager.requestConnectionInfo(p2pChannel, info -> {
                if (info == null || !info.groupFormed || info.groupOwnerAddress == null) {
                    callback.onWifiDirectFailed(FallbackReason.P2P_GROUP_FAILED);
                    return;
                }
                InetAddress addr = info.groupOwnerAddress;
                String hostAddress = addr.getHostAddress();
                if (!WifiDirectFallbackPolicy.isValidLinkLocalIpv6(hostAddress)) {
                    // Reject non-link-local IPv6 peers and fall back cleanly to encrypted LAN.
                    callback.onWifiDirectFailed(FallbackReason.P2P_GROUP_FAILED);
                    return;
                }
                callback.onWifiDirectConnected(hostAddress);
            });
        } catch (SecurityException e) {
            callback.onWifiDirectFailed(FallbackReason.WIFI_DIRECT_DISABLED);
        }
    }

    private boolean safeIsP2pSupported() {
        try {
            return wifiManager.isP2pSupported();
        } catch (SecurityException e) {
            return false;
        }
    }

    private boolean safeIsWifiEnabled() {
        try {
            return wifiManager.isWifiEnabled();
        } catch (SecurityException e) {
            return false;
        }
    }

    private int readStaFrequencyMhz() {
        if (staFrequencyOverride != null) {
            return staFrequencyOverride.getAsInt();
        }
        if (wifiManager == null) {
            return 0;
        }
        return LegacyWifiInfoReader.readFrequencyMhz(wifiManager);
    }

    private static FallbackReason mapFailureReason(int reasonCode) {
        if (reasonCode == WifiP2pManager.P2P_UNSUPPORTED) {
            return FallbackReason.WIFI_DIRECT_UNSUPPORTED;
        }
        return FallbackReason.P2P_GROUP_FAILED;
    }

    private String randomHex(int numChars) {
        byte[] bytes = new byte[(numChars + 1) / 2];
        secureRandom.nextBytes(bytes);
        StringBuilder sb = new StringBuilder(numChars);
        for (byte b : bytes) {
            if (sb.length() < numChars) {
                sb.append(HEX_DIGITS[(b >>> 4) & 0x0F]);
            }
            if (sb.length() < numChars) {
                sb.append(HEX_DIGITS[b & 0x0F]);
            }
        }
        return sb.toString();
    }

    private String randomPassphrase(int len) {
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            sb.append(PASSPHRASE_ALPHABET.charAt(secureRandom.nextInt(PASSPHRASE_ALPHABET.length())));
        }
        return sb.toString();
    }

    private static final class Api29OperatingFrequency {
        private Api29OperatingFrequency() {
        }

        static void apply(WifiP2pConfig.Builder builder, int freqMhz) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setGroupOperatingFrequency(freqMhz);
            }
        }
    }

    private static final class LegacyWifiInfoReader {
        private LegacyWifiInfoReader() {
        }

        @SuppressWarnings("deprecation")
        static int readFrequencyMhz(WifiManager wifiManager) {
            try {
                WifiInfo info = wifiManager.getConnectionInfo();
                return info == null ? 0 : info.getFrequency();
            } catch (SecurityException e) {
                return 0;
            }
        }
    }
}
