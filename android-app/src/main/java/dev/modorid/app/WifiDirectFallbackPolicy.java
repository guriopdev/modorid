package dev.modorid.app;

import java.util.Locale;
import java.util.Objects;

/**
 * Channel-matched Wi-Fi Direct (STA+P2P) to encrypted LAN fallback state machine ({@code CON-04},
 * {@code REQ-09}, {@code NFR-08}).
 *
 * <p>Every non-loopback lane MUST enforce {@link SecurityPosture#TLS13_PINNED}; plaintext fallback
 * is unconditionally rejected with {@link SecurityException}. Pure JDK 17 implementation with zero
 * {@code android.*} dependencies.
 */
public final class WifiDirectFallbackPolicy {
    public enum LaneState {
        IDLE,
        PROBING_WIFI_DIRECT,
        WIFI_DIRECT_ACTIVE,
        LAN_FALLBACK_ACTIVE,
        STOPPED
    }

    public enum SecurityPosture {
        TLS13_PINNED,
        LOOPBACK_USB_DEV_ONLY,
        PLAINTEXT_FORBIDDEN
    }

    public enum FallbackReason {
        NONE,
        WIFI_DIRECT_DISABLED,
        WIFI_DIRECT_UNSUPPORTED,
        HOTSPOT_ACTIVE,
        CHANNEL_MATCH_UNSUPPORTED,
        PROBE_TIMEOUT,
        P2P_GROUP_FAILED
    }

    public record EnvironmentSnapshot(
            boolean wifiDirectSupported,
            boolean wifiDirectEnabled,
            boolean hotspotActive,
            boolean staConnected,
            int staFrequencyMhz,
            boolean supportsOperatingFrequencyApi) {
    }

    public record ChannelPlan(
            boolean useWifiDirect,
            int targetFrequencyMhz,
            FallbackReason fallbackReason) {
    }

    private LaneState state = LaneState.IDLE;
    private FallbackReason fallbackReason = FallbackReason.NONE;
    private SecurityPosture activeSecurityPosture = SecurityPosture.PLAINTEXT_FORBIDDEN;
    private int targetFrequencyMhz = 0;
    private String peerLinkLocalIpv6 = null;
    private boolean loopbackLane = false;

    /** Accepts standard 2.4 GHz, 5 GHz, and 6 GHz Wi-Fi operating frequencies in MHz. */
    public static boolean isValidWifiFrequencyMhz(int freqMhz) {
        return (freqMhz >= 2412 && freqMhz <= 2484)
                || (freqMhz >= 5170 && freqMhz <= 5885)
                || (freqMhz >= 5955 && freqMhz <= 7115);
    }

    /** Computes the STA+P2P channel-matching plan or selects immediate encrypted LAN fallback. */
    public static ChannelPlan selectChannelPlan(EnvironmentSnapshot env) {
        Objects.requireNonNull(env, "env");
        if (!env.wifiDirectSupported()) {
            return new ChannelPlan(false, 0, FallbackReason.WIFI_DIRECT_UNSUPPORTED);
        }
        if (!env.wifiDirectEnabled()) {
            return new ChannelPlan(false, 0, FallbackReason.WIFI_DIRECT_DISABLED);
        }
        if (env.hotspotActive()) {
            return new ChannelPlan(false, 0, FallbackReason.HOTSPOT_ACTIVE);
        }
        if (env.staConnected()) {
            if (!env.supportsOperatingFrequencyApi()
                    || !isValidWifiFrequencyMhz(env.staFrequencyMhz())) {
                // Avoid dropping STA home Wi-Fi on devices lacking safe channel matching.
                return new ChannelPlan(false, 0, FallbackReason.CHANNEL_MATCH_UNSUPPORTED);
            }
            return new ChannelPlan(true, env.staFrequencyMhz(), FallbackReason.NONE);
        }
        return new ChannelPlan(true, 0, FallbackReason.NONE);
    }

    /**
     * Enforces {@code CON-04}: non-loopback links require {@link SecurityPosture#TLS13_PINNED}.
     * {@link SecurityPosture#LOOPBACK_USB_DEV_ONLY} is accepted only when {@code isLoopback} is
     * {@code true}.
     *
     * @throws SecurityException if plaintext or unpinned transport is requested
     */
    public static void enforceEncryptedLane(SecurityPosture posture, boolean isLoopback) {
        Objects.requireNonNull(posture, "posture");
        if (posture == SecurityPosture.TLS13_PINNED) {
            return;
        }
        if (isLoopback && posture == SecurityPosture.LOOPBACK_USB_DEV_ONLY) {
            return;
        }
        throw new SecurityException(
                "plaintext or unpinned lane forbidden (posture=" + posture
                        + ", isLoopback=" + isLoopback + ")");
    }

    /**
     * Validates a link-local IPv6 peer literal ({@code fe80:...}, optional {@code %zoneId})
     * without triggering DNS resolution.
     */
    public static boolean isValidLinkLocalIpv6(String address) {
        if (address == null || address.isEmpty()) {
            return false;
        }
        int zoneIdx = address.indexOf('%');
        String hostPart = address;
        if (zoneIdx >= 0) {
            if (zoneIdx != address.lastIndexOf('%')) {
                return false;
            }
            String zoneId = address.substring(zoneIdx + 1);
            if (zoneId.isEmpty() || containsWhitespaceOrSlash(zoneId)) {
                return false;
            }
            hostPart = address.substring(0, zoneIdx);
        }
        if (!hostPart.toLowerCase(Locale.ROOT).startsWith("fe80:")) {
            return false;
        }
        return isSyntacticIpv6(hostPart);
    }

    /** Begins non-loopback lane negotiation (requires {@link SecurityPosture#TLS13_PINNED}). */
    public ChannelPlan beginNegotiation(EnvironmentSnapshot env, SecurityPosture posture) {
        return beginNegotiation(env, posture, false);
    }

    /** Begins lane negotiation after verifying {@code CON-04} encryption posture. */
    public ChannelPlan beginNegotiation(
            EnvironmentSnapshot env, SecurityPosture posture, boolean isLoopback) {
        enforceEncryptedLane(posture, isLoopback);
        ChannelPlan plan = selectChannelPlan(env);
        this.activeSecurityPosture = posture;
        this.loopbackLane = isLoopback;
        this.peerLinkLocalIpv6 = null;
        this.targetFrequencyMhz = plan.targetFrequencyMhz();
        this.fallbackReason = plan.fallbackReason();
        this.state = plan.useWifiDirect()
                ? LaneState.PROBING_WIFI_DIRECT
                : LaneState.LAN_FALLBACK_ACTIVE;
        return plan;
    }

    /** Marks Wi-Fi Direct active after validating link-local IPv6 peer endpoint. */
    public void onWifiDirectConnected(String linkLocalIpv6) {
        if (state != LaneState.PROBING_WIFI_DIRECT) {
            throw new IllegalStateException(
                    "cannot transition to WIFI_DIRECT_ACTIVE from state=" + state);
        }
        enforceEncryptedLane(activeSecurityPosture, loopbackLane);
        if (!isValidLinkLocalIpv6(linkLocalIpv6)) {
            throw new IllegalArgumentException(
                    "Wi-Fi Direct peer must be a valid link-local IPv6 address (fe80:)");
        }
        this.peerLinkLocalIpv6 = linkLocalIpv6;
        this.fallbackReason = FallbackReason.NONE;
        this.state = LaneState.WIFI_DIRECT_ACTIVE;
    }

    /** Transitions from probing or active Wi-Fi Direct to encrypted LAN fallback. */
    public void onWifiDirectFailure(FallbackReason reason) {
        Objects.requireNonNull(reason, "reason");
        if (reason == FallbackReason.NONE) {
            throw new IllegalArgumentException("failure reason must not be NONE");
        }
        if (state != LaneState.PROBING_WIFI_DIRECT && state != LaneState.WIFI_DIRECT_ACTIVE) {
            throw new IllegalStateException(
                    "cannot record Wi-Fi Direct failure in state=" + state);
        }
        enforceEncryptedLane(activeSecurityPosture, loopbackLane);
        this.peerLinkLocalIpv6 = null;
        this.targetFrequencyMhz = 0;
        this.fallbackReason = reason;
        this.state = LaneState.LAN_FALLBACK_ACTIVE;
    }

    /** Confirms encrypted LAN fallback transport is connected. */
    public void onLanFallbackConnected() {
        if (state != LaneState.LAN_FALLBACK_ACTIVE) {
            throw new IllegalStateException(
                    "cannot confirm LAN fallback connection in state=" + state);
        }
        enforceEncryptedLane(activeSecurityPosture, loopbackLane);
    }

    /** Stops the policy state machine and clears active session metadata. */
    public void stop() {
        this.state = LaneState.STOPPED;
        this.fallbackReason = FallbackReason.NONE;
        this.activeSecurityPosture = SecurityPosture.PLAINTEXT_FORBIDDEN;
        this.targetFrequencyMhz = 0;
        this.peerLinkLocalIpv6 = null;
        this.loopbackLane = false;
    }

    public LaneState getState() {
        return state;
    }

    public FallbackReason getFallbackReason() {
        return fallbackReason;
    }

    public SecurityPosture getActiveSecurityPosture() {
        return activeSecurityPosture;
    }

    public int getTargetFrequencyMhz() {
        return targetFrequencyMhz;
    }

    public String getPeerLinkLocalIpv6() {
        return peerLinkLocalIpv6;
    }

    @Override
    public String toString() {
        // Omit full link-local IPv6 peer identifier per docs/THREAT_MODEL.md §5.1.
        return "WifiDirectFallbackPolicy{state=" + state
                + ", fallbackReason=" + fallbackReason
                + ", posture=" + activeSecurityPosture
                + ", targetFrequencyMhz=" + targetFrequencyMhz + "}";
    }

    private static boolean containsWhitespaceOrSlash(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (Character.isWhitespace(c) || c == '/') {
                return true;
            }
        }
        return false;
    }

    private static boolean isSyntacticIpv6(String host) {
        int doubleColonIdx = host.indexOf("::");
        if (doubleColonIdx >= 0) {
            if (host.indexOf("::", doubleColonIdx + 2) >= 0) {
                return false;
            }
            String left = host.substring(0, doubleColonIdx);
            String right = host.substring(doubleColonIdx + 2);
            int leftCount = left.isEmpty() ? 0 : countAndValidateGroups(left);
            int rightCount = right.isEmpty() ? 0 : countAndValidateGroups(right);
            return leftCount >= 0 && rightCount >= 0 && (leftCount + rightCount) < 8;
        }
        return countAndValidateGroups(host) == 8;
    }

    private static int countAndValidateGroups(String part) {
        String[] groups = part.split(":", -1);
        for (String group : groups) {
            if (group.isEmpty() || group.length() > 4) {
                return -1;
            }
            for (int i = 0; i < group.length(); i++) {
                if (Character.digit(group.charAt(i), 16) < 0) {
                    return -1;
                }
            }
        }
        return groups.length;
    }
}
