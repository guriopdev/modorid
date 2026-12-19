package dev.modorid.helper;

import java.io.IOException;
import java.util.List;
import java.util.Objects;

/**
 * Split-lane encrypted transport contracts matching Rust {@code modorid-transport} ({@code CON-03},
 * {@code CON-04}).
 *
 * <p>No external Java QUIC runtime is bundled yet; Phase 3/4 wires a concrete {@code quinn}-interop
 * or Java/JNI TLS 1.3 QUIC implementation behind these interfaces without changing session logic.
 */
public final class TransportContracts {
    private TransportContracts() {
    }

    /**
     * Allowed transport security modes.
     *
     * <p>Plaintext LAN and plaintext Wi-Fi Direct modes are intentionally absent ({@code CON-04}).
     */
    public enum SecurityMode {
        /** Mutual pinned-key TLS 1.3 inside QUIC (required for all non-loopback links). */
        TLS13_PINNED,
        /** Loopback-only USB {@code adb forward} development carrier (never allowed off-loopback). */
        LOOPBACK_USB_DEV_ONLY
    }

    /**
     * Enforces {@code CON-04}: non-loopback links MUST use {@link SecurityMode#TLS13_PINNED}.
     *
     * @throws SecurityException if {@code mode} is not {@link SecurityMode#TLS13_PINNED} on a
     *                           non-loopback connection
     */
    public static void enforceNoPlaintextFallback(SecurityMode mode, boolean isLoopback) {
        Objects.requireNonNull(mode, "mode");
        if (!isLoopback && mode != SecurityMode.TLS13_PINNED) {
            throw new SecurityException(
                    "plaintext fallback forbidden on non-loopback link (mode=" + mode + ")");
        }
    }

    /** Lane A unreliable datagram sender for unprefixed {@code VideoFrame} payloads ({@code MVID}). */
    public interface VideoDatagramSender extends AutoCloseable {
        void sendVideoDatagram(byte[] unprefixedVideoFrame) throws IOException;

        int maxDatagramSize();

        @Override
        void close() throws IOException;
    }

    /**
     * Lane B reliable stream carrying 5-byte framed {@code INPUT} ({@code 0x02}) and
     * {@code CONTROL} ({@code 0x03}) messages defined in {@code protocol-spec/FRAMING.md}.
     */
    public interface ControlInputStream extends AutoCloseable {
        WireFraming.Frame readControlOrInput() throws IOException;

        void writeControl(byte[] payload) throws IOException;

        @Override
        void close() throws IOException;
    }

    /** Combined split-lane transport matching Phase 2 QUIC architecture. */
    public interface SplitLaneTransport extends VideoDatagramSender, ControlInputStream {
        SecurityMode securityMode();

        void closeWithReason(byte disconnectReason);

        @Override
        void close() throws IOException;
    }

    /** Verifies peer Ed25519 identity keys and fingerprints against local pinned/revoked sets. */
    public interface KeyPinVerifier {
        boolean isTrustedEd25519Spki(byte[] spkiDer);

        boolean isTrustedRawKey(byte[] rawEd25519Pub32);

        boolean matchesFingerprint(byte[] fingerprint8);
    }

    /**
     * Hardware-backed peer key store abstraction ({@code CON-03}).
     *
     * <p>Phase 3/4 backs this interface with {@code AndroidKeyStore} (StrongBox preferred, TEE
     * fallback). Implementations must return defensive copies and never expose private key bytes.
     */
    public interface PeerKeyStore {
        List<byte[]> loadPinnedPeerKeys();

        List<byte[]> loadRevokedPeerKeys();

        void revokePeerKey(byte[] rawEd25519Pub32);
    }
}
