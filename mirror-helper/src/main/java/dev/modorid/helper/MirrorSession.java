package dev.modorid.helper;

import Modorid.Protocol.CapabilityFlags;
import Modorid.Protocol.CodecId;
import Modorid.Protocol.DisconnectReason;
import Modorid.Protocol.ScreenState;
import Modorid.Protocol.VideoFlags;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.SecureRandom;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Pure-Java session orchestrator wiring {@link WireFraming}, {@link ProtocolCodec},
 * {@link SessionState}, and {@link HelperContracts}.
 *
 * <p>All writes to the outbound stream are serialized under a single {@code writeLock} so video
 * frames and control messages never interleave bytes. Level 1 populates placeholder handshake
 * key/nonce bytes (no cryptographic session establishment yet — Level 2/3 replaces this with
 * pinned-key QUIC/TLS 1.3 and real ephemeral ECDH material).
 */
public final class MirrorSession {
    private static final int PLACEHOLDER_HASH_BYTES = 8;
    private static final int PLACEHOLDER_EPHEMERAL_KEY_BYTES = 32;
    private static final int PLACEHOLDER_NONCE_BYTES = 16;
    private static final long HEARTBEAT_POLL_MS = 100L;

    private final InputStream inputStream;
    private final OutputStream outputStream;
    private final EncoderConfig encoderConfig;
    private final HelperContracts.VideoSource videoSource;
    private final HelperContracts.InputInjector inputInjector;
    private final HelperContracts.DisplayController displayController;

    private final byte[] rotatingBleHash;
    private final byte[] ephemeralPublicKey;
    private final byte[] keyIdFingerprint;
    private final byte[] nonce;
    private final HeartbeatWatchdog heartbeatWatchdog;
    private final EphemeralKeyMaterial ephemeralKeyMaterial;
    private final DarkScreenController darkScreenController;
    private final PhysicalUnlockGuard physicalUnlockGuard;
    private final long sessionStartNanos = System.nanoTime();

    private final SessionState state = new SessionState();
    private final Object writeLock = new Object();
    private final AtomicLong frameIdCounter = new AtomicLong(0L);
    private final AtomicBoolean disconnectSent = new AtomicBoolean(false);
    private final AtomicBoolean keysWiped = new AtomicBoolean(false);
    private final AtomicBoolean videoClosed = new AtomicBoolean(false);
    private final AtomicBoolean streamsClosed = new AtomicBoolean(false);
    private final AtomicBoolean teardownComplete = new AtomicBoolean(false);
    private volatile Thread heartbeatThread;

    public MirrorSession(
            InputStream inputStream,
            OutputStream outputStream,
            EncoderConfig encoderConfig,
            HelperContracts.VideoSource videoSource,
            HelperContracts.InputInjector inputInjector) {
        this(
                inputStream,
                outputStream,
                encoderConfig,
                videoSource,
                inputInjector,
                new HelperContracts.DisplayController() {},
                randomBytes(PLACEHOLDER_HASH_BYTES),
                randomBytes(PLACEHOLDER_EPHEMERAL_KEY_BYTES),
                null,
                randomBytes(PLACEHOLDER_NONCE_BYTES));
    }

    public MirrorSession(
            InputStream inputStream,
            OutputStream outputStream,
            EncoderConfig encoderConfig,
            HelperContracts.VideoSource videoSource,
            HelperContracts.InputInjector inputInjector,
            HelperContracts.DisplayController displayController,
            byte[] rotatingBleHash,
            byte[] ephemeralPublicKey,
            byte[] keyIdFingerprint,
            byte[] nonce) {
        this(
                inputStream,
                outputStream,
                encoderConfig,
                videoSource,
                inputInjector,
                displayController,
                rotatingBleHash,
                ephemeralPublicKey,
                keyIdFingerprint,
                nonce,
                null,
                null);
    }

    /**
     * Full session constructor with optional {@link HeartbeatWatchdog} (enabling periodic
     * outbound heartbeats, anti-replay rejection, and {@code <= 3 s} timeout teardown) and optional
     * {@link EphemeralKeyMaterial} (guaranteed wiped on every teardown path).
     */
    public MirrorSession(
            InputStream inputStream,
            OutputStream outputStream,
            EncoderConfig encoderConfig,
            HelperContracts.VideoSource videoSource,
            HelperContracts.InputInjector inputInjector,
            HelperContracts.DisplayController displayController,
            byte[] rotatingBleHash,
            byte[] ephemeralPublicKey,
            byte[] keyIdFingerprint,
            byte[] nonce,
            HeartbeatWatchdog heartbeatWatchdog,
            EphemeralKeyMaterial ephemeralKeyMaterial) {
        this(
                inputStream,
                outputStream,
                encoderConfig,
                videoSource,
                inputInjector,
                displayController,
                rotatingBleHash,
                ephemeralPublicKey,
                keyIdFingerprint,
                nonce,
                heartbeatWatchdog,
                ephemeralKeyMaterial,
                null,
                true);
    }

    /**
     * Extended session constructor adding optional {@link DarkScreenController} (guaranteed
     * idempotent display restore on every teardown path) and configurable abort-on-physical-unlock
     * policy enforced through {@link PhysicalUnlockGuard}.
     *
     * <p>When {@code darkScreenController} is non-null, it supersedes {@code displayController} as
     * the effective display controller so restore semantics are always funneled through it.
     */
    public MirrorSession(
            InputStream inputStream,
            OutputStream outputStream,
            EncoderConfig encoderConfig,
            HelperContracts.VideoSource videoSource,
            HelperContracts.InputInjector inputInjector,
            HelperContracts.DisplayController displayController,
            byte[] rotatingBleHash,
            byte[] ephemeralPublicKey,
            byte[] keyIdFingerprint,
            byte[] nonce,
            HeartbeatWatchdog heartbeatWatchdog,
            EphemeralKeyMaterial ephemeralKeyMaterial,
            DarkScreenController darkScreenController,
            boolean abortOnPhysicalUnlock) {
        this.inputStream = Objects.requireNonNull(inputStream, "inputStream");
        this.outputStream = Objects.requireNonNull(outputStream, "outputStream");
        this.encoderConfig = Objects.requireNonNull(encoderConfig, "encoderConfig");
        this.encoderConfig.validate();
        this.videoSource = Objects.requireNonNull(videoSource, "videoSource");
        this.inputInjector = Objects.requireNonNull(inputInjector, "inputInjector");
        this.darkScreenController = darkScreenController;
        this.displayController = darkScreenController != null
                ? darkScreenController
                : Objects.requireNonNull(displayController, "displayController");
        this.rotatingBleHash =
                Objects.requireNonNull(rotatingBleHash, "rotatingBleHash").clone();
        this.ephemeralPublicKey =
                Objects.requireNonNull(ephemeralPublicKey, "ephemeralPublicKey").clone();
        this.keyIdFingerprint = keyIdFingerprint != null ? keyIdFingerprint.clone() : null;
        this.nonce = nonce != null ? nonce.clone() : null;
        this.heartbeatWatchdog = heartbeatWatchdog;
        this.ephemeralKeyMaterial = ephemeralKeyMaterial;
        this.physicalUnlockGuard = new PhysicalUnlockGuard(
                abortOnPhysicalUnlock,
                () -> requestStop("PHYSICAL_UNLOCK", (byte) DisconnectReason.PHYSICAL_UNLOCK));
    }

    /**
     * Runs the session synchronously until EOF, peer {@code DisconnectNotice}, local
     * {@link #requestStop(String)}, or fatal protocol/IO failure.
     *
     * <p>Always tears down video capture/encoder, restores display power hook, closes streams, and
     * transitions {@link SessionState} to {@link SessionState.Phase#STOPPED} inside {@code finally}.
     */
    public void run() throws IOException {
        byte disconnectReason = (byte) DisconnectReason.USER_CLOSED;
        state.beginStart();
        try {
            sendHandshake();
            videoSource.start(encoderConfig, this::sendEncodedPacket);
            state.markStreaming();
            if (state.isActive()) {
                physicalUnlockGuard.markSessionActive();
                if (darkScreenController != null && darkScreenController.isDarkModeEnabled()) {
                    try {
                        darkScreenController.activateForStreaming();
                    } catch (IllegalStateException e) {
                        System.err.println(
                                "MirrorSession dark screen activation error: "
                                        + e.getClass().getSimpleName());
                    }
                }
            }
            startHeartbeatThreadIfConfigured();

            while (state.isActive()) {
                WireFraming.Frame frame = WireFraming.readFrame(inputStream);
                if (frame == null) {
                    state.beginStop("EOF");
                    disconnectReason = (byte) DisconnectReason.USER_CLOSED;
                    break;
                }
                byte requestedReason = handleIncomingFrame(frame);
                if (requestedReason >= 0) {
                    disconnectReason = requestedReason;
                    break;
                }
            }
        } catch (IOException e) {
            if (state.isActive()) {
                state.beginStop("IO_ERROR");
                disconnectReason = (byte) DisconnectReason.NETWORK_ERROR;
                throw e;
            }
        } catch (IllegalArgumentException e) {
            state.beginStop("PROTOCOL_ERROR");
            disconnectReason = (byte) DisconnectReason.PROTOCOL_MISMATCH;
            throw new IOException("Protocol validation error: " + e.getMessage(), e);
        } finally {
            teardown(disconnectReason);
        }
    }

    /** Initiates idempotent session teardown from any thread (e.g., shutdown hook). */
    public void requestStop(String reason) {
        requestStop(reason, (byte) DisconnectReason.USER_CLOSED);
    }

    /** Initiates idempotent session teardown using an explicit {@link DisconnectReason}. */
    public void requestStop(String reason, byte disconnectReason) {
        state.beginStop(reason != null ? reason : "STOP_REQUESTED");
        teardown(disconnectReason);
    }

    public SessionState.Phase phase() {
        return state.phase();
    }

    public String stopReason() {
        return state.stopReason();
    }

    /**
     * Returns {@code true} only when {@link EphemeralKeyMaterial} was supplied to this session
     * and every byte of its backing secret buffers has been verified zeroed; returns {@code false}
     * when no key material was supplied or it has not yet been wiped.
     */
    public boolean isEphemeralKeysWiped() {
        return ephemeralKeyMaterial != null && ephemeralKeyMaterial.isWiped();
    }

    /** Notifies the session that the physical device unlocked during mirroring ({@code T-01}). */
    public boolean onPhysicalUnlockDetected() {
        return physicalUnlockGuard.onPhysicalUnlockDetected();
    }

    /** Immediately restores the physical display and locks out dark-screen re-activation. */
    public void onPowerButtonPressed() {
        if (darkScreenController != null) {
            darkScreenController.onPowerButtonPressed();
        } else {
            displayController.setScreenPowerMode(true);
        }
    }

    /**
     * Enables or disables dark screen mode if a {@link DarkScreenController} is attached.
     *
     * @return {@code true} if a controller is attached and updated, {@code false} otherwise
     */
    public boolean setDarkScreenEnabled(boolean enabled) {
        if (darkScreenController == null) {
            return false;
        }
        darkScreenController.setDarkModeEnabled(enabled);
        return true;
    }

    /** Configures whether physical unlock aborts an active mirroring session. */
    public void setAbortOnPhysicalUnlock(boolean enabled) {
        physicalUnlockGuard.setAbortOnPhysicalUnlock(enabled);
    }

    /** Returns {@code true} when dark screen mode currently holds the physical panel off. */
    public boolean isDarkScreenActive() {
        return darkScreenController != null && darkScreenController.isPanelOff();
    }

    private void sendHandshake() throws IOException {
        ProtocolCodec.Capabilities capabilities = new ProtocolCodec.Capabilities(
                encoderConfig.width(),
                encoderConfig.height(),
                encoderConfig.fps(),
                CapabilityFlags.H264);
        byte[] payload = ProtocolCodec.encodeHandshake(
                WireFraming.PROTOCOL_VERSION,
                rotatingBleHash,
                ephemeralPublicKey,
                keyIdFingerprint,
                capabilities,
                nonce);
        writeFrameLocked(WireFraming.CHANNEL_CONTROL, payload);
    }

    private void sendEncodedPacket(HelperContracts.EncodedPacket packet) throws IOException {
        Objects.requireNonNull(packet, "packet");
        if (!state.isActive()) {
            return;
        }
        int flags = 0;
        if (packet.isConfig()) {
            flags |= VideoFlags.CONFIG;
        }
        if (packet.isEndOfStream()) {
            flags |= VideoFlags.END_OF_STREAM;
        }

        byte[] encoded = ProtocolCodec.encodeVideoFrame(
                frameIdCounter.getAndIncrement(),
                packet.timestampUs(),
                packet.isKeyframe(),
                (byte) CodecId.H264,
                (byte) flags,
                encoderConfig.width(),
                encoderConfig.height(),
                0,
                1,
                packet.data());

        synchronized (writeLock) {
            if (!state.isActive()) {
                return;
            }
            WireFraming.writeFrame(outputStream, WireFraming.CHANNEL_VIDEO, encoded);
        }
    }

    /**
     * Handles a single inbound frame. Returns a non-negative {@link DisconnectReason} byte when
     * the session should terminate cleanly, or {@code -1} to continue streaming.
     */
    private byte handleIncomingFrame(WireFraming.Frame frame) throws IOException {
        byte channel = frame.channel();
        byte[] payload = frame.payload();
        return switch (channel) {
            case WireFraming.CHANNEL_INPUT -> {
                if (payload.length > WireFraming.MAX_INPUT_PAYLOAD) {
                    throw new IOException("oversized INPUT packet rejected");
                }
                ProtocolCodec.DecodedInput decoded = ProtocolCodec.decodeInputPacket(payload);
                inputInjector.inject(decoded);
                yield -1;
            }
            case WireFraming.CHANNEL_CONTROL -> handleControlMessage(payload);
            case WireFraming.CHANNEL_VIDEO ->
                    throw new IOException("unexpected inbound VIDEO frame on helper");
            default -> throw new IOException("unexpected frame channel");
        };
    }

    private byte handleControlMessage(byte[] payload) throws IOException {
        ProtocolCodec.DecodedControl msg = ProtocolCodec.decodeControlMessage(payload);
        return switch (msg.kind()) {
            case KEYFRAME_REQUEST -> {
                videoSource.requestKeyframe();
                yield -1;
            }
            case DISCONNECT_NOTICE -> {
                int reason = msg.disconnectReason();
                state.beginStop("PEER_DISCONNECT_" + DisconnectReason.name(reason));
                yield (byte) reason;
            }
            case HEARTBEAT -> {
                if (heartbeatWatchdog != null) {
                    boolean accepted = heartbeatWatchdog.recordPeerHeartbeat(
                            msg.heartbeat().sequence(), HeartbeatWatchdog.monotonicNowMs());
                    if (!accepted) {
                        state.beginStop("HEARTBEAT_REPLAY");
                        yield (byte) DisconnectReason.AUTH_FAILED;
                    }
                }
                yield -1;
            }
            case HANDSHAKE -> {
                if (msg.handshake().protocolVersion() != WireFraming.PROTOCOL_VERSION) {
                    state.beginStop("PROTOCOL_MISMATCH");
                    yield (byte) DisconnectReason.PROTOCOL_MISMATCH;
                }
                yield -1;
            }
        };
    }

    private void writeFrameLocked(byte channel, byte[] payload) throws IOException {
        synchronized (writeLock) {
            WireFraming.writeFrame(outputStream, channel, payload);
        }
    }

    private void startHeartbeatThreadIfConfigured() {
        if (heartbeatWatchdog == null) {
            return;
        }
        Thread thread = new Thread(this::runHeartbeatLoop, "modorid-heartbeat");
        thread.setDaemon(true);
        heartbeatThread = thread;
        thread.start();
    }

    private void runHeartbeatLoop() {
        try {
            if (state.isActive()) {
                sendHeartbeat();
                heartbeatWatchdog.markHeartbeatSent(HeartbeatWatchdog.monotonicNowMs());
            }
            while (state.isActive()) {
                try {
                    Thread.sleep(HEARTBEAT_POLL_MS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
                if (!state.isActive()) {
                    break;
                }
                long nowMs = HeartbeatWatchdog.monotonicNowMs();
                if (heartbeatWatchdog.isTimedOut(nowMs)) {
                    requestStop("HEARTBEAT_TIMEOUT", (byte) DisconnectReason.HEARTBEAT_TIMEOUT);
                    break;
                }
                if (heartbeatWatchdog.shouldSendHeartbeat(nowMs)) {
                    sendHeartbeat();
                    heartbeatWatchdog.markHeartbeatSent(nowMs);
                }
            }
        } catch (IOException e) {
            if (state.isActive()) {
                requestStop("HEARTBEAT_IO_ERROR", (byte) DisconnectReason.NETWORK_ERROR);
            }
        }
    }

    private void sendHeartbeat() throws IOException {
        long seq = heartbeatWatchdog.nextOutboundSequence();
        long timestampUs = Math.max(0L, (System.nanoTime() - sessionStartNanos) / 1_000L);
        byte screenState = darkScreenController != null
                ? darkScreenController.screenStateByte()
                : (byte) ScreenState.UNKNOWN;
        byte[] payload = ProtocolCodec.encodeHeartbeat(
                seq, timestampUs, 255, false, screenState);
        writeFrameLocked(WireFraming.CHANNEL_CONTROL, payload);
    }

    private void stopHeartbeatThread() {
        Thread t = heartbeatThread;
        if (t != null) {
            t.interrupt();
        }
    }

    private void teardown(byte disconnectReason) {
        state.beginStop("TEARDOWN");
        physicalUnlockGuard.markSessionInactive();
        stopHeartbeatThread();
        if (disconnectSent.compareAndSet(false, true)) {
            sendDisconnectNoticeBestEffort(disconnectReason);
        }
        if (ephemeralKeyMaterial != null && !keysWiped.get()) {
            ephemeralKeyMaterial.wipe();
            keysWiped.set(true);
        }
        if (videoClosed.compareAndSet(false, true)) {
            try {
                videoSource.close();
            } catch (RuntimeException e) {
                System.err.println(
                        "MirrorSession videoSource close error: " + e.getClass().getSimpleName());
            }
        }
        if (darkScreenController != null) {
            darkScreenController.restoreSafely("TEARDOWN_" + disconnectReasonName(disconnectReason));
        } else {
            try {
                displayController.setScreenPowerMode(true);
            } catch (RuntimeException e) {
                System.err.println(
                        "MirrorSession display restore error: " + e.getClass().getSimpleName());
            }
        }
        if (streamsClosed.compareAndSet(false, true)) {
            closeQuietly(inputStream);
            closeQuietly(outputStream);
        }
        if (teardownComplete.compareAndSet(false, true)
                || state.phase() != SessionState.Phase.STOPPED) {
            state.markStopped();
        }
    }

    private static String disconnectReasonName(byte reason) {
        int index = reason & 0xFF;
        if (index < DisconnectReason.names.length) {
            return DisconnectReason.name(index);
        }
        return "UNKNOWN_" + index;
    }

    private void sendDisconnectNoticeBestEffort(byte disconnectReason) {
        try {
            byte[] notice = ProtocolCodec.encodeDisconnectNotice(disconnectReason);
            writeFrameLocked(WireFraming.CHANNEL_CONTROL, notice);
        } catch (IOException | RuntimeException ignored) {
            // Peer may already have closed the transport during teardown.
        }
    }

    private static void closeQuietly(AutoCloseable closeable) {
        try {
            closeable.close();
        } catch (Exception ignored) {
            // Best-effort close during idempotent teardown.
        }
    }

    private static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }
}
