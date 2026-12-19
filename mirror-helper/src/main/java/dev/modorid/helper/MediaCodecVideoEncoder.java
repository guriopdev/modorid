package dev.modorid.helper;

import android.media.MediaCodec;
import android.media.MediaCodecInfo;
import android.media.MediaFormat;
import android.os.Build;
import android.os.Bundle;
import android.view.Surface;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Hardware H.264 {@link MediaCodec} encoder backed by a {@link SurfaceControlCapture} virtual
 * display.
 *
 * <p>Configures {@code video/avc} with {@code COLOR_FormatSurface}, {@code BITRATE_MODE_CBR},
 * {@code max-bframes = 0}, and {@code low-latency = 1} on Android 11+ (API 30+). Retries once
 * with {@link EncoderConfig#fallbackBitrate(int)} if initial {@code configure()} rejects the
 * requested bitrate.
 */
public final class MediaCodecVideoEncoder implements HelperContracts.VideoSource {
    private static final String DEFAULT_DISPLAY_NAME = "modorid-mirror";
    private static final long DEQUEUE_TIMEOUT_US = 10_000L;
    private static final long DRAIN_JOIN_TIMEOUT_MS = 2_000L;

    private final Object lifecycleLock = new Object();
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final SurfaceControlCapture capture;
    private final String displayName;
    private final boolean secureDisplay;

    private MediaCodec codec;
    private Surface inputSurface;
    private Thread drainThread;
    private boolean codecStarted;

    public MediaCodecVideoEncoder() {
        this(new SurfaceControlCapture(), DEFAULT_DISPLAY_NAME, defaultSecureDisplayFlag());
    }

    public MediaCodecVideoEncoder(
            SurfaceControlCapture capture, String displayName, boolean secureDisplay) {
        this.capture = Objects.requireNonNull(capture, "capture");
        if (displayName == null || displayName.isBlank()) {
            throw new IllegalArgumentException("displayName must be non-blank");
        }
        this.displayName = displayName;
        this.secureDisplay = secureDisplay;
    }

    static boolean defaultSecureDisplayFlag() {
        // Android 12+ (API 31) removed shell access to CAPTURE_SECURE_VIDEO_OUTPUT for createDisplay.
        return Build.VERSION.SDK_INT < Build.VERSION_CODES.S;
    }

    static MediaFormat buildMediaFormat(EncoderConfig config) {
        Objects.requireNonNull(config, "config");
        config.validate();

        MediaFormat format = MediaFormat.createVideoFormat(
                EncoderConfig.MIME_AVC, config.width(), config.height());
        format.setInteger(
                MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
        format.setInteger(
                MediaFormat.KEY_BITRATE_MODE, MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_CBR);
        format.setInteger(MediaFormat.KEY_BIT_RATE, config.bitrateBps());
        format.setInteger(MediaFormat.KEY_FRAME_RATE, config.fps());
        format.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, config.iFrameIntervalSec());
        format.setInteger(EncoderConfig.KEY_MAX_B_FRAMES, config.maxBFrames());
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            format.setInteger(EncoderConfig.KEY_LOW_LATENCY, 1);
        }
        return format;
    }

    @Override
    public void start(EncoderConfig config, HelperContracts.PacketSink sink) throws IOException {
        Objects.requireNonNull(config, "config");
        Objects.requireNonNull(sink, "sink");
        config.validate();

        synchronized (lifecycleLock) {
            if (closed.get()) {
                throw new IllegalStateException("MediaCodecVideoEncoder is already closed");
            }
            if (running.get()) {
                throw new IllegalStateException("MediaCodecVideoEncoder is already started");
            }

            MediaCodec createdCodec = null;
            Surface createdSurface = null;
            try {
                ConfiguredEncoder configured = configureWithFallback(config);
                createdCodec = configured.codec;
                EncoderConfig activeConfig = configured.config;

                createdSurface = createdCodec.createInputSurface();
                capture.createVirtualDisplay(
                        displayName,
                        activeConfig.width(),
                        activeConfig.height(),
                        createdSurface,
                        secureDisplay);
                createdCodec.start();

                this.codec = createdCodec;
                this.inputSurface = createdSurface;
                this.codecStarted = true;
                this.running.set(true);

                MediaCodec activeCodec = createdCodec;
                Thread worker = new Thread(
                        () -> drainLoop(activeCodec, sink), "modorid-video-encoder");
                worker.setDaemon(true);
                this.drainThread = worker;
                worker.start();
            } catch (IOException | RuntimeException e) {
                this.codec = createdCodec;
                this.inputSurface = createdSurface;
                this.codecStarted = false;
                this.running.set(false);
                releaseResourcesLocked(e);
                throw e;
            }
        }
    }

    private ConfiguredEncoder configureWithFallback(EncoderConfig initial) throws IOException {
        MediaCodec attempt = MediaCodec.createEncoderByType(initial.mimeType());
        try {
            attempt.configure(
                    buildMediaFormat(initial), null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            return new ConfiguredEncoder(attempt, initial);
        } catch (IllegalArgumentException | MediaCodec.CodecException firstError) {
            int fallbackBitrate = EncoderConfig.fallbackBitrate(initial.bitrateBps());
            if (fallbackBitrate == initial.bitrateBps()) {
                safeReleaseOnConfigureFailure(attempt, firstError);
                throw firstError;
            }
            safeReleaseOnConfigureFailure(attempt, firstError);

            EncoderConfig fallbackConfig = initial.withBitrate(fallbackBitrate);
            MediaCodec retry = MediaCodec.createEncoderByType(fallbackConfig.mimeType());
            try {
                retry.configure(
                        buildMediaFormat(fallbackConfig),
                        null,
                        null,
                        MediaCodec.CONFIGURE_FLAG_ENCODE);
                return new ConfiguredEncoder(retry, fallbackConfig);
            } catch (RuntimeException secondError) {
                secondError.addSuppressed(firstError);
                safeReleaseOnConfigureFailure(retry, secondError);
                throw secondError;
            }
        }
    }

    private static void safeReleaseOnConfigureFailure(MediaCodec failedCodec, Throwable primary) {
        try {
            failedCodec.release();
        } catch (RuntimeException releaseError) {
            primary.addSuppressed(releaseError);
        }
    }

    private void drainLoop(MediaCodec activeCodec, HelperContracts.PacketSink sink) {
        MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
        try {
            while (running.get() && !Thread.currentThread().isInterrupted()) {
                int outputIndex = activeCodec.dequeueOutputBuffer(info, DEQUEUE_TIMEOUT_US);
                if (outputIndex == MediaCodec.INFO_TRY_AGAIN_LATER
                        || outputIndex == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                    continue;
                }
                if (outputIndex < 0) {
                    continue;
                }

                HelperContracts.EncodedPacket packet = null;
                boolean isEos = (info.flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0;
                try {
                    boolean isConfig = (info.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0;
                    boolean isKeyframe = (info.flags & MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0;
                    if (info.size > 0) {
                        ByteBuffer outputBuffer = activeCodec.getOutputBuffer(outputIndex);
                        if (outputBuffer == null) {
                            throw new IllegalStateException("MediaCodec returned null output buffer");
                        }
                        outputBuffer.position(info.offset);
                        outputBuffer.limit(info.offset + info.size);
                        byte[] encoded = new byte[info.size];
                        outputBuffer.get(encoded);
                        packet = new HelperContracts.EncodedPacket(
                                encoded, info.presentationTimeUs, isKeyframe, isConfig, isEos);
                    } else if (isEos) {
                        packet = new HelperContracts.EncodedPacket(
                                new byte[0], info.presentationTimeUs, false, false, true);
                    }
                } finally {
                    activeCodec.releaseOutputBuffer(outputIndex, false);
                }

                if (packet != null) {
                    sink.onPacket(packet);
                }
                if (isEos) {
                    break;
                }
            }
        } catch (IOException | RuntimeException e) {
            if (running.get()) {
                System.err.println(
                        "MediaCodecVideoEncoder drain stopped: " + e.getClass().getSimpleName());
            }
        } finally {
            running.set(false);
            close();
        }
    }

    @Override
    public void requestKeyframe() {
        synchronized (lifecycleLock) {
            if (!running.get() || codec == null || !codecStarted) {
                return;
            }
            Bundle params = new Bundle();
            params.putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0);
            codec.setParameters(params);
        }
    }

    @Override
    public void close() {
        running.set(false);
        if (!closed.compareAndSet(false, true)) {
            return;
        }

        Thread worker;
        synchronized (lifecycleLock) {
            worker = drainThread;
            drainThread = null;
        }
        if (worker != null && worker != Thread.currentThread()) {
            worker.interrupt();
            try {
                worker.join(DRAIN_JOIN_TIMEOUT_MS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        RuntimeException releaseFailure;
        synchronized (lifecycleLock) {
            releaseFailure = releaseResourcesLocked(null);
        }
        if (releaseFailure != null) {
            throw releaseFailure;
        }
    }

    private RuntimeException releaseResourcesLocked(Throwable existingFailure) {
        RuntimeException firstReleaseError = null;
        MediaCodec activeCodec = this.codec;
        Surface activeSurface = this.inputSurface;
        boolean wasStarted = this.codecStarted;
        this.codec = null;
        this.inputSurface = null;
        this.codecStarted = false;

        try {
            capture.close();
        } catch (RuntimeException e) {
            firstReleaseError = recordFailure(existingFailure, firstReleaseError, e);
        }

        if (activeCodec != null) {
            if (wasStarted) {
                try {
                    activeCodec.stop();
                } catch (RuntimeException e) {
                    firstReleaseError = recordFailure(existingFailure, firstReleaseError, e);
                }
            }
            try {
                activeCodec.release();
            } catch (RuntimeException e) {
                firstReleaseError = recordFailure(existingFailure, firstReleaseError, e);
            }
        }

        if (activeSurface != null) {
            try {
                activeSurface.release();
            } catch (RuntimeException e) {
                firstReleaseError = recordFailure(existingFailure, firstReleaseError, e);
            }
        }

        return firstReleaseError;
    }

    private static RuntimeException recordFailure(
            Throwable existingFailure, RuntimeException firstReleaseError, RuntimeException next) {
        if (existingFailure != null) {
            existingFailure.addSuppressed(next);
            return firstReleaseError;
        }
        if (firstReleaseError == null) {
            return next;
        }
        firstReleaseError.addSuppressed(next);
        return firstReleaseError;
    }

    private static final class ConfiguredEncoder {
        final MediaCodec codec;
        final EncoderConfig config;

        ConfiguredEncoder(MediaCodec codec, EncoderConfig config) {
            this.codec = codec;
            this.config = config;
        }
    }
}
