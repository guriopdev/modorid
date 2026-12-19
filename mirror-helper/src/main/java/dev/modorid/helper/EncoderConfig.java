package dev.modorid.helper;

import java.util.Objects;

/**
 * Pure-Java configuration model for low-latency H.264 MediaCodec encoding.
 *
 * <p>Enforces Modorid's Level 1 streaming invariants: {@code video/avc}, CBR mode,
 * zero B-frames, low-latency mode enabled, even-aligned dimensions (&gt;= 16),
 * and bounded frame rate and bitrate.
 */
public final class EncoderConfig {
    public static final String MIME_AVC = "video/avc";
    public static final String KEY_MAX_B_FRAMES = "max-bframes";
    public static final String KEY_LOW_LATENCY = "low-latency";

    public static final int MIN_DIMENSION = 16;
    public static final int MIN_FPS = 1;
    public static final int MAX_FPS = 120;
    public static final int MIN_BITRATE_BPS = 250_000;
    public static final int MAX_BITRATE_BPS = 50_000_000;
    public static final int FALLBACK_FLOOR_BITRATE_BPS = 1_000_000;

    public static final int DEFAULT_WIDTH = 1920;
    public static final int DEFAULT_HEIGHT = 1080;
    public static final int DEFAULT_FPS = 60;
    public static final int DEFAULT_BITRATE_BPS = 8_000_000;
    public static final int DEFAULT_IFRAME_INTERVAL_SEC = 1;

    private final String mimeType;
    private final int width;
    private final int height;
    private final int fps;
    private final int bitrateBps;
    private final int iFrameIntervalSec;
    private final int maxBFrames;
    private final boolean lowLatency;
    private final boolean cbrMode;

    public EncoderConfig(
            int width,
            int height,
            int fps,
            int bitrateBps,
            int iFrameIntervalSec,
            int maxBFrames,
            boolean lowLatency,
            boolean cbrMode) {
        this(MIME_AVC, width, height, fps, bitrateBps, iFrameIntervalSec, maxBFrames, lowLatency, cbrMode);
    }

    public EncoderConfig(
            String mimeType,
            int width,
            int height,
            int fps,
            int bitrateBps,
            int iFrameIntervalSec,
            int maxBFrames,
            boolean lowLatency,
            boolean cbrMode) {
        validateValues(
                mimeType,
                width,
                height,
                fps,
                bitrateBps,
                iFrameIntervalSec,
                maxBFrames,
                lowLatency,
                cbrMode);
        this.mimeType = mimeType;
        this.width = width;
        this.height = height;
        this.fps = fps;
        this.bitrateBps = bitrateBps;
        this.iFrameIntervalSec = iFrameIntervalSec;
        this.maxBFrames = maxBFrames;
        this.lowLatency = lowLatency;
        this.cbrMode = cbrMode;
    }

    /**
     * Returns the default Level 1 profile: 1920x1080 @ 60 fps, 8 Mbps CBR,
     * 1-second IDR interval, zero B-frames, low-latency enabled.
     */
    public static EncoderConfig default1080p60() {
        return new EncoderConfig(
                MIME_AVC,
                DEFAULT_WIDTH,
                DEFAULT_HEIGHT,
                DEFAULT_FPS,
                DEFAULT_BITRATE_BPS,
                DEFAULT_IFRAME_INTERVAL_SEC,
                0,
                true,
                true);
    }

    /**
     * Rounds a positive dimension down to an even integer, floored at {@link #MIN_DIMENSION}.
     *
     * @throws IllegalArgumentException if {@code value <= 0}
     */
    public static int alignEven(int value) {
        if (value <= 0) {
            throw new IllegalArgumentException("Dimension must be positive: " + value);
        }
        return Math.max(MIN_DIMENSION, value & ~1);
    }

    /**
     * Returns a stepped-down bitrate (75% of {@code currentBitrate}, floored at 1 Mbps)
     * for retrying encoder configuration if hardware rejects a higher bitrate.
     *
     * @throws IllegalArgumentException if {@code currentBitrate <= 0}
     */
    public static int fallbackBitrate(int currentBitrate) {
        if (currentBitrate <= 0) {
            throw new IllegalArgumentException("Bitrate must be positive: " + currentBitrate);
        }
        long stepped = (currentBitrate * 3L) / 4L;
        return (int) Math.max(FALLBACK_FLOOR_BITRATE_BPS, stepped);
    }

    /**
     * Re-validates all encoder invariants on this configuration.
     *
     * @throws IllegalArgumentException if any invariant is violated
     */
    public void validate() {
        validateValues(
                mimeType,
                width,
                height,
                fps,
                bitrateBps,
                iFrameIntervalSec,
                maxBFrames,
                lowLatency,
                cbrMode);
    }

    /**
     * Returns a copy of this configuration using {@code newBitrateBps}.
     */
    public EncoderConfig withBitrate(int newBitrateBps) {
        return new EncoderConfig(
                mimeType,
                width,
                height,
                fps,
                newBitrateBps,
                iFrameIntervalSec,
                maxBFrames,
                lowLatency,
                cbrMode);
    }

    private static void validateValues(
            String mimeType,
            int width,
            int height,
            int fps,
            int bitrateBps,
            int iFrameIntervalSec,
            int maxBFrames,
            boolean lowLatency,
            boolean cbrMode) {
        if (!MIME_AVC.equals(mimeType)) {
            throw new IllegalArgumentException("Unsupported MIME type (expected " + MIME_AVC + "): " + mimeType);
        }
        if (width < MIN_DIMENSION || (width % 2) != 0) {
            throw new IllegalArgumentException("Width must be even and >= " + MIN_DIMENSION + ": " + width);
        }
        if (height < MIN_DIMENSION || (height % 2) != 0) {
            throw new IllegalArgumentException("Height must be even and >= " + MIN_DIMENSION + ": " + height);
        }
        if (fps < MIN_FPS || fps > MAX_FPS) {
            throw new IllegalArgumentException(
                    "FPS must be in [" + MIN_FPS + ", " + MAX_FPS + "]: " + fps);
        }
        if (bitrateBps < MIN_BITRATE_BPS || bitrateBps > MAX_BITRATE_BPS) {
            throw new IllegalArgumentException(
                    "Bitrate must be in [" + MIN_BITRATE_BPS + ", " + MAX_BITRATE_BPS + "]: " + bitrateBps);
        }
        if (iFrameIntervalSec < 1) {
            throw new IllegalArgumentException("iFrameIntervalSec must be >= 1: " + iFrameIntervalSec);
        }
        if (maxBFrames != 0) {
            throw new IllegalArgumentException("maxBFrames must be 0 for low-latency mirroring: " + maxBFrames);
        }
        if (!lowLatency) {
            throw new IllegalArgumentException("lowLatency must be true for low-latency mirroring");
        }
        if (!cbrMode) {
            throw new IllegalArgumentException("cbrMode must be true for predictable streaming bitrate");
        }
    }

    public String mimeType() {
        return mimeType;
    }

    public int width() {
        return width;
    }

    public int height() {
        return height;
    }

    public int fps() {
        return fps;
    }

    public int bitrateBps() {
        return bitrateBps;
    }

    public int iFrameIntervalSec() {
        return iFrameIntervalSec;
    }

    public int maxBFrames() {
        return maxBFrames;
    }

    public boolean lowLatency() {
        return lowLatency;
    }

    public boolean cbrMode() {
        return cbrMode;
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof EncoderConfig other)) {
            return false;
        }
        return width == other.width
                && height == other.height
                && fps == other.fps
                && bitrateBps == other.bitrateBps
                && iFrameIntervalSec == other.iFrameIntervalSec
                && maxBFrames == other.maxBFrames
                && lowLatency == other.lowLatency
                && cbrMode == other.cbrMode
                && Objects.equals(mimeType, other.mimeType);
    }

    @Override
    public int hashCode() {
        return Objects.hash(
                mimeType, width, height, fps, bitrateBps, iFrameIntervalSec, maxBFrames, lowLatency, cbrMode);
    }

    @Override
    public String toString() {
        return "EncoderConfig{"
                + "mimeType='" + mimeType + '\''
                + ", width=" + width
                + ", height=" + height
                + ", fps=" + fps
                + ", bitrateBps=" + bitrateBps
                + ", iFrameIntervalSec=" + iFrameIntervalSec
                + ", maxBFrames=" + maxBFrames
                + ", lowLatency=" + lowLatency
                + ", cbrMode=" + cbrMode
                + '}';
    }
}
