package dev.modorid.helper;

import java.util.Objects;

/**
 * Pure-Java mapper converting normalized wire input coordinates to display pixels,
 * clamping scroll deltas, and validating multitouch pointer IDs.
 */
public final class InputCoordinateMapper {
    public static final float MAX_SCROLL_DELTA = 100.0f;
    public static final int MIN_POINTER_ID = 0;
    public static final int MAX_POINTER_ID = 9;

    private final int displayWidth;
    private final int displayHeight;

    /**
     * Creates a mapper for a display of positive pixel dimensions.
     *
     * @throws IllegalArgumentException if either dimension is {@code <= 0}
     */
    public InputCoordinateMapper(int displayWidth, int displayHeight) {
        if (displayWidth <= 0 || displayHeight <= 0) {
            throw new IllegalArgumentException(
                    "Display dimensions must be positive: " + displayWidth + "x" + displayHeight);
        }
        this.displayWidth = displayWidth;
        this.displayHeight = displayHeight;
    }

    public int displayWidth() {
        return displayWidth;
    }

    public int displayHeight() {
        return displayHeight;
    }

    /**
     * Maps normalized {@code [0.0, 1.0]} coordinates to pixel coordinates within
     * {@code [0, displayWidth - 1]} x {@code [0, displayHeight - 1]}.
     *
     * <p>Returns {@code null} if either input is {@code NaN} or infinite so invalid
     * wire packets can be dropped cleanly rather than injected.
     */
    public PixelPoint mapNormalizedToPixel(float normX, float normY) {
        if (!Float.isFinite(normX) || !Float.isFinite(normY)) {
            return null;
        }
        float clampedX = clamp(normX, 0.0f, 1.0f);
        float clampedY = clamp(normY, 0.0f, 1.0f);
        float px = normalizeZero(clampedX * (displayWidth - 1));
        float py = normalizeZero(clampedY * (displayHeight - 1));
        return new PixelPoint(px, py);
    }

    /**
     * Sanitizes scroll deltas by turning {@code NaN}/infinite inputs into {@code 0.0f}
     * and clamping finite values to {@code [-MAX_SCROLL_DELTA, MAX_SCROLL_DELTA]}.
     */
    public ScrollDelta mapScrollDelta(float dx, float dy) {
        float safeDx = Float.isFinite(dx)
                ? normalizeZero(clamp(dx, -MAX_SCROLL_DELTA, MAX_SCROLL_DELTA))
                : 0.0f;
        float safeDy = Float.isFinite(dy)
                ? normalizeZero(clamp(dy, -MAX_SCROLL_DELTA, MAX_SCROLL_DELTA))
                : 0.0f;
        return new ScrollDelta(safeDx, safeDy);
    }

    /**
     * Validates a raw pointer ID against {@code [0, 9]}.
     *
     * @return {@code rawId} if valid, or {@code -1} if out of range
     */
    public static int clampPointerId(int rawId) {
        if (rawId < MIN_POINTER_ID || rawId > MAX_POINTER_ID) {
            return -1;
        }
        return rawId;
    }

    private static float clamp(float value, float min, float max) {
        return Math.max(min, Math.min(max, value));
    }

    private static float normalizeZero(float value) {
        return value == 0.0f ? 0.0f : value;
    }

    /** Immutable pixel coordinate on the target Android display. */
    public static final class PixelPoint {
        private final float x;
        private final float y;

        public PixelPoint(float x, float y) {
            this.x = x;
            this.y = y;
        }

        public float x() {
            return x;
        }

        public float y() {
            return y;
        }

        @Override
        public boolean equals(Object obj) {
            if (this == obj) {
                return true;
            }
            if (!(obj instanceof PixelPoint other)) {
                return false;
            }
            return Float.compare(x, other.x) == 0 && Float.compare(y, other.y) == 0;
        }

        @Override
        public int hashCode() {
            return Objects.hash(x, y);
        }

        @Override
        public String toString() {
            return "PixelPoint{x=" + x + ", y=" + y + '}';
        }
    }

    /** Immutable sanitized scroll delta pair. */
    public static final class ScrollDelta {
        private final float dx;
        private final float dy;

        public ScrollDelta(float dx, float dy) {
            this.dx = dx;
            this.dy = dy;
        }

        public float dx() {
            return dx;
        }

        public float dy() {
            return dy;
        }

        @Override
        public boolean equals(Object obj) {
            if (this == obj) {
                return true;
            }
            if (!(obj instanceof ScrollDelta other)) {
                return false;
            }
            return Float.compare(dx, other.dx) == 0 && Float.compare(dy, other.dy) == 0;
        }

        @Override
        public int hashCode() {
            return Objects.hash(dx, dy);
        }

        @Override
        public String toString() {
            return "ScrollDelta{dx=" + dx + ", dy=" + dy + '}';
        }
    }
}
