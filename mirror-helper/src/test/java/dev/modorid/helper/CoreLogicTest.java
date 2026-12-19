package dev.modorid.helper;

import dev.modorid.helper.InputCoordinateMapper.PixelPoint;
import dev.modorid.helper.InputCoordinateMapper.ScrollDelta;
import dev.modorid.helper.SessionState.Phase;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Zero-dependency JVM unit test suite for pure-Java {@code mirror-helper} core logic.
 */
public final class CoreLogicTest {
    private static final float EPS = 1e-4f;
    private static int passed;

    private CoreLogicTest() {}

    public static void main(String[] args) throws InterruptedException {
        testEncoderConfigDefaults();
        testEncoderConfigAlignEven();
        testEncoderConfigValidation();
        testEncoderConfigFallbackBitrate();

        testInputMapperCornersAndMidpoint();
        testInputMapperClampingAndInvalidFloats();
        testInputMapperScrollDelta();
        testInputMapperPointerIds();

        testSessionStateHappyPath();
        testSessionStateIllegalTransitions();
        testSessionStateIdempotentStopAndReason();
        testSessionStateDirectStopFromActive();
        testSessionStateConcurrentStop();

        System.out.println("PASS: CoreLogicTest (" + passed + " checks passed)");
    }

    private static void testEncoderConfigDefaults() {
        EncoderConfig cfg = EncoderConfig.default1080p60();
        assertEquals(EncoderConfig.MIME_AVC, cfg.mimeType(), "default mimeType");
        assertEquals(1920, cfg.width(), "default width");
        assertEquals(1080, cfg.height(), "default height");
        assertEquals(60, cfg.fps(), "default fps");
        assertEquals(8_000_000, cfg.bitrateBps(), "default bitrate");
        assertEquals(1, cfg.iFrameIntervalSec(), "default iFrameIntervalSec");
        assertEquals(0, cfg.maxBFrames(), "default maxBFrames");
        assertTrue(cfg.lowLatency(), "default lowLatency");
        assertTrue(cfg.cbrMode(), "default cbrMode");
        assertEquals("max-bframes", EncoderConfig.KEY_MAX_B_FRAMES, "KEY_MAX_B_FRAMES");
        assertEquals("low-latency", EncoderConfig.KEY_LOW_LATENCY, "KEY_LOW_LATENCY");
        cfg.validate();
        passed++;
    }

    private static void testEncoderConfigAlignEven() {
        assertEquals(1080, EncoderConfig.alignEven(1081), "alignEven odd down");
        assertEquals(1080, EncoderConfig.alignEven(1080), "alignEven even unchanged");
        assertEquals(16, EncoderConfig.alignEven(17), "alignEven 17 -> 16");
        assertEquals(16, EncoderConfig.alignEven(15), "alignEven clamps to min 16");
        assertEquals(16, EncoderConfig.alignEven(1), "alignEven 1 -> 16");
        assertThrowsIllegalArg(() -> EncoderConfig.alignEven(0), "alignEven(0)");
        assertThrowsIllegalArg(() -> EncoderConfig.alignEven(-8), "alignEven(-8)");
    }

    private static void testEncoderConfigValidation() {
        assertThrowsIllegalArg(
                () -> new EncoderConfig("video/hevc", 1920, 1080, 60, 8_000_000, 1, 0, true, true),
                "non-AVC mime rejected");
        assertThrowsIllegalArg(
                () -> new EncoderConfig(null, 1920, 1080, 60, 8_000_000, 1, 0, true, true),
                "null mime rejected");
        assertThrowsIllegalArg(
                () -> new EncoderConfig(1081, 1080, 60, 8_000_000, 1, 0, true, true),
                "odd width rejected");
        assertThrowsIllegalArg(
                () -> new EncoderConfig(1920, 1079, 60, 8_000_000, 1, 0, true, true),
                "odd height rejected");
        assertThrowsIllegalArg(
                () -> new EncoderConfig(14, 1080, 60, 8_000_000, 1, 0, true, true),
                "width < 16 rejected");
        assertThrowsIllegalArg(
                () -> new EncoderConfig(1920, 14, 60, 8_000_000, 1, 0, true, true),
                "height < 16 rejected");
        assertThrowsIllegalArg(
                () -> new EncoderConfig(1920, 1080, 0, 8_000_000, 1, 0, true, true),
                "fps 0 rejected");
        assertThrowsIllegalArg(
                () -> new EncoderConfig(1920, 1080, 121, 8_000_000, 1, 0, true, true),
                "fps > 120 rejected");
        assertThrowsIllegalArg(
                () -> new EncoderConfig(1920, 1080, 60, 0, 1, 0, true, true),
                "zero bitrate rejected");
        assertThrowsIllegalArg(
                () -> new EncoderConfig(1920, 1080, 60, 200_000, 1, 0, true, true),
                "below min bitrate rejected");
        assertThrowsIllegalArg(
                () -> new EncoderConfig(1920, 1080, 60, 60_000_000, 1, 0, true, true),
                "above max bitrate rejected");
        assertThrowsIllegalArg(
                () -> new EncoderConfig(1920, 1080, 60, 8_000_000, 0, 0, true, true),
                "iFrameIntervalSec 0 rejected");
        assertThrowsIllegalArg(
                () -> new EncoderConfig(1920, 1080, 60, 8_000_000, 1, 1, true, true),
                "maxBFrames > 0 rejected");
        assertThrowsIllegalArg(
                () -> new EncoderConfig(1920, 1080, 60, 8_000_000, 1, -1, true, true),
                "maxBFrames < 0 rejected");
        assertThrowsIllegalArg(
                () -> new EncoderConfig(1920, 1080, 60, 8_000_000, 1, 0, false, true),
                "lowLatency false rejected");
        assertThrowsIllegalArg(
                () -> new EncoderConfig(1920, 1080, 60, 8_000_000, 1, 0, true, false),
                "cbrMode false rejected");
    }

    private static void testEncoderConfigFallbackBitrate() {
        assertEquals(6_000_000, EncoderConfig.fallbackBitrate(8_000_000), "fallback 8M -> 6M");
        assertEquals(4_500_000, EncoderConfig.fallbackBitrate(6_000_000), "fallback 6M -> 4.5M");
        assertEquals(1_000_000, EncoderConfig.fallbackBitrate(1_200_000), "fallback floors at 1M");
        assertEquals(1_000_000, EncoderConfig.fallbackBitrate(500_000), "fallback below 1M floors at 1M");
        assertThrowsIllegalArg(() -> EncoderConfig.fallbackBitrate(0), "fallbackBitrate(0)");
        assertThrowsIllegalArg(() -> EncoderConfig.fallbackBitrate(-100), "fallbackBitrate(-100)");

        EncoderConfig lowered = EncoderConfig.default1080p60().withBitrate(4_000_000);
        assertEquals(4_000_000, lowered.bitrateBps(), "withBitrate updated");
        assertEquals(8_000_000, EncoderConfig.default1080p60().bitrateBps(), "default remains immutable");
    }

    private static void testInputMapperCornersAndMidpoint() {
        assertThrowsIllegalArg(() -> new InputCoordinateMapper(0, 1920), "zero width display rejected");
        assertThrowsIllegalArg(() -> new InputCoordinateMapper(1080, -1), "negative height display rejected");

        InputCoordinateMapper mapper = new InputCoordinateMapper(1080, 1920);
        assertPoint(0.0f, 0.0f, mapper.mapNormalizedToPixel(0.0f, 0.0f), "top-left corner");
        assertPoint(1079.0f, 0.0f, mapper.mapNormalizedToPixel(1.0f, 0.0f), "top-right corner");
        assertPoint(0.0f, 1919.0f, mapper.mapNormalizedToPixel(0.0f, 1.0f), "bottom-left corner");
        assertPoint(1079.0f, 1919.0f, mapper.mapNormalizedToPixel(1.0f, 1.0f), "bottom-right corner");
        assertPoint(539.5f, 959.5f, mapper.mapNormalizedToPixel(0.5f, 0.5f), "midpoint");

        InputCoordinateMapper singlePixel = new InputCoordinateMapper(1, 1);
        assertPoint(0.0f, 0.0f, singlePixel.mapNormalizedToPixel(0.5f, 0.5f), "1x1 display");
    }

    private static void testInputMapperClampingAndInvalidFloats() {
        InputCoordinateMapper mapper = new InputCoordinateMapper(1080, 1920);
        assertPoint(0.0f, 1919.0f, mapper.mapNormalizedToPixel(-0.2f, 1.5f), "clamp (-0.2, 1.5)");
        assertPoint(1079.0f, 0.0f, mapper.mapNormalizedToPixel(1.25f, -0.5f), "clamp (1.25, -0.5)");

        assertNull(mapper.mapNormalizedToPixel(Float.NaN, 0.5f), "NaN X returns null");
        assertNull(mapper.mapNormalizedToPixel(0.5f, Float.NaN), "NaN Y returns null");
        assertNull(mapper.mapNormalizedToPixel(Float.POSITIVE_INFINITY, 0.5f), "+Inf X returns null");
        assertNull(mapper.mapNormalizedToPixel(0.5f, Float.NEGATIVE_INFINITY), "-Inf Y returns null");
    }

    private static void testInputMapperScrollDelta() {
        InputCoordinateMapper mapper = new InputCoordinateMapper(1080, 1920);
        assertScroll(100.0f, -100.0f, mapper.mapScrollDelta(250.0f, -300.0f), "clamp extreme scroll");
        assertScroll(0.0f, 0.0f, mapper.mapScrollDelta(Float.NaN, Float.POSITIVE_INFINITY), "NaN/+Inf zeroed");
        assertScroll(0.0f, 0.0f, mapper.mapScrollDelta(Float.NEGATIVE_INFINITY, -0.0f), "-Inf/-0.0f zeroed");
        assertScroll(1.5f, -2.25f, mapper.mapScrollDelta(1.5f, -2.25f), "finite scroll preserved");

        ScrollDelta zeroed = mapper.mapScrollDelta(-0.0f, -0.0f);
        assertEquals(0, Float.floatToRawIntBits(zeroed.dx()), "positive zero dx");
        assertEquals(0, Float.floatToRawIntBits(zeroed.dy()), "positive zero dy");
    }

    private static void testInputMapperPointerIds() {
        assertEquals(0, InputCoordinateMapper.clampPointerId(0), "pointer 0 valid");
        assertEquals(5, InputCoordinateMapper.clampPointerId(5), "pointer 5 valid");
        assertEquals(9, InputCoordinateMapper.clampPointerId(9), "pointer 9 valid");
        assertEquals(-1, InputCoordinateMapper.clampPointerId(-1), "pointer -1 invalid");
        assertEquals(-1, InputCoordinateMapper.clampPointerId(10), "pointer 10 invalid");
        assertEquals(-1, InputCoordinateMapper.clampPointerId(Integer.MIN_VALUE), "pointer MIN invalid");
        assertEquals(-1, InputCoordinateMapper.clampPointerId(Integer.MAX_VALUE), "pointer MAX invalid");
    }

    private static void testSessionStateHappyPath() {
        SessionState state = new SessionState();
        assertEquals(Phase.IDLE, state.phase(), "initial phase IDLE");
        assertTrue(!state.isActive(), "IDLE not active");
        assertNull(state.stopReason(), "initial stopReason null");

        state.beginStart();
        assertEquals(Phase.STARTING, state.phase(), "phase STARTING");
        assertTrue(state.isActive(), "STARTING active");

        state.markStreaming();
        assertEquals(Phase.STREAMING, state.phase(), "phase STREAMING");
        assertTrue(state.isActive(), "STREAMING active");

        assertTrue(state.beginStop("window closed"), "first beginStop transitions");
        assertEquals(Phase.STOPPING, state.phase(), "phase STOPPING");
        assertTrue(!state.isActive(), "STOPPING not active");
        assertEquals("window closed", state.stopReason(), "stop reason recorded");

        assertTrue(state.markStopped(), "first markStopped transitions");
        assertEquals(Phase.STOPPED, state.phase(), "phase STOPPED");
        assertTrue(!state.isActive(), "STOPPED not active");
        assertTrue(!state.markStopped(), "second markStopped idempotent");
    }

    private static void testSessionStateIllegalTransitions() {
        SessionState idle = new SessionState();
        assertThrowsIllegalState(idle::markStreaming, "IDLE -> STREAMING throws");

        SessionState starting = new SessionState();
        starting.beginStart();
        assertThrowsIllegalState(starting::beginStart, "STARTING -> STARTING throws");

        SessionState streaming = new SessionState();
        streaming.beginStart();
        streaming.markStreaming();
        assertThrowsIllegalState(streaming::markStreaming, "STREAMING -> STREAMING throws");

        streaming.beginStop("eof");
        assertThrowsIllegalState(streaming::beginStart, "STOPPING -> STARTING throws");
        assertThrowsIllegalState(streaming::markStreaming, "STOPPING -> STREAMING throws");

        streaming.markStopped();
        assertThrowsIllegalState(streaming::beginStart, "STOPPED -> STARTING throws");
        assertThrowsIllegalState(streaming::markStreaming, "STOPPED -> STREAMING throws");
    }

    private static void testSessionStateIdempotentStopAndReason() {
        SessionState state = new SessionState();
        state.beginStart();
        state.markStreaming();

        assertTrue(state.beginStop("socket EOF"), "first stop wins");
        assertTrue(!state.beginStop("shutdown hook"), "second stop no-op");
        assertEquals("socket EOF", state.stopReason(), "first non-null reason preserved");
        assertTrue(state.markStopped(), "transition to STOPPED");
        assertTrue(!state.beginStop("late callback"), "stop after STOPPED no-op");
        assertEquals("socket EOF", state.stopReason(), "reason preserved after STOPPED");

        SessionState nullFirst = new SessionState();
        nullFirst.beginStart();
        assertTrue(nullFirst.beginStop(null), "null reason stop transitions");
        assertNull(nullFirst.stopReason(), "reason still null");
        assertTrue(!nullFirst.beginStop("heartbeat timeout"), "second stop does not re-transition");
        assertEquals("heartbeat timeout", nullFirst.stopReason(), "first non-null reason captured");
    }

    private static void testSessionStateDirectStopFromActive() {
        SessionState fromStarting = new SessionState();
        fromStarting.beginStart();
        assertTrue(fromStarting.markStopped(), "STARTING -> STOPPED allowed");
        assertEquals(Phase.STOPPED, fromStarting.phase(), "phase STOPPED from STARTING");

        SessionState fromStreaming = new SessionState();
        fromStreaming.beginStart();
        fromStreaming.markStreaming();
        assertTrue(fromStreaming.markStopped(), "STREAMING -> STOPPED allowed");
        assertEquals(Phase.STOPPED, fromStreaming.phase(), "phase STOPPED from STREAMING");
    }

    private static void testSessionStateConcurrentStop() throws InterruptedException {
        SessionState state = new SessionState();
        state.beginStart();
        state.markStreaming();

        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch start = new CountDownLatch(1);
        AtomicInteger winners = new AtomicInteger(0);

        Thread t1 = new Thread(() -> {
            ready.countDown();
            awaitQuietly(start);
            if (state.beginStop("reason-a")) {
                winners.incrementAndGet();
            }
        });
        Thread t2 = new Thread(() -> {
            ready.countDown();
            awaitQuietly(start);
            if (state.beginStop("reason-b")) {
                winners.incrementAndGet();
            }
        });

        t1.start();
        t2.start();
        ready.await();
        start.countDown();
        t1.join();
        t2.join();

        assertEquals(1, winners.get(), "exactly one thread wins beginStop");
        assertTrue("reason-a".equals(state.stopReason()) || "reason-b".equals(state.stopReason()),
                "winning reason recorded");
    }

    private static void awaitQuietly(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError("Interrupted waiting on latch", e);
        }
    }

    private static void assertPoint(float expectedX, float expectedY, PixelPoint actual, String label) {
        if (actual == null) {
            throw new AssertionError(label + ": expected (" + expectedX + ", " + expectedY + ") but got null");
        }
        if (Math.abs(expectedX - actual.x()) > EPS || Math.abs(expectedY - actual.y()) > EPS) {
            throw new AssertionError(label + ": expected (" + expectedX + ", " + expectedY + ") but got " + actual);
        }
        passed++;
    }

    private static void assertScroll(float expectedDx, float expectedDy, ScrollDelta actual, String label) {
        if (Math.abs(expectedDx - actual.dx()) > EPS || Math.abs(expectedDy - actual.dy()) > EPS) {
            throw new AssertionError(label + ": expected (" + expectedDx + ", " + expectedDy + ") but got " + actual);
        }
        passed++;
    }

    private static void assertEquals(Object expected, Object actual, String label) {
        if (!expected.equals(actual)) {
            throw new AssertionError(label + ": expected <" + expected + "> but got <" + actual + ">");
        }
        passed++;
    }

    private static void assertEquals(int expected, int actual, String label) {
        if (expected != actual) {
            throw new AssertionError(label + ": expected <" + expected + "> but got <" + actual + ">");
        }
        passed++;
    }

    private static void assertTrue(boolean condition, String label) {
        if (!condition) {
            throw new AssertionError(label + ": expected true");
        }
        passed++;
    }

    private static void assertNull(Object value, String label) {
        if (value != null) {
            throw new AssertionError(label + ": expected null but got <" + value + ">");
        }
        passed++;
    }

    private static void assertThrowsIllegalArg(Runnable action, String label) {
        try {
            action.run();
        } catch (IllegalArgumentException expected) {
            passed++;
            return;
        }
        throw new AssertionError(label + ": expected IllegalArgumentException");
    }

    private static void assertThrowsIllegalState(Runnable action, String label) {
        try {
            action.run();
        } catch (IllegalStateException expected) {
            passed++;
            return;
        }
        throw new AssertionError(label + ": expected IllegalStateException");
    }
}
