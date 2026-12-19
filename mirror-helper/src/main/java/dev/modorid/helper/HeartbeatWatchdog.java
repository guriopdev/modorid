package dev.modorid.helper;

/**
 * Pure-Java monotonic heartbeat timer and anti-replay sequence tracker matching Rust
 * {@code modorid-transport::heartbeat} ({@code T-03}, {@code T-07}).
 *
 * <p>Uses {@link #monotonicNowMs()} backed by {@link System#nanoTime()} so wall-clock adjustments
 * cannot suppress timeouts or forge liveness.
 */
public final class HeartbeatWatchdog {
    public static final long HEARTBEAT_INTERVAL_MS = 500L;
    public static final long HEARTBEAT_TIMEOUT_MS = 2_000L;
    public static final long TEARDOWN_DEADLINE_MS = 3_000L;

    private final long intervalMs;
    private final long timeoutMs;

    private long outboundSequence = 0L;
    private long lastPeerSequence = 0L;
    private long lastPeerSeenMs;
    private long lastSentMs;

    public HeartbeatWatchdog(long intervalMs, long timeoutMs, long startNowMs) {
        if (intervalMs <= 0L) {
            throw new IllegalArgumentException("intervalMs must be positive: " + intervalMs);
        }
        if (timeoutMs <= intervalMs) {
            throw new IllegalArgumentException(
                    "timeoutMs (" + timeoutMs + ") must exceed intervalMs (" + intervalMs + ")");
        }
        this.intervalMs = intervalMs;
        this.timeoutMs = timeoutMs;
        this.lastPeerSeenMs = startNowMs;
        this.lastSentMs = startNowMs;
    }

    /** Creates a watchdog using canonical Modorid timers ({@code 500 ms} / {@code 2000 ms}). */
    public static HeartbeatWatchdog withDefaultTimers(long startNowMs) {
        return new HeartbeatWatchdog(HEARTBEAT_INTERVAL_MS, HEARTBEAT_TIMEOUT_MS, startNowMs);
    }

    /** Returns monotonic milliseconds derived from {@link System#nanoTime()}. */
    public static long monotonicNowMs() {
        return System.nanoTime() / 1_000_000L;
    }

    public long intervalMs() {
        return intervalMs;
    }

    public long timeoutMs() {
        return timeoutMs;
    }

    /** Returns the next strictly increasing outbound heartbeat sequence ({@code 1, 2, 3, ...}). */
    public synchronized long nextOutboundSequence() {
        if (outboundSequence == Long.MAX_VALUE) {
            throw new IllegalStateException("outbound heartbeat sequence exhausted");
        }
        outboundSequence += 1L;
        return outboundSequence;
    }

    /**
     * Validates and records an inbound peer heartbeat.
     *
     * <p>Rejects any sequence {@code <= lastPeerSequence} (including {@code 0}, duplicates, and
     * out-of-order replays per {@code T-03}) without refreshing the timeout deadline. Backward
     * timestamps are clamped safely to {@code lastPeerSeenMs}.
     *
     * @return {@code true} if accepted and liveness deadline refreshed; {@code false} if rejected
     */
    public synchronized boolean recordPeerHeartbeat(long sequence, long nowMs) {
        if (sequence <= lastPeerSequence) {
            return false;
        }
        lastPeerSequence = sequence;
        if (nowMs > lastPeerSeenMs) {
            lastPeerSeenMs = nowMs;
        }
        return true;
    }

    /** Returns {@code true} when at least {@code intervalMs} has elapsed since last send. */
    public synchronized boolean shouldSendHeartbeat(long nowMs) {
        if (nowMs < lastSentMs) {
            return false;
        }
        return (nowMs - lastSentMs) >= intervalMs;
    }

    /** Records that an outbound heartbeat was sent at {@code nowMs}. */
    public synchronized void markHeartbeatSent(long nowMs) {
        if (nowMs > lastSentMs) {
            lastSentMs = nowMs;
        }
    }

    /** Returns {@code true} when elapsed time since last valid peer heartbeat {@code >= timeoutMs}. */
    public synchronized boolean isTimedOut(long nowMs) {
        return elapsedSinceLastPeerMs(nowMs) >= timeoutMs;
    }

    /** Returns non-negative elapsed milliseconds since the last accepted peer heartbeat. */
    public synchronized long elapsedSinceLastPeerMs(long nowMs) {
        if (nowMs <= lastPeerSeenMs) {
            return 0L;
        }
        return nowMs - lastPeerSeenMs;
    }
}
