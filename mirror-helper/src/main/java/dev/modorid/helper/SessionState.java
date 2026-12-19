package dev.modorid.helper;

/**
 * Thread-safe, single-use session lifecycle state machine with idempotent teardown.
 *
 * <p>Legal forward progression is {@code IDLE -> STARTING -> STREAMING -> STOPPING -> STOPPED}.
 * Teardown ({@link #beginStop(String)} and {@link #markStopped()}) is reachable from any
 * non-terminal state, preserves the first non-null disconnect reason, and disallows restarting
 * once stopping or stopped.
 */
public final class SessionState {
    /** Lifecycle phase of a single mirroring session. */
    public enum Phase {
        IDLE,
        STARTING,
        STREAMING,
        STOPPING,
        STOPPED
    }

    private Phase phase = Phase.IDLE;
    private String stopReason;

    /**
     * Transitions from {@code IDLE} to {@code STARTING}.
     *
     * @throws IllegalStateException if the session is not in {@code IDLE}
     */
    public synchronized void beginStart() {
        if (phase != Phase.IDLE) {
            throw new IllegalStateException("Cannot start session from phase " + phase);
        }
        phase = Phase.STARTING;
    }

    /**
     * Transitions from {@code STARTING} to {@code STREAMING}.
     *
     * @throws IllegalStateException if the session is not in {@code STARTING}
     */
    public synchronized void markStreaming() {
        if (phase != Phase.STARTING) {
            throw new IllegalStateException("Cannot transition to STREAMING from phase " + phase);
        }
        phase = Phase.STREAMING;
    }

    /**
     * Initiates idempotent teardown from {@code IDLE}, {@code STARTING}, or {@code STREAMING}.
     *
     * <p>The first non-null {@code reason} is preserved across repeated calls.
     *
     * @return {@code true} if this call transitioned the session into {@code STOPPING};
     *         {@code false} if the session was already {@code STOPPING} or {@code STOPPED}
     */
    public synchronized boolean beginStop(String reason) {
        if (stopReason == null && reason != null) {
            stopReason = reason;
        }
        if (phase == Phase.STOPPING || phase == Phase.STOPPED) {
            return false;
        }
        phase = Phase.STOPPING;
        return true;
    }

    /**
     * Marks the session terminally {@code STOPPED} from any non-terminal state.
     *
     * @return {@code true} if this call transitioned to {@code STOPPED};
     *         {@code false} if already {@code STOPPED}
     */
    public synchronized boolean markStopped() {
        if (phase == Phase.STOPPED) {
            return false;
        }
        phase = Phase.STOPPED;
        return true;
    }

    public synchronized Phase phase() {
        return phase;
    }

    public synchronized boolean isActive() {
        return phase == Phase.STARTING || phase == Phase.STREAMING;
    }

    public synchronized String stopReason() {
        return stopReason;
    }
}
