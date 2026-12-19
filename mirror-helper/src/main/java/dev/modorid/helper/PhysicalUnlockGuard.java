package dev.modorid.helper;

import java.util.Objects;

/**
 * Pure-Java guard enforcing configurable abort-on-physical-unlock policy ({@code T-01}).
 *
 * <p>When enabled during an active mirroring session, the first physical unlock event invokes the
 * abort callback exactly once (preventing duplicate teardown storms when Android emits repeated
 * {@code ACTION_USER_PRESENT} broadcasts). The callback is invoked outside the internal lock to
 * prevent lock-order deadlocks with session teardown.
 */
public final class PhysicalUnlockGuard {
    private final Object lock = new Object();
    private final Runnable abortCallback;
    private boolean abortOnPhysicalUnlock;
    private boolean sessionActive;
    private boolean unlockedWhileActive;
    private boolean abortTriggered;
    private int abortCount;
    private int ignoredUnlockCount;

    public PhysicalUnlockGuard(boolean abortOnPhysicalUnlock, Runnable abortCallback) {
        this.abortOnPhysicalUnlock = abortOnPhysicalUnlock;
        this.abortCallback = Objects.requireNonNull(abortCallback, "abortCallback");
    }

    public boolean isAbortOnPhysicalUnlock() {
        synchronized (lock) {
            return abortOnPhysicalUnlock;
        }
    }

    public void setAbortOnPhysicalUnlock(boolean enabled) {
        synchronized (lock) {
            this.abortOnPhysicalUnlock = enabled;
        }
    }

    /** Marks the mirroring session active and resets the per-session abort latch. */
    public void markSessionActive() {
        synchronized (lock) {
            sessionActive = true;
            unlockedWhileActive = false;
            abortTriggered = false;
        }
    }

    /** Marks the mirroring session inactive so unlock broadcasts are safely ignored. */
    public void markSessionInactive() {
        synchronized (lock) {
            sessionActive = false;
            unlockedWhileActive = false;
        }
    }

    /** Resets the unlocked latch when the device re-locks without re-arming a fired abort. */
    public void markDeviceLocked() {
        synchronized (lock) {
            unlockedWhileActive = false;
        }
    }

    /**
     * Handles a physical unlock notification. Fires {@code abortCallback} at most once per active
     * session when {@link #isAbortOnPhysicalUnlock()} is {@code true}.
     *
     * @return {@code true} if this event triggered session abort, {@code false} if disabled,
     *     session inactive, or a duplicate unlock after abort already fired
     */
    public boolean onPhysicalUnlockDetected() {
        boolean shouldFire;
        synchronized (lock) {
            if (!sessionActive || !abortOnPhysicalUnlock || abortTriggered) {
                ignoredUnlockCount++;
                return false;
            }
            unlockedWhileActive = true;
            abortTriggered = true;
            abortCount++;
            shouldFire = true;
        }
        if (shouldFire) {
            abortCallback.run();
        }
        return true;
    }

    public boolean isSessionActive() {
        synchronized (lock) {
            return sessionActive;
        }
    }

    public boolean isUnlockedWhileActive() {
        synchronized (lock) {
            return unlockedWhileActive;
        }
    }

    public boolean wasAbortTriggered() {
        synchronized (lock) {
            return abortTriggered;
        }
    }

    public int ignoredUnlockCount() {
        synchronized (lock) {
            return ignoredUnlockCount;
        }
    }

    public int abortCount() {
        synchronized (lock) {
            return abortCount;
        }
    }

    @Override
    public String toString() {
        synchronized (lock) {
            return "PhysicalUnlockGuard{abortOnPhysicalUnlock=" + abortOnPhysicalUnlock
                    + ", sessionActive=" + sessionActive
                    + ", unlockedWhileActive=" + unlockedWhileActive
                    + ", abortTriggered=" + abortTriggered
                    + ", abortCount=" + abortCount
                    + ", ignoredUnlockCount=" + ignoredUnlockCount
                    + "}";
        }
    }
}
