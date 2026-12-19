package dev.modorid.helper;

import Modorid.Protocol.ScreenState;
import java.util.Objects;

/**
 * Pure-Java idempotent dark-screen state machine wrapping
 * {@link HelperContracts.DisplayController}.
 *
 * <p>Guarantees physical display restoration on disconnect, error, timeout, power-button press,
 * {@link #close()}, and explicit {@link #restore(String)} calls. If a restore call throws a
 * transient {@link RuntimeException}, {@link #isRestorePending()} stays {@code true} so a
 * subsequent restore or close retries restoration safely.
 */
public final class DarkScreenController implements HelperContracts.DisplayController, AutoCloseable {
    /** Lifecycle mode for physical display suppression during a mirroring session. */
    public enum ScreenMode {
        NORMAL,
        DARK_ACTIVE,
        RESTORED_LOCKED,
        CLOSED
    }

    private final Object lock = new Object();
    private final HelperContracts.DisplayController delegate;
    private boolean darkModeEnabled;
    private ScreenMode mode = ScreenMode.NORMAL;
    private boolean panelOff;
    private boolean restorePending;
    private boolean restoredAtLeastOnce;
    private int offCount;
    private int restoreAttempts;
    private int restoreSuccessCount;
    private int restoreFailureCount;
    private String lastRestoreReason;
    private String lastRestoreErrorClass;

    public DarkScreenController(
            HelperContracts.DisplayController delegate, boolean darkModeEnabled) {
        this.delegate = Objects.requireNonNull(delegate, "delegate");
        this.darkModeEnabled = darkModeEnabled;
    }

    public boolean isDarkModeEnabled() {
        synchronized (lock) {
            return darkModeEnabled;
        }
    }

    /**
     * Enables or disables dark screen mode. Disabling while {@link ScreenMode#DARK_ACTIVE}
     * immediately restores the physical display. Enabling after {@link #close()} throws
     * {@link IllegalStateException}.
     */
    public void setDarkModeEnabled(boolean enabled) {
        synchronized (lock) {
            if (enabled && mode == ScreenMode.CLOSED) {
                throw new IllegalStateException("DarkScreenController is closed");
            }
            this.darkModeEnabled = enabled;
            if (!enabled && (mode == ScreenMode.DARK_ACTIVE || panelOff)) {
                restoreLocked("USER_DISABLED");
            }
        }
    }

    /**
     * Turns the physical panel off once streaming is active and dark screen mode is enabled in
     * {@link ScreenMode#NORMAL}. Returns {@code false} if disabled, already dark, locked out by a
     * power-button press, or closed.
     *
     * <p>If the delegate throws a {@link RuntimeException}, immediately attempts a best-effort
     * recovery call to {@code setScreenPowerMode(true)} and throws {@link IllegalStateException}.
     */
    public boolean activateForStreaming() {
        synchronized (lock) {
            if (!darkModeEnabled || mode != ScreenMode.NORMAL) {
                return false;
            }
            try {
                delegate.setScreenPowerMode(false);
                mode = ScreenMode.DARK_ACTIVE;
                panelOff = true;
                restorePending = true;
                offCount++;
                return true;
            } catch (RuntimeException e) {
                panelOff = false;
                restorePending = true;
                recordRestoreReasonLocked("ACTIVATE_RECOVERY");
                restoreAttempts++;
                try {
                    delegate.setScreenPowerMode(true);
                    restorePending = false;
                    restoredAtLeastOnce = true;
                    restoreSuccessCount++;
                    lastRestoreErrorClass = null;
                } catch (RuntimeException recoveryError) {
                    restoreFailureCount++;
                    lastRestoreErrorClass = recoveryError.getClass().getSimpleName();
                    IllegalStateException failure = new IllegalStateException(
                            "Failed to enable dark screen mode ("
                                    + e.getClass().getSimpleName()
                                    + "); recovery restore failed ("
                                    + lastRestoreErrorClass + ")",
                            e);
                    failure.addSuppressed(recoveryError);
                    throw failure;
                }
                throw new IllegalStateException(
                        "Failed to enable dark screen mode ("
                                + e.getClass().getSimpleName() + ")",
                        e);
            }
        }
    }

    /**
     * Restores physical display power idempotently. Returns {@code true} if the delegate was
     * invoked and succeeded, or {@code false} if restoration was already completed cleanly.
     *
     * <p>On transient {@link RuntimeException}, {@link #isRestorePending()} stays {@code true} so
     * a later call retries, and the exception is rethrown.
     */
    public boolean restore(String reason) {
        synchronized (lock) {
            return restoreLocked(reason);
        }
    }

    /**
     * Never-throwing variant of {@link #restore(String)} intended for {@code finally} teardown
     * blocks. Records only the exception simple class name on failure and leaves
     * {@link #isRestorePending()} {@code true} for retry.
     */
    public boolean restoreSafely(String reason) {
        synchronized (lock) {
            try {
                return restoreLocked(reason);
            } catch (RuntimeException e) {
                System.err.println(
                        "DarkScreenController restore error: " + e.getClass().getSimpleName());
                return false;
            }
        }
    }

    /**
     * Restores physical display immediately and transitions to {@link ScreenMode#RESTORED_LOCKED}
     * (unless already {@link ScreenMode#CLOSED}) so dark screen does not re-engage automatically.
     */
    public void onPowerButtonPressed() {
        synchronized (lock) {
            restoreSafelyLocked("POWER_BUTTON");
            if (mode != ScreenMode.CLOSED) {
                mode = ScreenMode.RESTORED_LOCKED;
            }
        }
    }

    @Override
    public void setScreenPowerMode(boolean on) {
        if (on) {
            restoreSafely("EXPLICIT_ON");
        } else {
            activateForStreaming();
        }
    }

    /** Idempotently restores the physical panel safely and transitions terminally to CLOSED. */
    @Override
    public void close() {
        synchronized (lock) {
            restoreSafelyLocked("CLOSE");
            mode = ScreenMode.CLOSED;
        }
    }

    public boolean isPanelOff() {
        synchronized (lock) {
            return panelOff;
        }
    }

    public ScreenMode mode() {
        synchronized (lock) {
            return mode;
        }
    }

    public boolean isRestorePending() {
        synchronized (lock) {
            return restorePending;
        }
    }

    public int offCount() {
        synchronized (lock) {
            return offCount;
        }
    }

    public int restoreAttempts() {
        synchronized (lock) {
            return restoreAttempts;
        }
    }

    public int restoreSuccessCount() {
        synchronized (lock) {
            return restoreSuccessCount;
        }
    }

    public int restoreFailureCount() {
        synchronized (lock) {
            return restoreFailureCount;
        }
    }

    public String lastRestoreReason() {
        synchronized (lock) {
            return lastRestoreReason;
        }
    }

    public String lastRestoreErrorClass() {
        synchronized (lock) {
            return lastRestoreErrorClass;
        }
    }

    /** Returns the FlatBuffers {@link ScreenState} byte corresponding to current panel state. */
    public byte screenStateByte() {
        synchronized (lock) {
            return panelOff
                    ? (byte) ScreenState.DARK_MIRROR
                    : (byte) ScreenState.ON;
        }
    }

    @Override
    public String toString() {
        synchronized (lock) {
            return "DarkScreenController{mode=" + mode
                    + ", enabled=" + darkModeEnabled
                    + ", panelOff=" + panelOff
                    + ", restorePending=" + restorePending
                    + ", offCount=" + offCount
                    + ", restoreSuccessCount=" + restoreSuccessCount
                    + ", restoreFailureCount=" + restoreFailureCount
                    + "}";
        }
    }

    private boolean restoreLocked(String reason) {
        recordRestoreReasonLocked(reason);
        boolean mustRestore = panelOff
                || restorePending
                || !restoredAtLeastOnce
                || mode == ScreenMode.DARK_ACTIVE;
        if (!mustRestore) {
            return false;
        }
        restoreAttempts++;
        try {
            delegate.setScreenPowerMode(true);
            panelOff = false;
            restorePending = false;
            restoredAtLeastOnce = true;
            restoreSuccessCount++;
            lastRestoreErrorClass = null;
            if (mode == ScreenMode.DARK_ACTIVE) {
                mode = ScreenMode.NORMAL;
            }
            return true;
        } catch (RuntimeException e) {
            restorePending = true;
            restoreFailureCount++;
            lastRestoreErrorClass = e.getClass().getSimpleName();
            throw e;
        }
    }

    private void restoreSafelyLocked(String reason) {
        try {
            restoreLocked(reason);
        } catch (RuntimeException e) {
            System.err.println(
                    "DarkScreenController restore error: " + e.getClass().getSimpleName());
        }
    }

    private void recordRestoreReasonLocked(String reason) {
        if (lastRestoreReason == null && reason != null && !reason.isBlank()) {
            lastRestoreReason = reason;
        }
    }
}
