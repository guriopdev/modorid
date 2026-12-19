package dev.modorid.helper;

import android.os.Build;
import android.os.IBinder;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Objects;

/**
 * Reflection wrapper around hidden Android display-power APIs ({@code SurfaceControl} and
 * {@code DisplayControl}) used by {@link DarkScreenController} to turn the physical panel off
 * during Dark Screen Mode and restore it immediately on teardown.
 *
 * <p>Supports Android API 26–28 ({@code getBuiltInDisplay}), API 29–33
 * ({@code getInternalDisplayToken}), and API 34+ QPR1+
 * ({@code com.android.server.display.DisplayControl.getPhysicalDisplayIds/Token}). All reflective
 * failures fail loudly with descriptive {@link IllegalStateException} messages.
 */
public final class SurfaceControlDisplayController implements HelperContracts.DisplayController {
    /** Hidden {@code SurfaceControl.POWER_MODE_OFF} constant. */
    public static final int POWER_MODE_OFF = 0;

    /** Hidden {@code SurfaceControl.POWER_MODE_NORMAL} constant. */
    public static final int POWER_MODE_NORMAL = 2;

    private static final int BUILT_IN_DISPLAY_ID_MAIN = 0;

    /** Injectable low-level power-mode invoker for deterministic JVM testing. */
    @FunctionalInterface
    public interface PowerModeInvoker {
        void setPowerMode(int powerMode);
    }

    private final Object lock = new Object();
    private final PowerModeInvoker invoker;
    private final boolean customInvoker;
    private Boolean lastRequestedOn;

    public SurfaceControlDisplayController() {
        this.invoker = SurfaceControlDisplayController::invokeAndroidSetDisplayPowerMode;
        this.customInvoker = false;
    }

    public SurfaceControlDisplayController(PowerModeInvoker invoker) {
        this.invoker = Objects.requireNonNull(invoker, "invoker");
        this.customInvoker = true;
    }

    @Override
    public void setScreenPowerMode(boolean on) {
        int powerMode = on ? POWER_MODE_NORMAL : POWER_MODE_OFF;
        synchronized (lock) {
            invoker.setPowerMode(powerMode);
            lastRequestedOn = Boolean.valueOf(on);
        }
    }

    public Boolean lastRequestedOn() {
        synchronized (lock) {
            return lastRequestedOn;
        }
    }

    @Override
    public String toString() {
        synchronized (lock) {
            return "SurfaceControlDisplayController{lastRequestedOn=" + lastRequestedOn
                    + ", customInvoker=" + customInvoker + "}";
        }
    }

    private static void invokeAndroidSetDisplayPowerMode(int powerMode) {
        try {
            Class<?> sc = Class.forName("android.view.SurfaceControl");
            IBinder displayToken = resolveInternalDisplayToken(sc);
            Method setDisplayPowerMode = sc.getMethod(
                    "setDisplayPowerMode", IBinder.class, int.class);
            setDisplayPowerMode.invoke(null, displayToken, Integer.valueOf(powerMode));
        } catch (ReflectiveOperationException e) {
            throw buildFailure("setDisplayPowerMode", e);
        }
    }

    private static IBinder resolveInternalDisplayToken(Class<?> surfaceControlClass) {
        Throwable lastFailure = null;

        // API 34+ QPR1+: com.android.server.display.DisplayControl
        try {
            Class<?> displayControl = Class.forName("com.android.server.display.DisplayControl");
            Method getIds = displayControl.getMethod("getPhysicalDisplayIds");
            Method getToken = displayControl.getMethod("getPhysicalDisplayToken", long.class);
            Object idsObj = getIds.invoke(null);
            if (idsObj instanceof long[] ids && ids.length > 0) {
                Object tokenObj = getToken.invoke(null, Long.valueOf(ids[0]));
                if (tokenObj instanceof IBinder binder) {
                    return binder;
                }
                lastFailure = new IllegalStateException(
                        "DisplayControl.getPhysicalDisplayToken returned unexpected token type");
            } else {
                lastFailure = new IllegalStateException(
                        "DisplayControl.getPhysicalDisplayIds returned no display IDs");
            }
        } catch (ReflectiveOperationException | RuntimeException e) {
            lastFailure = e;
        }

        // API 29–33: SurfaceControl.getInternalDisplayToken()
        try {
            Method getInternal = surfaceControlClass.getMethod("getInternalDisplayToken");
            Object tokenObj = getInternal.invoke(null);
            if (tokenObj instanceof IBinder binder) {
                return binder;
            }
            lastFailure = new IllegalStateException(
                    "SurfaceControl.getInternalDisplayToken returned unexpected token type");
        } catch (ReflectiveOperationException | RuntimeException e) {
            lastFailure = addSuppressed(e, lastFailure);
        }

        // API 26–28: SurfaceControl.getBuiltInDisplay(BUILT_IN_DISPLAY_ID_MAIN)
        try {
            Method getBuiltIn = surfaceControlClass.getMethod("getBuiltInDisplay", int.class);
            Object tokenObj = getBuiltIn.invoke(null, Integer.valueOf(BUILT_IN_DISPLAY_ID_MAIN));
            if (tokenObj instanceof IBinder binder) {
                return binder;
            }
            lastFailure = new IllegalStateException(
                    "SurfaceControl.getBuiltInDisplay returned unexpected token type");
        } catch (ReflectiveOperationException | RuntimeException e) {
            lastFailure = addSuppressed(e, lastFailure);
        }

        if (lastFailure instanceof ReflectiveOperationException roe) {
            throw buildFailure("resolveInternalDisplayToken", roe);
        }
        String causeClass = lastFailure != null ? lastFailure.getClass().getSimpleName() : "none";
        throw new IllegalStateException(
                "SurfaceControl.resolveInternalDisplayToken failed on Android API "
                        + Build.VERSION.SDK_INT + " (" + causeClass + ")",
                lastFailure);
    }

    private static Throwable addSuppressed(Throwable current, Throwable previous) {
        if (previous != null && previous != current) {
            current.addSuppressed(previous);
        }
        return current;
    }

    private static IllegalStateException buildFailure(String op, ReflectiveOperationException e) {
        Throwable detail = e;
        if (e instanceof InvocationTargetException ite && ite.getCause() != null) {
            detail = ite.getCause();
        }
        String detailMessage = detail.getMessage();
        String suffix = (detailMessage != null && !detailMessage.isBlank())
                ? ": " + detailMessage
                : "";
        return new IllegalStateException(
                "SurfaceControl." + op + " failed on Android API "
                        + Build.VERSION.SDK_INT + " (" + detail.getClass().getSimpleName() + ")" + suffix,
                e);
    }
}
