package dev.modorid.helper;

import android.graphics.Rect;
import android.os.Build;
import android.os.IBinder;
import android.view.Surface;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Objects;

/**
 * Reflection wrapper around the hidden {@code android.view.SurfaceControl} virtual-display APIs
 * modeled on {@code scrcpy-server}.
 *
 * <p>All reflective failures fail loudly with descriptive {@link IllegalStateException} messages
 * rather than silently swallowing errors, and {@link #close()} destroys the display token
 * idempotently.
 */
public final class SurfaceControlCapture implements AutoCloseable {
    private static final int DEFAULT_LAYER_STACK = 0;

    private final Object lock = new Object();
    private Method destroyDisplayMethod;
    private IBinder displayToken;
    private boolean closed;

    /**
     * Creates a virtual display mirroring the primary display stack into {@code outputSurface}.
     *
     * @throws IllegalStateException if already created, already closed, or hidden APIs are
     *                               incompatible with the current Android release
     */
    public void createVirtualDisplay(
            String name, int width, int height, Surface outputSurface, boolean secure) {
        createVirtualDisplay(name, width, height, width, height, outputSurface, secure);
    }

    /**
     * Creates a virtual display projecting {@code sourceWidth x sourceHeight} onto
     * {@code width x height} in {@code outputSurface}.
     */
    public void createVirtualDisplay(
            String name,
            int sourceWidth,
            int sourceHeight,
            int width,
            int height,
            Surface outputSurface,
            boolean secure) {
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("Virtual display name must be non-blank");
        }
        if (sourceWidth <= 0 || sourceHeight <= 0 || width <= 0 || height <= 0) {
            throw new IllegalArgumentException("Virtual display dimensions must be positive");
        }
        Objects.requireNonNull(outputSurface, "outputSurface");

        synchronized (lock) {
            if (closed) {
                throw new IllegalStateException("SurfaceControlCapture is already closed");
            }
            if (displayToken != null) {
                throw new IllegalStateException("Virtual display has already been created");
            }

            IBinder createdToken = null;
            Method destroyMethod = null;
            try {
                Class<?> sc = Class.forName("android.view.SurfaceControl");
                Method createDisplay = sc.getMethod("createDisplay", String.class, boolean.class);
                Method openTransaction = sc.getMethod("openTransaction");
                Method closeTransaction = sc.getMethod("closeTransaction");
                Method setDisplaySurface = sc.getMethod("setDisplaySurface", IBinder.class, Surface.class);
                Method setDisplayProjection = sc.getMethod(
                        "setDisplayProjection", IBinder.class, int.class, Rect.class, Rect.class);
                Method setDisplayLayerStack = sc.getMethod("setDisplayLayerStack", IBinder.class, int.class);
                destroyMethod = sc.getMethod("destroyDisplay", IBinder.class);

                Object tokenObj = createDisplay.invoke(null, name, Boolean.valueOf(secure));
                if (!(tokenObj instanceof IBinder binder)) {
                    throw new IllegalStateException(
                            "SurfaceControl.createDisplay returned unexpected token type");
                }
                createdToken = binder;

                Rect layerStackRect = new Rect(0, 0, sourceWidth, sourceHeight);
                Rect displayRect = new Rect(0, 0, width, height);

                openTransaction.invoke(null);
                try {
                    setDisplaySurface.invoke(null, createdToken, outputSurface);
                    setDisplayProjection.invoke(
                            null, createdToken, Integer.valueOf(Surface.ROTATION_0), layerStackRect, displayRect);
                    setDisplayLayerStack.invoke(
                            null, createdToken, Integer.valueOf(DEFAULT_LAYER_STACK));
                } finally {
                    closeTransaction.invoke(null);
                }

                this.displayToken = createdToken;
                this.destroyDisplayMethod = destroyMethod;
            } catch (ReflectiveOperationException e) {
                IllegalStateException failure = buildFailure("createVirtualDisplay", e);
                cleanupFailedCreate(createdToken, destroyMethod, failure);
                throw failure;
            } catch (RuntimeException e) {
                cleanupFailedCreate(createdToken, destroyMethod, e);
                throw e;
            }
        }
    }

    /** Returns {@code true} if a virtual display token is currently active. */
    public boolean isActive() {
        synchronized (lock) {
            return displayToken != null && !closed;
        }
    }

    /**
     * Destroys the virtual display token idempotently.
     *
     * @throws IllegalStateException if {@code SurfaceControl.destroyDisplay} fails reflectively
     */
    @Override
    public void close() {
        IBinder token;
        Method destroyMethod;
        synchronized (lock) {
            if (closed) {
                return;
            }
            closed = true;
            token = displayToken;
            destroyMethod = destroyDisplayMethod;
            displayToken = null;
            destroyDisplayMethod = null;
        }

        if (token != null && destroyMethod != null) {
            try {
                destroyMethod.invoke(null, token);
            } catch (ReflectiveOperationException e) {
                throw buildFailure("destroyDisplay", e);
            }
        }
    }

    private static void cleanupFailedCreate(
            IBinder token, Method destroyMethod, Throwable primaryFailure) {
        if (token == null || destroyMethod == null) {
            return;
        }
        try {
            destroyMethod.invoke(null, token);
        } catch (ReflectiveOperationException cleanupError) {
            primaryFailure.addSuppressed(buildFailure("destroyDisplay(cleanup)", cleanupError));
        }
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
