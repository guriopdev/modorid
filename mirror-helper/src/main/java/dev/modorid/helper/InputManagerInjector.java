package dev.modorid.helper;

import Modorid.Protocol.InputEventType;
import Modorid.Protocol.InputModifier;
import android.os.Build;
import android.os.SystemClock;
import android.view.InputDevice;
import android.view.InputEvent;
import android.view.KeyCharacterMap;
import android.view.KeyEvent;
import android.view.MotionEvent;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Objects;

/**
 * Reflection-backed Android {@code InputManagerGlobal}/{@code InputManager} event injector.
 *
 * <p>Resolves {@code injectInputEvent(InputEvent, int)} from {@code InputManagerGlobal} (API 34+)
 * with fallback to {@code InputManager} (API 26–33). Error messages intentionally omit keycodes,
 * modifiers, and touch coordinates ({@code THREAT_MODEL.md} §5 / {@code T-08}).
 */
public final class InputManagerInjector implements HelperContracts.InputInjector {
    private static final int INJECT_INPUT_EVENT_MODE_ASYNC = 0;
    private static final int POINTER_SLOTS = InputCoordinateMapper.MAX_POINTER_ID + 1;

    private final InputCoordinateMapper coordinateMapper;
    private final Object inputManagerInstance;
    private final Method injectMethod;

    private final boolean[] pointerActive = new boolean[POINTER_SLOTS];
    private final long[] pointerDownTimes = new long[POINTER_SLOTS];
    private final float[] pointerX = new float[POINTER_SLOTS];
    private final float[] pointerY = new float[POINTER_SLOTS];
    private final Object stateLock = new Object();

    public InputManagerInjector(InputCoordinateMapper coordinateMapper) {
        this.coordinateMapper = Objects.requireNonNull(coordinateMapper, "coordinateMapper");
        ResolvedInjector resolved = resolveInjectInputEvent();
        this.inputManagerInstance = resolved.instance;
        this.injectMethod = resolved.method;
    }

    /** Maps FlatBuffers {@link InputModifier} bit flags to Android {@link KeyEvent} meta flags. */
    public static int mapModifiers(int wireModifiers) {
        int meta = 0;
        if ((wireModifiers & InputModifier.SHIFT) != 0) {
            meta |= KeyEvent.META_SHIFT_ON | KeyEvent.META_SHIFT_LEFT_ON;
        }
        if ((wireModifiers & InputModifier.CTRL) != 0) {
            meta |= KeyEvent.META_CTRL_ON | KeyEvent.META_CTRL_LEFT_ON;
        }
        if ((wireModifiers & InputModifier.ALT) != 0) {
            meta |= KeyEvent.META_ALT_ON | KeyEvent.META_ALT_LEFT_ON;
        }
        if ((wireModifiers & InputModifier.META) != 0) {
            meta |= KeyEvent.META_META_ON | KeyEvent.META_META_LEFT_ON;
        }
        if ((wireModifiers & InputModifier.CAPS_LOCK) != 0) {
            meta |= KeyEvent.META_CAPS_LOCK_ON;
        }
        return meta;
    }

    @Override
    public void inject(ProtocolCodec.DecodedInput input) {
        Objects.requireNonNull(input, "input");
        int metaState = mapModifiers(input.modifiers());
        switch (input.type()) {
            case InputEventType.TOUCH_DOWN,
                    InputEventType.TOUCH_MOVE,
                    InputEventType.TOUCH_UP -> injectTouch(input, metaState);
            case InputEventType.SCROLL -> injectScroll(input, metaState);
            case InputEventType.KEY -> injectKey(input, metaState);
            default -> throw new IllegalArgumentException(
                    "Unsupported input event type: " + input.type());
        }
    }

    private void injectTouch(ProtocolCodec.DecodedInput input, int metaState) {
        int pointerId = InputCoordinateMapper.clampPointerId(input.pointerId());
        if (pointerId < 0) {
            return;
        }
        InputCoordinateMapper.PixelPoint point =
                coordinateMapper.mapNormalizedToPixel(input.x(), input.y());
        if (point == null) {
            return;
        }

        long now = SystemClock.uptimeMillis();
        MotionEvent event = null;
        synchronized (stateLock) {
            int type = input.type();
            int action;
            int activeCountBefore = countActivePointers();

            if (type == InputEventType.TOUCH_DOWN) {
                if (pointerActive[pointerId]) {
                    return;
                }
                pointerActive[pointerId] = true;
                pointerDownTimes[pointerId] = now;
                pointerX[pointerId] = point.x();
                pointerY[pointerId] = point.y();
                int activeCount = activeCountBefore + 1;
                int pointerIndex = indexOfPointer(pointerId);
                action = activeCount == 1
                        ? MotionEvent.ACTION_DOWN
                        : MotionEvent.ACTION_POINTER_DOWN
                                | (pointerIndex << MotionEvent.ACTION_POINTER_INDEX_SHIFT);
                event = buildTouchEvent(earliestDownTime(), now, action, activeCount, metaState);
            } else if (type == InputEventType.TOUCH_MOVE) {
                if (!pointerActive[pointerId]) {
                    return;
                }
                pointerX[pointerId] = point.x();
                pointerY[pointerId] = point.y();
                event = buildTouchEvent(
                        earliestDownTime(), now, MotionEvent.ACTION_MOVE, activeCountBefore, metaState);
            } else {
                if (!pointerActive[pointerId]) {
                    return;
                }
                pointerX[pointerId] = point.x();
                pointerY[pointerId] = point.y();
                int pointerIndex = indexOfPointer(pointerId);
                long downTime = earliestDownTime();
                action = activeCountBefore == 1
                        ? MotionEvent.ACTION_UP
                        : MotionEvent.ACTION_POINTER_UP
                                | (pointerIndex << MotionEvent.ACTION_POINTER_INDEX_SHIFT);
                event = buildTouchEvent(downTime, now, action, activeCountBefore, metaState);
                pointerActive[pointerId] = false;
                pointerDownTimes[pointerId] = 0L;
            }
        }

        try {
            dispatchEvent(event, input.type());
        } finally {
            event.recycle();
        }
    }

    private void injectScroll(ProtocolCodec.DecodedInput input, int metaState) {
        InputCoordinateMapper.ScrollDelta delta =
                coordinateMapper.mapScrollDelta(input.x(), input.y());
        if (delta.dx() == 0.0f && delta.dy() == 0.0f) {
            return;
        }

        long now = SystemClock.uptimeMillis();
        MotionEvent.PointerProperties[] props = new MotionEvent.PointerProperties[1];
        props[0] = new MotionEvent.PointerProperties();
        props[0].id = 0;
        props[0].toolType = MotionEvent.TOOL_TYPE_MOUSE;

        MotionEvent.PointerCoords[] coords = new MotionEvent.PointerCoords[1];
        coords[0] = new MotionEvent.PointerCoords();
        coords[0].x = coordinateMapper.displayWidth() / 2.0f;
        coords[0].y = coordinateMapper.displayHeight() / 2.0f;
        coords[0].setAxisValue(MotionEvent.AXIS_HSCROLL, delta.dx());
        coords[0].setAxisValue(MotionEvent.AXIS_VSCROLL, delta.dy());

        MotionEvent event = MotionEvent.obtain(
                now,
                now,
                MotionEvent.ACTION_SCROLL,
                1,
                props,
                coords,
                metaState,
                0,
                1.0f,
                1.0f,
                0,
                0,
                InputDevice.SOURCE_MOUSE,
                0);
        try {
            dispatchEvent(event, InputEventType.SCROLL);
        } finally {
            event.recycle();
        }
    }

    private void injectKey(ProtocolCodec.DecodedInput input, int metaState) {
        long rawKeycode = input.keycode();
        if (rawKeycode <= 0L || rawKeycode > Integer.MAX_VALUE) {
            return;
        }
        int keycode = (int) rawKeycode;
        long now = SystemClock.uptimeMillis();
        KeyEvent down = new KeyEvent(
                now,
                now,
                KeyEvent.ACTION_DOWN,
                keycode,
                0,
                metaState,
                KeyCharacterMap.VIRTUAL_KEYBOARD,
                0,
                0,
                InputDevice.SOURCE_KEYBOARD);
        KeyEvent up = new KeyEvent(
                now,
                now,
                KeyEvent.ACTION_UP,
                keycode,
                0,
                metaState,
                KeyCharacterMap.VIRTUAL_KEYBOARD,
                0,
                0,
                InputDevice.SOURCE_KEYBOARD);
        dispatchEvent(down, InputEventType.KEY);
        dispatchEvent(up, InputEventType.KEY);
    }

    private void dispatchEvent(InputEvent event, int eventType) {
        try {
            Object result = injectMethod.invoke(
                    inputManagerInstance, event, Integer.valueOf(INJECT_INPUT_EVENT_MODE_ASYNC));
            if (Boolean.FALSE.equals(result)) {
                throw new IllegalStateException(
                        "InputManager rejected event of type " + InputEventType.name(eventType));
            }
        } catch (ReflectiveOperationException e) {
            Throwable detail = (e instanceof InvocationTargetException ite && ite.getCause() != null)
                    ? ite.getCause()
                    : e;
            // Omit exception message so keycodes/coordinates cannot leak (T-08).
            throw new IllegalStateException(
                    "Input injection failed for type "
                            + InputEventType.name(eventType)
                            + " (" + detail.getClass().getSimpleName() + ")",
                    e);
        }
    }

    private MotionEvent buildTouchEvent(
            long downTime, long eventTime, int action, int pointerCount, int metaState) {
        MotionEvent.PointerProperties[] props = new MotionEvent.PointerProperties[pointerCount];
        MotionEvent.PointerCoords[] coords = new MotionEvent.PointerCoords[pointerCount];
        int idx = 0;
        for (int id = 0; id < POINTER_SLOTS; id++) {
            if (!pointerActive[id]) {
                continue;
            }
            MotionEvent.PointerProperties pp = new MotionEvent.PointerProperties();
            pp.id = id;
            pp.toolType = MotionEvent.TOOL_TYPE_FINGER;
            props[idx] = pp;

            MotionEvent.PointerCoords pc = new MotionEvent.PointerCoords();
            pc.x = pointerX[id];
            pc.y = pointerY[id];
            pc.pressure = 1.0f;
            pc.size = 1.0f;
            coords[idx] = pc;
            idx++;
        }
        return MotionEvent.obtain(
                downTime,
                eventTime,
                action,
                pointerCount,
                props,
                coords,
                metaState,
                0,
                1.0f,
                1.0f,
                0,
                0,
                InputDevice.SOURCE_TOUCHSCREEN,
                0);
    }

    private int countActivePointers() {
        int count = 0;
        for (boolean active : pointerActive) {
            if (active) {
                count++;
            }
        }
        return count;
    }

    private int indexOfPointer(int pointerId) {
        int idx = 0;
        for (int id = 0; id < POINTER_SLOTS; id++) {
            if (!pointerActive[id]) {
                continue;
            }
            if (id == pointerId) {
                return idx;
            }
            idx++;
        }
        return -1;
    }

    private long earliestDownTime() {
        long earliest = Long.MAX_VALUE;
        for (int id = 0; id < POINTER_SLOTS; id++) {
            if (pointerActive[id] && pointerDownTimes[id] < earliest) {
                earliest = pointerDownTimes[id];
            }
        }
        return earliest == Long.MAX_VALUE ? SystemClock.uptimeMillis() : earliest;
    }

    private static ResolvedInjector resolveInjectInputEvent() {
        ReflectiveOperationException globalFailure = null;
        try {
            return resolveFromClass("android.hardware.input.InputManagerGlobal");
        } catch (ReflectiveOperationException e) {
            globalFailure = e;
        }

        try {
            return resolveFromClass("android.hardware.input.InputManager");
        } catch (ReflectiveOperationException legacyFailure) {
            IllegalStateException error = new IllegalStateException(
                    "Unable to resolve injectInputEvent on Android API "
                            + Build.VERSION.SDK_INT
                            + " (tried InputManagerGlobal and InputManager)",
                    legacyFailure);
            error.addSuppressed(globalFailure);
            throw error;
        }
    }

    private static ResolvedInjector resolveFromClass(String className)
            throws ReflectiveOperationException {
        Class<?> clazz = Class.forName(className);
        Method getInstance = clazz.getMethod("getInstance");
        Object instance = getInstance.invoke(null);
        if (instance == null) {
            throw new IllegalStateException(className + ".getInstance() returned null");
        }
        Method inject = clazz.getMethod("injectInputEvent", InputEvent.class, int.class);
        return new ResolvedInjector(instance, inject);
    }

    private static final class ResolvedInjector {
        final Object instance;
        final Method method;

        ResolvedInjector(Object instance, Method method) {
            this.instance = instance;
            this.method = method;
        }
    }
}
