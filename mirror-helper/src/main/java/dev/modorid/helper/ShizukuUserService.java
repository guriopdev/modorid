package dev.modorid.helper;

import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Least-privilege Shizuku {@code UserService} binder enforcing explicit caller UID authorization
 * on every IPC transaction ({@code THREAT_MODEL.md} {@code T-09}).
 *
 * <p>Exposes ONLY four narrow transactions ({@code GET_VERSION}, {@code START_MIRROR},
 * {@code STOP_MIRROR}, {@code DESTROY}) and intentionally exposes zero arbitrary shell execution
 * methods.
 *
 * <p>Phase 3/4 integration: {@code android-app/} will bind this class via
 * {@code Shizuku.bindUserService(userServiceArgs, connection)}, supplying its own authenticated
 * package UID (or signature-backed {@link HelperContracts.CallerAuthorizer}) during service
 * initialization.
 */
public final class ShizukuUserService extends Binder {
    public static final String DESCRIPTOR = "dev.modorid.helper.IShizukuMirrorService";

    public static final int TRANSACTION_GET_VERSION = IBinder.FIRST_CALL_TRANSACTION;
    public static final int TRANSACTION_START_MIRROR = IBinder.FIRST_CALL_TRANSACTION + 1;
    public static final int TRANSACTION_STOP_MIRROR = IBinder.FIRST_CALL_TRANSACTION + 2;
    public static final int TRANSACTION_DESTROY = IBinder.FIRST_CALL_TRANSACTION + 3;

    private final HelperContracts.CallerAuthorizer callerAuthorizer;
    private final AtomicReference<MirrorSession> activeSession = new AtomicReference<>();

    public ShizukuUserService(int allowedCallerUid) {
        if (allowedCallerUid < 0) {
            throw new IllegalArgumentException("allowedCallerUid must be non-negative");
        }
        this.callerAuthorizer = callingUid -> {
            enforceCallerAuthorized(allowedCallerUid, callingUid);
            return true;
        };
    }

    public ShizukuUserService(HelperContracts.CallerAuthorizer callerAuthorizer) {
        this.callerAuthorizer = Objects.requireNonNull(callerAuthorizer, "callerAuthorizer");
    }

    /**
     * Pure-Java caller UID guard callable directly from desktop JVM tests without Android runtime
     * stubs.
     *
     * @throws SecurityException if {@code allowedUid < 0}, {@code callingUid < 0}, or
     *                           {@code callingUid != allowedUid}
     */
    public static void enforceCallerAuthorized(int allowedUid, int callingUid) {
        if (allowedUid < 0 || callingUid < 0 || callingUid != allowedUid) {
            throw new SecurityException("Unauthorized caller UID for privileged helper IPC");
        }
    }

    @Override
    protected boolean onTransact(int code, Parcel data, Parcel reply, int flags)
            throws RemoteException {
        // Enforce caller authorization strictly before reading parcel data or dispatching (T-09).
        enforceCallerAuthorized(callerAuthorizer, Binder.getCallingUid());

        switch (code) {
            case TRANSACTION_GET_VERSION -> {
                data.enforceInterface(DESCRIPTOR);
                reply.writeNoException();
                reply.writeInt(WireFraming.PROTOCOL_VERSION);
                return true;
            }
            case TRANSACTION_START_MIRROR -> {
                data.enforceInterface(DESCRIPTOR);
                int width = EncoderConfig.alignEven(data.readInt());
                int height = EncoderConfig.alignEven(data.readInt());
                int fps = data.readInt();
                int bitrateBps = data.readInt();
                EncoderConfig validated = new EncoderConfig(
                        width, height, fps, bitrateBps, 1, 0, true, true);
                validated.validate();
                // Transport socket handoff is wired by android-app/ in Phase 3/4.
                throw new IllegalStateException(
                        "ShizukuUserService start requires Phase 3/4 android-app transport binder");
            }
            case TRANSACTION_STOP_MIRROR -> {
                data.enforceInterface(DESCRIPTOR);
                stopActiveSession("SHIZUKU_STOP");
                reply.writeNoException();
                return true;
            }
            case TRANSACTION_DESTROY -> {
                data.enforceInterface(DESCRIPTOR);
                destroy();
                reply.writeNoException();
                return true;
            }
            default -> {
                return false;
            }
        }
    }

    /** Cleanly stops the active session, if any (idempotent). */
    public void stopActiveSession(String reason) {
        MirrorSession session = activeSession.getAndSet(null);
        if (session != null) {
            session.requestStop(reason);
        }
    }

    /** Shizuku {@code UserService} lifecycle teardown hook. */
    public void destroy() {
        stopActiveSession("SHIZUKU_DESTROY");
    }

    private static void enforceCallerAuthorized(
            HelperContracts.CallerAuthorizer authorizer, int callingUid) {
        if (callingUid < 0 || !authorizer.isCallerAllowed(callingUid)) {
            throw new SecurityException("Unauthorized caller UID for privileged helper IPC");
        }
    }
}
