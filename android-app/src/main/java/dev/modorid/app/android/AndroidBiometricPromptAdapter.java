package dev.modorid.app.android;

import android.content.Context;
import android.content.DialogInterface;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.CancellationSignal;
import dev.modorid.app.BiometricSessionGate;
import dev.modorid.app.BiometricSessionGate.PromptOutcome;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javax.crypto.Cipher;

/**
 * Android platform adapter implementing {@link BiometricSessionGate.BiometricPromptBackend}
 * ({@code REQ-11}, {@code T-01}, {@code CON-01}).
 *
 * <p>Uses API 28+ {@link BiometricPrompt} isolated in {@link Api28BiometricPrompt} with an
 * optional {@link BiometricPrompt.CryptoObject} bound to an {@link AndroidKeyStoreWrapper}
 * auth-per-use {@link Cipher}. Enforces {@code BIOMETRIC_STRONG} on API 30+ (never
 * {@code DEVICE_CREDENTIAL}, so app code never invites PIN/passcode entry). Fails closed returning
 * {@link PromptOutcome#UNAVAILABLE} on API 26–27 unless an {@code androidx.biometric:biometric:1.1.0}
 * bridge is wired in a Gradle build.
 */
public final class AndroidBiometricPromptAdapter
        implements BiometricSessionGate.BiometricPromptBackend {
    public static final long DEFAULT_TIMEOUT_MS = 30_000L;

    private final Context context;
    private final Executor executor;
    private final Cipher authPerUseCipher;
    private final long timeoutMs;

    public AndroidBiometricPromptAdapter(Context context, Executor executor) {
        this(context, executor, null, DEFAULT_TIMEOUT_MS);
    }

    /**
     * @param context Android context hosting the biometric prompt
     * @param executor callback executor for prompt events and cancellation handling
     * @param authPerUseCipher optional {@code AndroidKeyStore} cipher requiring per-use strong auth
     * @param timeoutMs positive timeout in milliseconds before cancelling and failing closed
     */
    public AndroidBiometricPromptAdapter(
            Context context, Executor executor, Cipher authPerUseCipher, long timeoutMs) {
        this.context = Objects.requireNonNull(context, "context");
        this.executor = Objects.requireNonNull(executor, "executor");
        this.authPerUseCipher = authPerUseCipher;
        if (timeoutMs <= 0L) {
            throw new IllegalArgumentException("timeoutMs must be positive");
        }
        this.timeoutMs = timeoutMs;
    }

    @Override
    public PromptOutcome authenticate(String promptTitle, String promptSubtitle) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            // API 26-27 requires androidx.biometric:biometric:1.1.0; fail closed rather than bypass.
            return PromptOutcome.UNAVAILABLE;
        }
        try {
            return Api28BiometricPrompt.authenticate(
                    context, executor, authPerUseCipher, timeoutMs, promptTitle, promptSubtitle);
        } catch (SecurityException | IllegalStateException ex) {
            return PromptOutcome.ERROR;
        }
    }

    @Override
    public String toString() {
        return "AndroidBiometricPromptAdapter{hasCryptoObject=" + (authPerUseCipher != null)
                + ", timeoutMs=" + timeoutMs + "}";
    }

    private static final class Api28BiometricPrompt {
        private Api28BiometricPrompt() {
        }

        static PromptOutcome authenticate(
                Context context,
                Executor executor,
                Cipher cipher,
                long timeoutMs,
                String promptTitle,
                String promptSubtitle) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
                return PromptOutcome.UNAVAILABLE;
            }
            AtomicReference<PromptOutcome> resultRef = new AtomicReference<>(null);
            CountDownLatch latch = new CountDownLatch(1);
            CancellationSignal cancellationSignal = new CancellationSignal();

            BiometricPrompt.Builder builder = new BiometricPrompt.Builder(context)
                    .setTitle(promptTitle)
                    .setSubtitle(promptSubtitle)
                    .setNegativeButton(
                            "Cancel",
                            executor,
                            (DialogInterface dialog, int which) -> {
                                cancellationSignal.cancel();
                                resultRef.compareAndSet(null, PromptOutcome.CANCELLED);
                                latch.countDown();
                            });

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                Api30Authenticators.enforceBiometricStrong(builder);
            }

            BiometricPrompt prompt = builder.build();
            BiometricPrompt.AuthenticationCallback callback =
                    new BiometricPrompt.AuthenticationCallback() {
                        @Override
                        public void onAuthenticationSucceeded(
                                BiometricPrompt.AuthenticationResult result) {
                            boolean cryptoOk = cipher == null
                                    || (result != null
                                            && result.getCryptoObject() != null
                                            && result.getCryptoObject().getCipher() != null);
                            resultRef.compareAndSet(
                                    null,
                                    cryptoOk ? PromptOutcome.AUTHENTICATED : PromptOutcome.ERROR);
                            latch.countDown();
                        }

                        @Override
                        public void onAuthenticationError(int errorCode, CharSequence errString) {
                            resultRef.compareAndSet(null, mapErrorCode(errorCode));
                            latch.countDown();
                        }

                        @Override
                        public void onAuthenticationFailed() {
                            // Wait for OS retry, lockout, cancel, or timeout.
                        }
                    };

            if (cipher != null) {
                prompt.authenticate(
                        new BiometricPrompt.CryptoObject(cipher),
                        cancellationSignal,
                        executor,
                        callback);
            } else {
                prompt.authenticate(cancellationSignal, executor, callback);
            }

            try {
                boolean completed = latch.await(timeoutMs, TimeUnit.MILLISECONDS);
                if (!completed) {
                    cancellationSignal.cancel();
                    resultRef.compareAndSet(null, PromptOutcome.TIMEOUT);
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                cancellationSignal.cancel();
                resultRef.compareAndSet(null, PromptOutcome.CANCELLED);
            }

            PromptOutcome resolved = resultRef.get();
            return resolved != null ? resolved : PromptOutcome.ERROR;
        }

        private static PromptOutcome mapErrorCode(int errorCode) {
            if (errorCode == BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED
                    || errorCode == BiometricPrompt.BIOMETRIC_ERROR_CANCELED) {
                return PromptOutcome.CANCELLED;
            }
            if (errorCode == BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT
                    || errorCode == BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT) {
                return PromptOutcome.LOCKOUT;
            }
            if (errorCode == BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS
                    || errorCode == BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT) {
                return PromptOutcome.NOT_ENROLLED;
            }
            return PromptOutcome.ERROR;
        }
    }

    private static final class Api30Authenticators {
        private Api30Authenticators() {
        }

        static void enforceBiometricStrong(BiometricPrompt.Builder builder) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                // Never include DEVICE_CREDENTIAL so PIN/passcode entry is never requested (CON-01).
                builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG);
            }
        }
    }
}
