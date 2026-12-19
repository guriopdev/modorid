package dev.modorid.app.android;

import android.content.Context;
import android.credentials.Credential;
import android.credentials.CredentialManager;
import android.credentials.CredentialOption;
import android.credentials.GetCredentialException;
import android.credentials.GetCredentialRequest;
import android.credentials.GetCredentialResponse;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.OutcomeReceiver;
import android.util.Base64;
import dev.modorid.app.GoogleAuthSession;
import dev.modorid.app.GoogleAuthSession.CredentialKind;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Executor;

/**
 * Token-only Google OAuth 2.0 helper wrapping Android 14+ {@link CredentialManager} with an
 * injectable {@link CredentialProviderBridge} for API 26–33 {@code androidx.credentials}
 * ({@code CON-01}).
 *
 * <p>Never registers {@code PasswordOption} and unconditionally rejects any password credential
 * response type with {@link SecurityException}.
 */
public final class CredentialManagerAuthHelper {
    public static final String PASSWORD_CREDENTIAL_TYPE =
            "android.credentials.TYPE_PASSWORD_CREDENTIAL";
    public static final String GOOGLE_ID_TOKEN_OPTION_TYPE =
            "com.google.android.libraries.identity.googleid.TYPE_GOOGLE_ID_TOKEN_CREDENTIAL";

    public static final String BUNDLE_KEY_ID_TOKEN =
            "com.google.android.libraries.identity.googleid.BUNDLE_KEY_ID_TOKEN";
    public static final String BUNDLE_KEY_SERVER_CLIENT_ID =
            "com.google.android.libraries.identity.googleid.BUNDLE_KEY_SERVER_CLIENT_ID";
    public static final String BUNDLE_KEY_FILTER_BY_AUTHORIZED_ACCOUNTS =
            "com.google.android.libraries.identity.googleid.BUNDLE_KEY_FILTER_BY_AUTHORIZED_ACCOUNTS";
    public static final String BUNDLE_KEY_AUTO_SELECT_ALLOWED =
            "com.google.android.libraries.identity.googleid.BUNDLE_KEY_AUTO_SELECT_ALLOWED";
    public static final String BUNDLE_KEY_NONCE =
            "com.google.android.libraries.identity.googleid.BUNDLE_KEY_NONCE";

    public static final long DEFAULT_TOKEN_TTL_SECS = 3600L;
    private static final int NONCE_BYTES = 32;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    /** Callback receiving either an OAuth 2.0 token-only session or a sanitized error code. */
    public interface AuthCallback {
        void onSuccess(GoogleAuthSession session);

        void onFailure(String errorCode, Throwable cause);
    }

    /**
     * Bridge allowing Jetpack {@code androidx.credentials} on API 26–33 (or test doubles) to plug
     * in without coupling this platform wrapper directly to AndroidX artifacts.
     */
    public interface CredentialProviderBridge {
        void requestOAuthToken(String serverClientId, String nonce, AuthCallback callback);
    }

    private final Context context;
    private final Executor executor;
    private final CredentialProviderBridge fallbackBridge;

    public CredentialManagerAuthHelper(CredentialProviderBridge fallbackBridge) {
        this.context = null;
        this.executor = null;
        this.fallbackBridge = Objects.requireNonNull(fallbackBridge, "fallbackBridge");
    }

    public CredentialManagerAuthHelper(
            Context context, Executor executor, CredentialProviderBridge fallbackBridge) {
        this.context = Objects.requireNonNull(context, "context");
        this.executor = Objects.requireNonNull(executor, "executor");
        this.fallbackBridge = fallbackBridge;
    }

    /**
     * Requests a Google OAuth 2.0 ID token only. Uses platform {@link CredentialManager} on
     * API 34+ when a {@link Context} is configured, or delegates to {@link CredentialProviderBridge}
     * on API 26–33.
     */
    public void requestGoogleOAuthToken(
            String serverClientId,
            CancellationSignal cancellationSignal,
            AuthCallback callback) {
        Objects.requireNonNull(callback, "callback");
        if (serverClientId == null || serverClientId.isBlank()) {
            throw new IllegalArgumentException("serverClientId must not be null or blank");
        }
        String nonce = generateNonce();
        if (context != null
                && executor != null
                && Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            Api34CredentialInvoker.requestToken(
                    context, serverClientId, nonce, cancellationSignal, executor, callback);
            return;
        }
        if (fallbackBridge != null) {
            fallbackBridge.requestOAuthToken(serverClientId, nonce, callback);
            return;
        }
        callback.onFailure("CREDENTIAL_PROVIDER_UNAVAILABLE", null);
    }

    /**
     * Validates a returned credential type and constructs a token-only {@link GoogleAuthSession}.
     *
     * @throws SecurityException if {@code credentialType} is a password credential or unsupported
     */
    public static GoogleAuthSession parseCredentialResponse(
            String credentialType,
            String idToken,
            long issuedAtEpochSecs,
            long expiresAtEpochSecs) {
        validateTokenOnlyResponseType(credentialType);
        if (idToken == null || idToken.isBlank()) {
            throw new IllegalArgumentException("OAuth ID token missing from credential response");
        }
        char[] tokenChars = idToken.toCharArray();
        try {
            return new GoogleAuthSession(
                    CredentialKind.OAUTH2_ID_TOKEN,
                    tokenChars,
                    issuedAtEpochSecs,
                    expiresAtEpochSecs);
        } finally {
            Arrays.fill(tokenChars, '\0');
        }
    }

    /**
     * Rejects password credentials ({@value #PASSWORD_CREDENTIAL_TYPE}) and any non-OAuth-ID-token
     * credential type per {@code CON-01}.
     *
     * @throws SecurityException if {@code credentialType} is forbidden or unsupported
     */
    public static void validateTokenOnlyResponseType(String credentialType) {
        if (credentialType == null || credentialType.isBlank()) {
            throw new SecurityException("credential response type missing");
        }
        if (PASSWORD_CREDENTIAL_TYPE.equals(credentialType)
                || credentialType.toLowerCase(Locale.ROOT).contains("password")) {
            throw new SecurityException("password credential response rejected per CON-01");
        }
        if (!GOOGLE_ID_TOKEN_OPTION_TYPE.equals(credentialType)) {
            throw new SecurityException("unsupported non-OAuth credential response type rejected");
        }
    }

    @Override
    public String toString() {
        // Omit client IDs, tokens, and account metadata per T-08.
        return "CredentialManagerAuthHelper{hasPlatformContext=" + (context != null)
                + ", hasFallbackBridge=" + (fallbackBridge != null) + "}";
    }

    private static String generateNonce() {
        byte[] nonceBytes = new byte[NONCE_BYTES];
        SECURE_RANDOM.nextBytes(nonceBytes);
        try {
            return Base64.encodeToString(
                    nonceBytes, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
        } finally {
            Arrays.fill(nonceBytes, (byte) 0);
        }
    }

    private static final class Api34CredentialInvoker {
        private Api34CredentialInvoker() {
        }

        static void requestToken(
                Context context,
                String serverClientId,
                String nonce,
                CancellationSignal cancellationSignal,
                Executor executor,
                AuthCallback callback) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                callback.onFailure("CREDENTIAL_PROVIDER_UNAVAILABLE", null);
                return;
            }
            CredentialManager manager =
                    (CredentialManager) context.getSystemService(Context.CREDENTIAL_SERVICE);
            if (manager == null) {
                callback.onFailure("CREDENTIAL_MANAGER_MISSING", null);
                return;
            }

            Bundle optionData = new Bundle();
            optionData.putString(BUNDLE_KEY_SERVER_CLIENT_ID, serverClientId);
            optionData.putBoolean(BUNDLE_KEY_FILTER_BY_AUTHORIZED_ACCOUNTS, false);
            optionData.putBoolean(BUNDLE_KEY_AUTO_SELECT_ALLOWED, false);
            optionData.putString(BUNDLE_KEY_NONCE, nonce);

            // Strictly request OAuth 2.0 Google ID token only; zero PasswordOption registered (CON-01).
            CredentialOption oauthOnlyOption = new CredentialOption.Builder(
                    GOOGLE_ID_TOKEN_OPTION_TYPE, optionData, optionData)
                    .setIsSystemProviderRequired(false)
                    .build();

            GetCredentialRequest request = new GetCredentialRequest.Builder(new Bundle())
                    .addCredentialOption(oauthOnlyOption)
                    .build();

            manager.getCredential(
                    context,
                    request,
                    cancellationSignal,
                    executor,
                    new OutcomeReceiver<GetCredentialResponse, GetCredentialException>() {
                        @Override
                        public void onResult(GetCredentialResponse response) {
                            try {
                                Credential credential = response.getCredential();
                                Bundle data = credential.getData();
                                if (data != null) {
                                    Map<String, Boolean> keyPresence = new LinkedHashMap<>();
                                    for (String key : data.keySet()) {
                                        keyPresence.put(key, Boolean.TRUE);
                                    }
                                    GoogleAuthSession.validateNoPasswordField(keyPresence);
                                }
                                long nowSecs = Instant.now().getEpochSecond();
                                String idToken =
                                        data == null ? null : data.getString(BUNDLE_KEY_ID_TOKEN);
                                GoogleAuthSession session = parseCredentialResponse(
                                        credential.getType(),
                                        idToken,
                                        nowSecs,
                                        nowSecs + DEFAULT_TOKEN_TTL_SECS);
                                callback.onSuccess(session);
                            } catch (SecurityException e) {
                                callback.onFailure("PASSWORD_CREDENTIAL_REJECTED", e);
                            } catch (RuntimeException e) {
                                callback.onFailure("INVALID_OAUTH_RESPONSE", e);
                            }
                        }

                        @Override
                        public void onError(GetCredentialException error) {
                            String code = error == null ? "CREDENTIAL_ERROR" : error.getType();
                            callback.onFailure(sanitizeErrorCode(code), error);
                        }
                    });
        }

        private static String sanitizeErrorCode(String rawType) {
            if (rawType == null || rawType.isBlank()) {
                return "CREDENTIAL_ERROR";
            }
            if (GetCredentialException.TYPE_USER_CANCELED.equals(rawType)) {
                return "USER_CANCELED";
            }
            if (GetCredentialException.TYPE_NO_CREDENTIAL.equals(rawType)) {
                return "NO_CREDENTIAL";
            }
            if (GetCredentialException.TYPE_INTERRUPTED.equals(rawType)) {
                return "INTERRUPTED";
            }
            return "CREDENTIAL_ERROR";
        }
    }
}
