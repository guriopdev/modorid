package dev.modorid.app;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * OAuth 2.0 token-only Google Sign-In session container ({@code CON-01}, {@code CON-02},
 * {@code T-08}).
 *
 * <p>Modorid never requests, holds, transmits, or stores Google passwords or device PINs. Token
 * characters are stored defensively in a wipeable {@code char[]} buffer, redacted from
 * {@link #toString()}, and zeroed via {@link #clear()}.
 *
 * <p>Pure JDK 17 implementation with zero {@code android.*} dependencies.
 */
public final class GoogleAuthSession {
    public enum AuthProvider {
        GOOGLE_CREDENTIAL_MANAGER
    }

    public enum CredentialKind {
        OAUTH2_ID_TOKEN,
        OAUTH2_ACCESS_TOKEN
    }

    public static final int MIN_TOKEN_LEN = 16;
    public static final int MAX_TOKEN_LEN = 8192;

    private static final List<String> FORBIDDEN_ATTRIBUTE_SUBSTRINGS =
            List.of("password", "passcode", "pin", "secret_answer");

    private final AuthProvider provider;
    private final CredentialKind kind;
    private final char[] tokenChars;
    private final long issuedAtEpochSecs;
    private final long expiresAtEpochSecs;
    private boolean cleared;

    public GoogleAuthSession(
            CredentialKind kind,
            char[] tokenChars,
            long issuedAtEpochSecs,
            long expiresAtEpochSecs) {
        this(
                AuthProvider.GOOGLE_CREDENTIAL_MANAGER,
                kind,
                tokenChars,
                issuedAtEpochSecs,
                expiresAtEpochSecs);
    }

    public GoogleAuthSession(
            AuthProvider provider,
            CredentialKind kind,
            char[] tokenChars,
            long issuedAtEpochSecs,
            long expiresAtEpochSecs) {
        this.provider = Objects.requireNonNull(provider, "provider");
        this.kind = Objects.requireNonNull(kind, "kind");
        validateTokenChars(tokenChars);
        if (issuedAtEpochSecs < 0L) {
            throw new IllegalArgumentException("issuedAtEpochSecs must be non-negative");
        }
        if (expiresAtEpochSecs <= issuedAtEpochSecs) {
            throw new IllegalArgumentException(
                    "expiresAtEpochSecs must be greater than issuedAtEpochSecs");
        }
        this.tokenChars = tokenChars.clone();
        this.issuedAtEpochSecs = issuedAtEpochSecs;
        this.expiresAtEpochSecs = expiresAtEpochSecs;
        this.cleared = false;
    }

    public AuthProvider getProvider() {
        return provider;
    }

    public CredentialKind getKind() {
        return kind;
    }

    public long getIssuedAtEpochSecs() {
        return issuedAtEpochSecs;
    }

    public long getExpiresAtEpochSecs() {
        return expiresAtEpochSecs;
    }

    public synchronized boolean isCleared() {
        return cleared;
    }

    public synchronized boolean isExpired(long nowEpochSecs) {
        return cleared || nowEpochSecs >= expiresAtEpochSecs;
    }

    /** Wipes volatile token characters in memory and invalidates the session. */
    public synchronized void clear() {
        Arrays.fill(tokenChars, '\0');
        cleared = true;
    }

    /**
     * Returns a caller-owned defensive copy of the OAuth 2.0 token characters while the session is
     * active and unexpired (checked against system UTC epoch time).
     *
     * <p><strong>Security invariant ({@code CON-01}, {@code CON-02}, {@code T-08}):</strong> NEVER
     * write the returned token to BLE advertisements, FlatBuffers wire schemas, disk, or logs.
     * Zero the returned array via {@code Arrays.fill(buf, '\0')} immediately after verification.
     *
     * @throws IllegalStateException if the session has been cleared or expired
     */
    public char[] copyTokenBytesForVerification() {
        return copyTokenBytesForVerification(Instant.now().getEpochSecond());
    }

    /**
     * Deterministic overload of {@link #copyTokenBytesForVerification()} evaluating expiry against
     * {@code nowEpochSecs}.
     *
     * <p><strong>Security invariant ({@code CON-01}, {@code CON-02}, {@code T-08}):</strong> NEVER
     * write the returned token to BLE advertisements, FlatBuffers wire schemas, disk, or logs.
     * Zero the returned array via {@code Arrays.fill(buf, '\0')} immediately after verification.
     *
     * @throws IllegalStateException if the session has been cleared or expired at {@code nowEpochSecs}
     */
    public synchronized char[] copyTokenBytesForVerification(long nowEpochSecs) {
        if (cleared) {
            throw new IllegalStateException("GoogleAuthSession has been cleared");
        }
        if (nowEpochSecs >= expiresAtEpochSecs) {
            throw new IllegalStateException("GoogleAuthSession token has expired");
        }
        return tokenChars.clone();
    }

    /**
     * Enforces {@code CON-01}: rejects any auth payload/attribute map containing password,
     * passcode, PIN, or secret-answer fields (case-insensitive).
     *
     * @throws SecurityException if any key contains a forbidden credential field name
     */
    public static void validateNoPasswordField(Map<String, ?> attributes) {
        Objects.requireNonNull(attributes, "attributes");
        for (String key : attributes.keySet()) {
            if (key == null) {
                continue;
            }
            String normalized = key.toLowerCase(Locale.ROOT);
            for (String forbidden : FORBIDDEN_ATTRIBUTE_SUBSTRINGS) {
                if (normalized.contains(forbidden)) {
                    throw new SecurityException(
                            "forbidden credential field rejected per CON-01: " + key);
                }
            }
        }
    }

    @Override
    public String toString() {
        // Never emit token characters or account email per CON-02 / T-08.
        return "GoogleAuthSession{provider=" + provider
                + ", kind=" + kind
                + ", cleared=" + isCleared()
                + ", expiresAt=" + expiresAtEpochSecs + "}";
    }

    private static void validateTokenChars(char[] tokenChars) {
        if (tokenChars == null) {
            throw new IllegalArgumentException("OAuth token must not be null");
        }
        if (tokenChars.length < MIN_TOKEN_LEN || tokenChars.length > MAX_TOKEN_LEN) {
            throw new IllegalArgumentException(
                    "OAuth token length must be between " + MIN_TOKEN_LEN
                            + " and " + MAX_TOKEN_LEN + " characters");
        }
        boolean hasNonWhitespace = false;
        for (char c : tokenChars) {
            if (c == '\r' || c == '\n' || c == '\0') {
                throw new IllegalArgumentException(
                        "OAuth token must not contain control characters");
            }
            if (!Character.isWhitespace(c)) {
                hasNonWhitespace = true;
            }
        }
        if (!hasNonWhitespace) {
            throw new IllegalArgumentException("OAuth token must not be blank or whitespace-only");
        }
    }
}
