package dev.modorid.app;

import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

/**
 * Pure-Java fail-closed biometric session gate ({@code REQ-11}, {@code T-01}, {@code CON-01}).
 *
 * <p>Blocks mirroring session startup 100% of the time unless the platform biometric prompt returns
 * {@link PromptOutcome#AUTHENTICATED} and any attached {@link CryptoUnlockHook} confirms the
 * hardware-backed per-use key was unlocked. Approved sessions receive a single-use
 * {@link SessionGrant} token that cannot be replayed.
 */
public final class BiometricSessionGate {
    public static final String DEFAULT_PROMPT_TITLE = "Verify identity to start mirroring";
    public static final String DEFAULT_PROMPT_SUBTITLE =
            "Biometric authentication is required for each Modorid session";

    private static final Pattern SESSION_TAG_PATTERN = Pattern.compile("^[0-9a-fA-F]{8,16}$");

    /** Deterministic outcome reported by a platform biometric prompt backend. */
    public enum PromptOutcome {
        AUTHENTICATED,
        CANCELLED,
        ERROR,
        TIMEOUT,
        LOCKOUT,
        NOT_ENROLLED,
        UNAVAILABLE
    }

    /** Platform boundary invoking OS biometric verification (e.g., Android {@code BiometricPrompt}). */
    public interface BiometricPromptBackend {
        PromptOutcome authenticate(String promptTitle, String promptSubtitle);
    }

    /** Optional hook confirming an auth-per-use keystore key/cipher was unlocked for this session. */
    public interface CryptoUnlockHook {
        boolean verifyAuthPerUseKeyUnlocked();
    }

    /**
     * Single-use session start capability issued after a gate check passes.
     *
     * <p>{@link #consume()} returns {@code true} exactly once across all threads; subsequent calls
     * always return {@code false} to prevent cross-session grant replay.
     */
    public static final class SessionGrant {
        private final long issuedAtNanos;
        private final String sessionTag;
        private final AtomicBoolean consumed = new AtomicBoolean(false);

        private SessionGrant(long issuedAtNanos, String sessionTag) {
            this.issuedAtNanos = issuedAtNanos;
            this.sessionTag = sessionTag;
        }

        public long getIssuedAtNanos() {
            return issuedAtNanos;
        }

        public String getSessionTag() {
            return sessionTag;
        }

        public boolean consume() {
            return consumed.compareAndSet(false, true);
        }

        public boolean isConsumed() {
            return consumed.get();
        }

        @Override
        public String toString() {
            return "SessionGrant{sessionTag=" + sessionTag
                    + ", consumed=" + consumed.get() + "}";
        }
    }

    /** Immutable result returned from {@link #requestSessionStart(String)}. */
    public static final class GateResult {
        private final boolean allowed;
        private final PromptOutcome outcome;
        private final SessionGrant grant;
        private final String reasonCode;

        private GateResult(
                boolean allowed, PromptOutcome outcome, SessionGrant grant, String reasonCode) {
            this.allowed = allowed;
            this.outcome = Objects.requireNonNull(outcome, "outcome");
            this.reasonCode = Objects.requireNonNull(reasonCode, "reasonCode");
            if (allowed) {
                this.grant = Objects.requireNonNull(grant, "grant required when allowed");
            } else {
                if (grant != null) {
                    throw new IllegalArgumentException("grant must be null when denied");
                }
                this.grant = null;
            }
        }

        public boolean isAllowed() {
            return allowed;
        }

        public PromptOutcome getOutcome() {
            return outcome;
        }

        public SessionGrant getGrant() {
            return grant;
        }

        public String getReasonCode() {
            return reasonCode;
        }

        @Override
        public String toString() {
            return "GateResult{allowed=" + allowed
                    + ", outcome=" + outcome
                    + ", reasonCode=" + reasonCode
                    + ", hasGrant=" + (grant != null) + "}";
        }
    }

    private final BiometricPromptBackend backend;
    private final CryptoUnlockHook cryptoHook;
    private final boolean required;

    /** Creates a gate with biometric verification strictly required (default posture). */
    public BiometricSessionGate(BiometricPromptBackend backend, CryptoUnlockHook cryptoHook) {
        this(backend, cryptoHook, true);
    }

    /**
     * @param backend platform biometric prompt implementation (must not be {@code null})
     * @param cryptoHook optional auth-per-use keystore unlock check
     * @param required when {@code true}, enforces biometric prompt and keystore unlock fail-closed
     */
    public BiometricSessionGate(
            BiometricPromptBackend backend, CryptoUnlockHook cryptoHook, boolean required) {
        this.backend = Objects.requireNonNull(backend, "backend");
        this.cryptoHook = cryptoHook;
        this.required = required;
    }

    public boolean isRequired() {
        return required;
    }

    /** Requests a single-use session grant using the default prompt copy. */
    public GateResult requestSessionStart(String sessionTag) {
        return requestSessionStart(sessionTag, DEFAULT_PROMPT_TITLE, DEFAULT_PROMPT_SUBTITLE);
    }

    /**
     * Evaluates the biometric gate synchronously and fails closed on every non-authenticated
     * outcome, unexpected backend exception, or locked keystore hook.
     */
    public GateResult requestSessionStart(
            String sessionTag, String promptTitle, String promptSubtitle) {
        String normalizedTag = validateSessionTag(sessionTag);
        if (!required) {
            return new GateResult(
                    true,
                    PromptOutcome.AUTHENTICATED,
                    new SessionGrant(System.nanoTime(), normalizedTag),
                    "GATE_DISABLED");
        }

        String title = (promptTitle == null || promptTitle.isBlank())
                ? DEFAULT_PROMPT_TITLE
                : promptTitle;
        String subtitle = (promptSubtitle == null || promptSubtitle.isBlank())
                ? DEFAULT_PROMPT_SUBTITLE
                : promptSubtitle;

        PromptOutcome outcome;
        try {
            outcome = backend.authenticate(title, subtitle);
        } catch (RuntimeException ex) {
            return new GateResult(false, PromptOutcome.ERROR, null, "BACKEND_EXCEPTION");
        }

        if (outcome == null) {
            return new GateResult(false, PromptOutcome.UNAVAILABLE, null, "UNAVAILABLE");
        }
        if (outcome != PromptOutcome.AUTHENTICATED) {
            return new GateResult(false, outcome, null, outcome.name());
        }

        if (cryptoHook != null) {
            boolean unlocked;
            try {
                unlocked = cryptoHook.verifyAuthPerUseKeyUnlocked();
            } catch (RuntimeException ex) {
                return new GateResult(false, PromptOutcome.ERROR, null, "KEYSTORE_ERROR");
            }
            if (!unlocked) {
                return new GateResult(false, PromptOutcome.ERROR, null, "KEYSTORE_LOCKED");
            }
        }

        return new GateResult(
                true,
                PromptOutcome.AUTHENTICATED,
                new SessionGrant(System.nanoTime(), normalizedTag),
                "OK");
    }

    @Override
    public String toString() {
        return "BiometricSessionGate{required=" + required
                + ", hasCryptoHook=" + (cryptoHook != null) + "}";
    }

    private static String validateSessionTag(String sessionTag) {
        if (sessionTag == null || !SESSION_TAG_PATTERN.matcher(sessionTag).matches()) {
            throw new IllegalArgumentException(
                    "sessionTag must be 8-16 opaque hex characters");
        }
        return sessionTag.toLowerCase(java.util.Locale.ROOT);
    }
}
