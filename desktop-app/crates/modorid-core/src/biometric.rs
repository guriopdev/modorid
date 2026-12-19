//! Cross-platform biometric session-gate trait, single-use authorization grant,
//! deterministic test mock, and fail-closed OS verifier contracts (`REQ-11`, `T-01`).
//!
//! Native WinRT `UserConsentVerifier` (Windows Hello) and `LocalAuthentication` (Touch ID)
//! bindings are intentionally feature-gated out of default builds so `modorid-core` compiles
//! with zero extra platform dependencies; platform contracts fail closed as
//! [`BiometricOutcome::Unavailable`] until native runtime adapters are attached.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Supported biometric verification backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BiometricBackendKind {
    WindowsHello,
    TouchId,
    PlatformUnsupported,
    MockTest,
}

impl BiometricBackendKind {
    /// Returns a stable non-PII snake_case identifier suitable for IPC DTOs and logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WindowsHello => "windows_hello",
            Self::TouchId => "touch_id",
            Self::PlatformUnsupported => "platform_unsupported",
            Self::MockTest => "mock_test",
        }
    }
}

/// Result of a single per-session biometric verification attempt.
///
/// Only [`BiometricOutcome::Authenticated`] permits session startup; every other outcome
/// fails closed and blocks the mirroring session 100% of the time (`T-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BiometricOutcome {
    Authenticated,
    Cancelled,
    Error,
    Timeout,
    Lockout,
    NotEnrolled,
    Unavailable,
}

impl BiometricOutcome {
    /// Returns a stable non-PII snake_case identifier suitable for IPC DTOs and logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Authenticated => "authenticated",
            Self::Cancelled => "cancelled",
            Self::Error => "error",
            Self::Timeout => "timeout",
            Self::Lockout => "lockout",
            Self::NotEnrolled => "not_enrolled",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Non-PII verification request passed to a [`BiometricVerifier`].
///
/// Never prompts for, accepts, or stores account passwords or PINs (`CON-01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BiometricRequest {
    /// Opaque ephemeral tag identifying this session attempt (never email, MAC, IP, or device name).
    pub session_tag: String,
    /// Static prompt explanation displayed by the OS consent dialog.
    pub reason: &'static str,
}

/// Cross-platform biometric verifier contract.
pub trait BiometricVerifier: Send + Sync {
    fn backend_kind(&self) -> BiometricBackendKind;
    fn verify(&self, req: &BiometricRequest) -> BiometricOutcome;
}

/// Single-use authorization capability issued exclusively by [`BiometricGate::authorize_session`].
///
/// Intentionally non-`Clone` and non-`Copy`, with atomic one-shot consumption so an approved
/// grant can never be replayed across multiple sessions.
pub struct SessionAuthGrant {
    session_tag: String,
    consumed: AtomicBool,
}

impl SessionAuthGrant {
    fn new(session_tag: impl Into<String>) -> Self {
        Self {
            session_tag: session_tag.into(),
            consumed: AtomicBool::new(false),
        }
    }

    /// Consumes this grant atomically, returning `true` exactly once and `false` on any replay.
    pub fn consume(&self) -> bool {
        self.consumed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Returns whether this grant has already been consumed.
    pub fn is_consumed(&self) -> bool {
        self.consumed.load(Ordering::Acquire)
    }

    /// Returns the opaque ephemeral session tag associated with this grant.
    pub fn session_tag(&self) -> &str {
        &self.session_tag
    }
}

impl fmt::Debug for SessionAuthGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionAuthGrant")
            .field("session_tag", &self.session_tag)
            .field("consumed", &self.is_consumed())
            .finish()
    }
}

/// Fail-closed per-session biometric authorization gate.
///
/// Never caches approval across sessions: when `required == true` (the default), every call
/// to [`BiometricGate::authorize_session`] invokes the underlying verifier freshly.
pub struct BiometricGate {
    verifier: Arc<dyn BiometricVerifier>,
    required: bool,
}

impl BiometricGate {
    /// Creates a fail-closed gate (`required = true`) using the provided verifier.
    pub fn new(verifier: Arc<dyn BiometricVerifier>) -> Self {
        Self {
            verifier,
            required: true,
        }
    }

    /// Creates a gate using the platform default fail-closed verifier (`required = true`).
    pub fn default_platform() -> Self {
        Self::new(default_platform_verifier())
    }

    /// Returns whether biometric verification is currently enforced.
    pub fn is_required(&self) -> bool {
        self.required
    }

    /// Updates whether biometric verification is required for future session starts.
    pub fn set_required(&mut self, required: bool) {
        self.required = required;
    }

    /// Returns the active verifier backend kind.
    pub fn backend_kind(&self) -> BiometricBackendKind {
        self.verifier.backend_kind()
    }

    /// Authorizes a single session attempt, returning a one-shot [`SessionAuthGrant`] only on
    /// [`BiometricOutcome::Authenticated`] (or when `required == false`).
    pub fn authorize_session(&self, session_tag: &str) -> Result<SessionAuthGrant, BiometricOutcome> {
        if !self.required {
            return Ok(SessionAuthGrant::new(session_tag));
        }
        let req = BiometricRequest {
            session_tag: session_tag.to_string(),
            reason: "Authorize Modorid mirroring session",
        };
        match self.verifier.verify(&req) {
            BiometricOutcome::Authenticated => Ok(SessionAuthGrant::new(session_tag)),
            other => Err(other),
        }
    }
}

impl Default for BiometricGate {
    fn default() -> Self {
        Self::default_platform()
    }
}

impl fmt::Debug for BiometricGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BiometricGate")
            .field("backend", &self.verifier.backend_kind())
            .field("required", &self.required)
            .finish()
    }
}

enum MockSchedule {
    Always(BiometricOutcome),
    Sequence(VecDeque<BiometricOutcome>),
}

/// Thread-safe deterministic biometric verifier for automated tests.
pub struct MockBiometricVerifier {
    schedule: Mutex<MockSchedule>,
    calls: AtomicUsize,
}

impl MockBiometricVerifier {
    /// Returns `outcome` on every verification attempt.
    pub fn always(outcome: BiometricOutcome) -> Self {
        Self {
            schedule: Mutex::new(MockSchedule::Always(outcome)),
            calls: AtomicUsize::new(0),
        }
    }

    /// Yields outcomes from `outcomes` in FIFO order, failing closed as
    /// [`BiometricOutcome::Unavailable`] once exhausted.
    pub fn from_sequence(outcomes: Vec<BiometricOutcome>) -> Self {
        Self {
            schedule: Mutex::new(MockSchedule::Sequence(VecDeque::from(outcomes))),
            calls: AtomicUsize::new(0),
        }
    }

    /// Returns the total number of times `verify` has been invoked.
    pub fn call_count(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }
}

impl BiometricVerifier for MockBiometricVerifier {
    fn backend_kind(&self) -> BiometricBackendKind {
        BiometricBackendKind::MockTest
    }

    fn verify(&self, _req: &BiometricRequest) -> BiometricOutcome {
        self.calls.fetch_add(1, Ordering::AcqRel);
        let Ok(mut guard) = self.schedule.lock() else {
            // Fail closed if test state lock is poisoned.
            return BiometricOutcome::Error;
        };
        match &mut *guard {
            MockSchedule::Always(outcome) => *outcome,
            MockSchedule::Sequence(queue) => queue
                .pop_front()
                .unwrap_or(BiometricOutcome::Unavailable),
        }
    }
}

impl fmt::Debug for MockBiometricVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockBiometricVerifier")
            .field("calls", &self.call_count())
            .finish()
    }
}

/// Windows Hello contract (`UserConsentVerifier`). Fails closed as
/// [`BiometricOutcome::Unavailable`] until native WinRT bindings are enabled.
#[cfg(target_os = "windows")]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsHelloContract;

#[cfg(target_os = "windows")]
impl BiometricVerifier for WindowsHelloContract {
    fn backend_kind(&self) -> BiometricBackendKind {
        BiometricBackendKind::WindowsHello
    }

    fn verify(&self, _req: &BiometricRequest) -> BiometricOutcome {
        BiometricOutcome::Unavailable
    }
}

/// macOS Touch ID contract (`LocalAuthentication`). Fails closed as
/// [`BiometricOutcome::Unavailable`] until native Objective-C/Swift bindings are enabled.
#[cfg(target_os = "macos")]
#[derive(Debug, Default, Clone, Copy)]
pub struct TouchIdContract;

#[cfg(target_os = "macos")]
impl BiometricVerifier for TouchIdContract {
    fn backend_kind(&self) -> BiometricBackendKind {
        BiometricBackendKind::TouchId
    }

    fn verify(&self, _req: &BiometricRequest) -> BiometricOutcome {
        BiometricOutcome::Unavailable
    }
}

/// Fail-closed fallback verifier for platforms without a wired OS biometric adapter.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableVerifier;

impl BiometricVerifier for UnavailableVerifier {
    fn backend_kind(&self) -> BiometricBackendKind {
        BiometricBackendKind::PlatformUnsupported
    }

    fn verify(&self, _req: &BiometricRequest) -> BiometricOutcome {
        BiometricOutcome::Unavailable
    }
}

/// Returns the fail-closed default biometric verifier for the current OS.
pub fn default_platform_verifier() -> Arc<dyn BiometricVerifier> {
    #[cfg(target_os = "windows")]
    {
        Arc::new(WindowsHelloContract)
    }
    #[cfg(target_os = "macos")]
    {
        Arc::new(TouchIdContract)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        Arc::new(UnavailableVerifier)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NON_AUTH_OUTCOMES: [BiometricOutcome; 6] = [
        BiometricOutcome::Cancelled,
        BiometricOutcome::Error,
        BiometricOutcome::Timeout,
        BiometricOutcome::Lockout,
        BiometricOutcome::NotEnrolled,
        BiometricOutcome::Unavailable,
    ];

    #[test]
    fn gate_defaults_to_required_and_blocks_all_non_auth_outcomes() {
        for outcome in NON_AUTH_OUTCOMES {
            let verifier = Arc::new(MockBiometricVerifier::always(outcome));
            let gate = BiometricGate::new(verifier.clone());
            assert!(gate.is_required());
            assert_eq!(
                gate.authorize_session("deadbeef")
                    .expect_err("non-auth outcome must block"),
                outcome
            );
            assert_eq!(verifier.call_count(), 1);
        }
    }

    #[test]
    fn fifty_repeated_cancels_block_fifty_out_of_fifty() {
        let verifier = Arc::new(MockBiometricVerifier::always(BiometricOutcome::Cancelled));
        let gate = BiometricGate::new(verifier.clone());
        let mut blocked = 0usize;
        for i in 0..50 {
            let tag = format!("sess{i:04x}");
            if matches!(gate.authorize_session(&tag), Err(BiometricOutcome::Cancelled)) {
                blocked += 1;
            }
        }
        assert_eq!(blocked, 50);
        assert_eq!(verifier.call_count(), 50);
    }

    #[test]
    fn single_use_grant_rejects_replay_and_sequence_does_not_cache() {
        let verifier = Arc::new(MockBiometricVerifier::from_sequence(vec![
            BiometricOutcome::Authenticated,
            BiometricOutcome::Cancelled,
        ]));
        let gate = BiometricGate::new(verifier.clone());

        let grant = gate
            .authorize_session("0123abcd")
            .expect("first attempt authenticated");
        assert_eq!(grant.session_tag(), "0123abcd");
        assert!(!grant.is_consumed());
        assert!(grant.consume(), "first consume succeeds");
        assert!(grant.is_consumed());
        assert!(!grant.consume(), "replay consume must fail");

        assert_eq!(
            gate.authorize_session("4567ef01")
                .expect_err("second attempt must fail"),
            BiometricOutcome::Cancelled
        );
        // Exhausted queue also fails closed as Unavailable.
        assert_eq!(
            gate.authorize_session("89ab0123")
                .expect_err("exhausted sequence must fail closed"),
            BiometricOutcome::Unavailable
        );
        assert_eq!(verifier.call_count(), 3);
    }

    #[test]
    fn default_platform_verifier_fails_closed() {
        let verifier = default_platform_verifier();
        let gate = BiometricGate::default_platform();
        assert!(gate.is_required());
        assert_eq!(
            gate.authorize_session("aabbccdd")
                .expect_err("platform contract must fail closed"),
            BiometricOutcome::Unavailable
        );
        #[cfg(target_os = "windows")]
        {
            assert_eq!(verifier.backend_kind(), BiometricBackendKind::WindowsHello);
            assert_eq!(
                WindowsHelloContract.verify(&BiometricRequest {
                    session_tag: "aabbccdd".to_string(),
                    reason: "test",
                }),
                BiometricOutcome::Unavailable
            );
        }
        #[cfg(target_os = "macos")]
        {
            assert_eq!(verifier.backend_kind(), BiometricBackendKind::TouchId);
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            assert_eq!(
                verifier.backend_kind(),
                BiometricBackendKind::PlatformUnsupported
            );
        }
    }

    #[test]
    fn disabling_requirement_allows_grant_without_invoking_verifier() {
        let verifier = Arc::new(MockBiometricVerifier::always(BiometricOutcome::Cancelled));
        let mut gate = BiometricGate::new(verifier.clone());
        gate.set_required(false);
        assert!(!gate.is_required());

        let grant = gate
            .authorize_session("feedface")
            .expect("optional gate disabled issues grant");
        assert!(grant.consume());
        assert!(!grant.consume());
        assert_eq!(verifier.call_count(), 0);
    }
}
