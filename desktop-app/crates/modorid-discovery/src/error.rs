use thiserror::Error;

/// Secret-free error type for BLE discovery, link-local IPv6 resolution, and fallback policies.
///
/// Variants intentionally never carry raw derivation secrets, rotating tokens, emails,
/// static MAC addresses, or device names (`CON-02`, `T-08`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DiscoveryError {
    #[error("BLE derivation secret must be exactly 32 bytes")]
    InvalidSecretLength,

    #[error("invalid Unix epoch timestamp for BLE token derivation")]
    InvalidEpoch,

    #[error("plaintext or non-pinned transport mode refused on non-loopback lane (CON-04)")]
    PlaintextFallbackRefused,

    #[error("invalid link-local IPv6 peer address: {0}")]
    InvalidLinkLocalIpv6(String),

    #[error("invalid discovery state transition from {current} on action {action}")]
    InvalidStateTransition {
        current: &'static str,
        action: &'static str,
    },

    #[error("BLE scanner error: {0}")]
    ScannerError(String),

    #[error("timed out waiting for paired BLE beacon")]
    DiscoveryTimeout,

    #[error("paired peer not found")]
    PeerNotFound,

    #[error("BLE advertisement privacy audit failed: {0}")]
    PrivacyAuditFailed(String),
}
