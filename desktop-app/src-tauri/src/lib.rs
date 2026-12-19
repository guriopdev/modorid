//! Tauri v2 command bridge wrapping Modorid's core protocol, transport, and renderer validation.
//!
//! Cryptographic keys, TLS termination, and FlatBuffers decoding remain strictly inside Rust;
//! frontend-facing DTOs carry only minimal lifecycle metadata (`THREAT_MODEL.md` §1.2).

use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;

use modorid_core::renderer::validate_nv12_shader;
use modorid_protocol::PROTOCOL_VERSION;
use modorid_transport::tcp::{validate_security, TcpTransportConfig};
use modorid_transport::{TransportError, TransportSecurityMode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Request payload for initiating a Level 1 mirroring session from the desktop UI shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartSessionRequest {
    pub host: String,
    pub port: u16,
    /// Must remain `false` outside explicit local latency benchmarking (`CON-04`).
    #[serde(default)]
    pub allow_insecure_lan_dev: bool,
}

/// High-level mirroring session lifecycle reported to the desktop UI shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLifecycleState {
    Idle,
    Connecting,
    Streaming,
    Stopping,
}

/// Serializable mirror of [`TransportSecurityMode`] exposed in [`SessionStatus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionSecurityMode {
    LoopbackOnly,
    InsecureLanDevOnly,
    Tls13Pinned,
}

impl From<TransportSecurityMode> for SessionSecurityMode {
    fn from(mode: TransportSecurityMode) -> Self {
        match mode {
            TransportSecurityMode::LoopbackOnly => Self::LoopbackOnly,
            TransportSecurityMode::InsecureLanDevOnly => Self::InsecureLanDevOnly,
            TransportSecurityMode::Tls13Pinned => Self::Tls13Pinned,
        }
    }
}

/// Minimal session status snapshot returned to the desktop UI shell (no host/IP/secrets/PII).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStatus {
    pub state: SessionLifecycleState,
    pub protocol_version: u16,
    pub target_mode: Option<SessionSecurityMode>,
}

/// Serializable command-bridge errors (omits raw payloads, keys, and tokens per `T-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Error)]
#[serde(tag = "code", content = "message", rename_all = "snake_case")]
pub enum CommandError {
    #[error("invalid target address: {0}")]
    InvalidAddress(String),
    #[error(
        "refusing plaintext non-loopback target without explicit dev opt-in; Level 2 QUIC/TLS 1.3 required (CON-04)"
    )]
    InsecureAddressRefused,
    #[error("cannot run {action} while session state is {current:?}")]
    InvalidStateTransition {
        current: SessionLifecycleState,
        action: String,
    },
    #[error("NV12 shader validation failed: {0}")]
    ShaderValidationFailed(String),
    #[error("session controller state lock poisoned")]
    StatePoisoned,
    #[error("transport error: {0}")]
    Transport(String),
}

impl From<TransportError> for CommandError {
    fn from(err: TransportError) -> Self {
        match err {
            TransportError::InsecureAddressRefused(_) => Self::InsecureAddressRefused,
            other => Self::Transport(other.to_string()),
        }
    }
}

#[derive(Debug)]
struct SessionState {
    state: SessionLifecycleState,
    target_mode: Option<SessionSecurityMode>,
}

impl SessionState {
    fn new() -> Self {
        Self {
            state: SessionLifecycleState::Idle,
            target_mode: None,
        }
    }

    fn to_status(&self) -> SessionStatus {
        SessionStatus {
            state: self.state,
            protocol_version: PROTOCOL_VERSION,
            target_mode: self.target_mode,
        }
    }
}

/// Thread-safe command controller bridging Tauri IPC to Modorid's Rust crates.
#[derive(Debug)]
pub struct SessionController {
    state: Mutex<SessionState>,
}

impl Default for SessionController {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionController {
    /// Creates a new controller initialized in [`SessionLifecycleState::Idle`].
    pub fn new() -> Self {
        Self {
            state: Mutex::new(SessionState::new()),
        }
    }

    /// Validates target policy (`CON-04`) and NV12 shader integrity, transitioning `Idle -> Connecting`.
    pub fn start_session(&self, req: StartSessionRequest) -> Result<SessionStatus, CommandError> {
        let mut guard = self.state.lock().map_err(|_| CommandError::StatePoisoned)?;
        if guard.state != SessionLifecycleState::Idle {
            return Err(CommandError::InvalidStateTransition {
                current: guard.state,
                action: "start_session".to_string(),
            });
        }

        let addr = parse_target_addr(&req.host, req.port)?;
        let cfg = TcpTransportConfig {
            addr,
            allow_insecure_lan_dev: req.allow_insecure_lan_dev,
            connect_timeout: TcpTransportConfig::DEFAULT_CONNECT_TIMEOUT,
        };
        let mode = validate_security(&cfg)?;
        validate_nv12_shader().map_err(CommandError::ShaderValidationFailed)?;

        guard.state = SessionLifecycleState::Connecting;
        guard.target_mode = Some(SessionSecurityMode::from(mode));
        Ok(guard.to_status())
    }

    /// Transitions any active or pending session idempotently back to [`SessionLifecycleState::Idle`].
    ///
    /// When Phase 3 attaches a live `modorid_transport::TransportSession` handle, this method
    /// transitions through `Stopping`, invokes
    /// `session.disconnect(modorid_protocol::DisconnectReason::USER_CLOSED)`, and drops the handle.
    pub fn stop_session(&self) -> Result<SessionStatus, CommandError> {
        let mut guard = self.state.lock().map_err(|_| CommandError::StatePoisoned)?;
        if guard.state != SessionLifecycleState::Idle {
            guard.state = SessionLifecycleState::Stopping;
            // Phase 3 invokes `session.disconnect(DisconnectReason::USER_CLOSED)` before Idle.
            guard.state = SessionLifecycleState::Idle;
            guard.target_mode = None;
        }
        Ok(guard.to_status())
    }

    /// Returns the current session lifecycle snapshot without exposing network targets or secrets.
    pub fn get_session_status(&self) -> SessionStatus {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .to_status()
    }
}

fn parse_target_addr(host: &str, port: u16) -> Result<SocketAddr, CommandError> {
    if port == 0 {
        return Err(CommandError::InvalidAddress(
            "port must be in 1..=65535".to_string(),
        ));
    }
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err(CommandError::InvalidAddress(
            "host must not be empty".to_string(),
        ));
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let ip: IpAddr = unbracketed
        .parse()
        .map_err(|_| CommandError::InvalidAddress("host must be an IPv4 or IPv6 literal".into()))?;
    Ok(SocketAddr::new(ip, port))
}

#[cfg(feature = "tauri-app")]
mod tauri_bridge {
    use super::{CommandError, SessionController, SessionStatus, StartSessionRequest};

    #[tauri::command]
    fn start_session(
        controller: tauri::State<'_, SessionController>,
        req: StartSessionRequest,
    ) -> Result<SessionStatus, CommandError> {
        controller.start_session(req)
    }

    #[tauri::command]
    fn stop_session(
        controller: tauri::State<'_, SessionController>,
    ) -> Result<SessionStatus, CommandError> {
        controller.stop_session()
    }

    #[tauri::command]
    fn get_session_status(controller: tauri::State<'_, SessionController>) -> SessionStatus {
        controller.get_session_status()
    }

    /// Starts the Tauri v2 desktop application window (requires `build.rs` + `tauri-build` in Phase 3/4).
    pub fn run() {
        tauri::Builder::default()
            .manage(SessionController::new())
            .invoke_handler(tauri::generate_handler![
                start_session,
                stop_session,
                get_session_status
            ])
            .run(tauri::generate_context!())
            .expect("failed to run Modorid Tauri application");
    }
}

#[cfg(feature = "tauri-app")]
pub use tauri_bridge::run;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn req(host: &str, port: u16, allow_insecure_lan_dev: bool) -> StartSessionRequest {
        StartSessionRequest {
            host: host.to_string(),
            port,
            allow_insecure_lan_dev,
        }
    }

    #[test]
    fn initial_status_is_idle_with_protocol_version() {
        let controller = SessionController::new();
        let status = controller.get_session_status();
        assert_eq!(status.state, SessionLifecycleState::Idle);
        assert_eq!(status.protocol_version, PROTOCOL_VERSION);
        assert_eq!(status.target_mode, None);
    }

    #[test]
    fn start_session_loopback_transitions_to_connecting() {
        for host in ["127.0.0.1", "::1", "[::1]"] {
            let controller = SessionController::new();
            let status = controller
                .start_session(req(host, 27183, false))
                .expect("loopback address should transition to connecting");
            assert_eq!(status.state, SessionLifecycleState::Connecting);
            assert_eq!(status.protocol_version, PROTOCOL_VERSION);
            assert_eq!(status.target_mode, Some(SessionSecurityMode::LoopbackOnly));
            assert_eq!(controller.get_session_status(), status);
        }
    }

    #[test]
    fn double_start_is_rejected_without_corrupting_state() {
        let controller = SessionController::new();
        let first = controller
            .start_session(req("127.0.0.1", 27183, false))
            .expect("initial start succeeds");
        let err = controller
            .start_session(req("127.0.0.1", 27183, false))
            .expect_err("double-start must fail");
        assert_eq!(
            err,
            CommandError::InvalidStateTransition {
                current: SessionLifecycleState::Connecting,
                action: "start_session".to_string(),
            }
        );
        assert_eq!(controller.get_session_status(), first);
    }

    #[test]
    fn non_loopback_lan_rejected_without_opt_in_con04() {
        let controller = SessionController::new();
        let err = controller
            .start_session(req("192.168.1.5", 27183, false))
            .expect_err("non-loopback LAN must be refused without opt-in");
        assert_eq!(err, CommandError::InsecureAddressRefused);
        assert_eq!(
            controller.get_session_status().state,
            SessionLifecycleState::Idle
        );
        assert_eq!(controller.get_session_status().target_mode, None);
    }

    #[test]
    fn non_loopback_lan_allowed_only_with_explicit_dev_opt_in() {
        let controller = SessionController::new();
        let status = controller
            .start_session(req("192.168.1.5", 27183, true))
            .expect("explicit dev opt-in permits LAN dev mode");
        assert_eq!(status.state, SessionLifecycleState::Connecting);
        assert_eq!(
            status.target_mode,
            Some(SessionSecurityMode::InsecureLanDevOnly)
        );
    }

    #[test]
    fn invalid_host_and_zero_port_rejected() {
        for bad in [
            req("", 27183, false),
            req("   ", 27183, false),
            req("phone.local", 27183, false),
            req("127.0.0.1", 0, false),
        ] {
            let controller = SessionController::new();
            let err = controller
                .start_session(bad)
                .expect_err("invalid address must fail");
            assert!(matches!(err, CommandError::InvalidAddress(_)));
            assert_eq!(
                controller.get_session_status().state,
                SessionLifecycleState::Idle
            );
        }
    }

    #[test]
    fn stop_session_resets_idempotently() {
        let controller = SessionController::new();
        let idle = controller.stop_session().expect("stop while idle succeeds");
        assert_eq!(idle.state, SessionLifecycleState::Idle);
        assert_eq!(idle.target_mode, None);

        controller
            .start_session(req("127.0.0.1", 27183, false))
            .expect("start succeeds");
        let stopped = controller.stop_session().expect("stop resets to idle");
        assert_eq!(stopped.state, SessionLifecycleState::Idle);
        assert_eq!(stopped.protocol_version, PROTOCOL_VERSION);
        assert_eq!(stopped.target_mode, None);

        let stopped_again = controller
            .stop_session()
            .expect("repeated stop remains idempotent");
        assert_eq!(stopped_again, stopped);

        let restarted = controller
            .start_session(req("127.0.0.1", 27183, false))
            .expect("start succeeds again after stop");
        assert_eq!(restarted.state, SessionLifecycleState::Connecting);
    }

    #[test]
    fn session_status_serializes_cleanly_without_secrets_or_pii() {
        let controller = SessionController::new();
        let status = controller
            .start_session(req("127.0.0.1", 27183, false))
            .expect("start succeeds");

        let json_text = serde_json::to_string(&status).expect("status serializes to JSON");
        let value: serde_json::Value =
            serde_json::from_str(&json_text).expect("JSON parses cleanly");
        let obj = value.as_object().expect("status must be a JSON object");
        let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
        let expected: BTreeSet<&str> = ["protocol_version", "state", "target_mode"]
            .into_iter()
            .collect();
        assert_eq!(keys, expected);

        assert_eq!(obj["state"], "connecting");
        assert_eq!(obj["protocol_version"], PROTOCOL_VERSION);
        assert_eq!(obj["target_mode"], "loopback_only");
        assert!(!json_text.contains("127.0.0.1"));
        assert!(!json_text.contains("27183"));
    }
}
