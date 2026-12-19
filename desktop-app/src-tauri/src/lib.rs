//! Tauri v2 command bridge wrapping Modorid's core protocol, transport, and renderer validation.
//!
//! Cryptographic keys, TLS termination, and FlatBuffers decoding remain strictly inside Rust;
//! frontend-facing DTOs carry only minimal lifecycle metadata (`THREAT_MODEL.md` §1.2).

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use modorid_core::biometric::{
    default_platform_verifier, BiometricGate, BiometricOutcome, BiometricVerifier,
};
use modorid_core::clipboard::ClipboardSyncPolicy;
use modorid_core::renderer::validate_nv12_shader;
use modorid_discovery::{FallbackReason, LaneSecurityPolicy, TransportLane};
use modorid_logging::{
    export_sanitized_logs as export_logs_bundle, format_system_time_utc, ExportedLogsBundle,
    LogComponent, LogConfig, LogErrorCode, LogEventCode, LogLevel, RotatingJsonLogWriter,
    SanitizedLogEvent, SessionTag, EXPORT_SCHEMA_VERSION,
};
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

impl From<SessionSecurityMode> for TransportSecurityMode {
    fn from(mode: SessionSecurityMode) -> Self {
        match mode {
            SessionSecurityMode::LoopbackOnly => Self::LoopbackOnly,
            SessionSecurityMode::InsecureLanDevOnly => Self::InsecureLanDevOnly,
            SessionSecurityMode::Tls13Pinned => Self::Tls13Pinned,
        }
    }
}

/// BLE proximity discovery lifecycle state exposed to the desktop UI shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryScanState {
    Idle,
    Scanning,
    PeerFound,
    Unavailable,
}

/// Serializable carrier lane exposed in [`DiscoveryStatusDto`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportLaneDto {
    WifiDirectP2p,
    LanFallback,
    UsbLoopback,
}

impl From<TransportLane> for TransportLaneDto {
    fn from(lane: TransportLane) -> Self {
        match lane {
            TransportLane::WifiDirectP2p => Self::WifiDirectP2p,
            TransportLane::LanFallback => Self::LanFallback,
            TransportLane::UsbLoopback => Self::UsbLoopback,
        }
    }
}

impl From<TransportLaneDto> for TransportLane {
    fn from(lane: TransportLaneDto) -> Self {
        match lane {
            TransportLaneDto::WifiDirectP2p => Self::WifiDirectP2p,
            TransportLaneDto::LanFallback => Self::LanFallback,
            TransportLaneDto::UsbLoopback => Self::UsbLoopback,
        }
    }
}

/// Allowlisted non-PII reason explaining why Wi-Fi Direct fell back to LAN (`T-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackReasonDto {
    None,
    WifiDirectDisabled,
    WifiDirectUnsupported,
    HotspotActive,
    ChannelMatchUnsupported,
    ProbeTimeout,
    P2pGroupFailed,
}

impl From<FallbackReason> for FallbackReasonDto {
    fn from(reason: FallbackReason) -> Self {
        match reason {
            FallbackReason::None => Self::None,
            FallbackReason::WifiDirectDisabled => Self::WifiDirectDisabled,
            FallbackReason::WifiDirectUnsupported => Self::WifiDirectUnsupported,
            FallbackReason::HotspotActive => Self::HotspotActive,
            FallbackReason::ChannelMatchUnsupported => Self::ChannelMatchUnsupported,
            FallbackReason::ProbeTimeout => Self::ProbeTimeout,
            FallbackReason::P2pGroupFailed => Self::P2pGroupFailed,
        }
    }
}

/// Minimal non-PII discovered peer descriptor (no email, device name, MAC, IP, or secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPeerDto {
    pub peer_id: String,
    pub rotating_hash_hex: String,
    pub short_token_id: String,
    pub rssi_dbm: Option<i16>,
    pub lane: TransportLaneDto,
    pub security_mode: SessionSecurityMode,
}

/// Minimal non-PII discovery and lane snapshot returned to the desktop UI shell (`CON-02`, `T-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryStatusDto {
    pub scan_state: DiscoveryScanState,
    pub peer: Option<DiscoveredPeerDto>,
    pub fallback_reason: FallbackReasonDto,
    pub active_lane: Option<TransportLaneDto>,
    pub protocol_version: u16,
}

/// Minimal session status snapshot returned to the desktop UI shell (no host/IP/secrets/PII).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStatus {
    pub state: SessionLifecycleState,
    pub protocol_version: u16,
    pub target_mode: Option<SessionSecurityMode>,
}

/// Strictly allowlisted security & privacy settings exposed to the desktop UI shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecuritySettingsDto {
    pub biometric_required: bool,
    pub dark_screen_enabled: bool,
    pub abort_on_physical_unlock: bool,
    pub clipboard_sync_enabled: bool,
    pub biometric_backend: String,
}

/// Partial update payload for user-controlled security & privacy toggles.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSecuritySettingsRequest {
    pub biometric_required: Option<bool>,
    pub dark_screen_enabled: Option<bool>,
    pub abort_on_physical_unlock: Option<bool>,
    pub clipboard_sync_enabled: Option<bool>,
}

/// Non-PII summary of the active biometric verifier backend and most recent outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BiometricStatusDto {
    pub last_outcome: Option<String>,
    pub backend: String,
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
    #[error("discovered peer not found")]
    PeerNotFound,
    #[error(
        "refusing plaintext or non-pinned Wi-Fi Direct/LAN fallback; TLS 1.3 pinned required (CON-04)"
    )]
    PlaintextFallbackRefused,
    #[error("biometric verification blocked session start: {outcome}")]
    BiometricBlocked { outcome: String },
    #[error("logging error: {0}")]
    Logging(String),
    #[error("clipboard payload rejected: {reason}")]
    ClipboardRejected { reason: String },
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
    scan_state: DiscoveryScanState,
    discovered_peer: Option<DiscoveredPeerDto>,
    fallback_reason: FallbackReasonDto,
    active_lane: Option<TransportLaneDto>,
    biometric_required: bool,
    dark_screen_enabled: bool,
    abort_on_physical_unlock: bool,
    clipboard_policy: ClipboardSyncPolicy,
    last_biometric_outcome: Option<BiometricOutcome>,
    session_counter: u64,
    active_session_tag: Option<SessionTag>,
}

impl SessionState {
    fn new() -> Self {
        Self {
            state: SessionLifecycleState::Idle,
            target_mode: None,
            scan_state: DiscoveryScanState::Idle,
            discovered_peer: None,
            fallback_reason: FallbackReasonDto::None,
            active_lane: None,
            biometric_required: true,
            dark_screen_enabled: false,
            abort_on_physical_unlock: true,
            clipboard_policy: ClipboardSyncPolicy::default(),
            last_biometric_outcome: None,
            session_counter: 0,
            active_session_tag: None,
        }
    }

    fn next_session_tag(&mut self) -> Option<SessionTag> {
        self.session_counter = self.session_counter.wrapping_add(1);
        let raw = format!("{:08x}", self.session_counter);
        SessionTag::new(&raw).ok()
    }

    fn to_status(&self) -> SessionStatus {
        SessionStatus {
            state: self.state,
            protocol_version: PROTOCOL_VERSION,
            target_mode: self.target_mode,
        }
    }

    fn to_discovery_status(&self) -> DiscoveryStatusDto {
        DiscoveryStatusDto {
            scan_state: self.scan_state,
            peer: self.discovered_peer.clone(),
            fallback_reason: self.fallback_reason,
            active_lane: self.active_lane,
            protocol_version: PROTOCOL_VERSION,
        }
    }

    fn to_security_settings(&self, backend: &str) -> SecuritySettingsDto {
        SecuritySettingsDto {
            biometric_required: self.biometric_required,
            dark_screen_enabled: self.dark_screen_enabled,
            abort_on_physical_unlock: self.abort_on_physical_unlock,
            clipboard_sync_enabled: self.clipboard_policy.is_enabled(),
            biometric_backend: backend.to_string(),
        }
    }
}

/// Thread-safe command controller bridging Tauri IPC to Modorid's Rust crates.
pub struct SessionController {
    state: Mutex<SessionState>,
    biometric_verifier: Arc<dyn BiometricVerifier>,
    log_writer: Option<RotatingJsonLogWriter>,
}

impl fmt::Debug for SessionController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionController")
            .field("biometric_backend", &self.biometric_verifier.backend_kind())
            .field("has_log_writer", &self.log_writer.is_some())
            .finish()
    }
}

impl Default for SessionController {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionController {
    /// Creates a new fail-closed controller initialized in [`SessionLifecycleState::Idle`]
    /// with the platform default biometric verifier and no disk log writes.
    pub fn new() -> Self {
        Self::with_biometric_verifier(default_platform_verifier())
    }

    /// Creates a controller backed by a custom biometric verifier with zero disk writes.
    pub fn with_biometric_verifier(verifier: Arc<dyn BiometricVerifier>) -> Self {
        Self {
            state: Mutex::new(SessionState::new()),
            biometric_verifier: verifier,
            log_writer: None,
        }
    }

    /// Creates a controller with explicit biometric verifier and optional rotating JSONL logger.
    pub fn with_components(
        verifier: Arc<dyn BiometricVerifier>,
        log_config: Option<LogConfig>,
    ) -> Result<Self, CommandError> {
        let log_writer = match log_config {
            Some(cfg) => Some(
                RotatingJsonLogWriter::open(cfg)
                    .map_err(|err| CommandError::Logging(err.to_string()))?,
            ),
            None => None,
        };
        Ok(Self {
            state: Mutex::new(SessionState::new()),
            biometric_verifier: verifier,
            log_writer,
        })
    }

    fn emit_log(
        &self,
        level: LogLevel,
        component: LogComponent,
        event: LogEventCode,
        session_tag: Option<SessionTag>,
        error_code: Option<&str>,
    ) {
        let Some(writer) = &self.log_writer else {
            return;
        };
        let mut record = SanitizedLogEvent::now(level, component, event);
        record.protocol_version = Some(u32::from(PROTOCOL_VERSION));
        record.session_tag = session_tag;
        if let Some(code) = error_code {
            record.error_code = Some(LogErrorCode::sanitize(code).0);
        }
        // Best-effort diagnostics must never abort session teardown or fail-closed gating.
        let _ = writer.write_event(&record);
    }

    fn authorize_attempt(
        &self,
        required: bool,
        session_tag: Option<SessionTag>,
    ) -> Result<(), BiometricOutcome> {
        let tag_str = session_tag
            .as_ref()
            .map_or("00000000", SessionTag::as_str);
        let mut gate = BiometricGate::new(self.biometric_verifier.clone());
        gate.set_required(required);
        let grant = gate.authorize_session(tag_str)?;
        if !grant.consume() {
            return Err(BiometricOutcome::Error);
        }
        Ok(())
    }

    /// Validates target policy (`CON-04`), NV12 shader integrity, and fresh per-session
    /// biometric authorization, transitioning `Idle -> Connecting`.
    pub fn start_session(&self, req: StartSessionRequest) -> Result<SessionStatus, CommandError> {
        let (biometric_required, session_tag, mode) = {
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
            let tag = guard.next_session_tag();
            (guard.biometric_required, tag, mode)
        };

        // Run verifier without holding the state mutex so UI polling cannot stall on OS prompts.
        let auth_result = self.authorize_attempt(biometric_required, session_tag.clone());

        let mut guard = self.state.lock().map_err(|_| CommandError::StatePoisoned)?;
        if guard.state != SessionLifecycleState::Idle {
            return Err(CommandError::InvalidStateTransition {
                current: guard.state,
                action: "start_session".to_string(),
            });
        }

        if let Err(outcome) = auth_result {
            guard.last_biometric_outcome = Some(outcome);
            guard.active_lane = None;
            drop(guard);
            self.emit_log(
                LogLevel::Warn,
                LogComponent::Biometric,
                LogEventCode::BiometricBlocked,
                session_tag,
                Some(outcome.as_str()),
            );
            return Err(CommandError::BiometricBlocked {
                outcome: outcome.as_str().to_string(),
            });
        }

        if biometric_required {
            guard.last_biometric_outcome = Some(BiometricOutcome::Authenticated);
        }
        guard.state = SessionLifecycleState::Connecting;
        guard.target_mode = Some(SessionSecurityMode::from(mode));
        guard.active_session_tag = session_tag.clone();
        let status = guard.to_status();
        drop(guard);

        if biometric_required {
            self.emit_log(
                LogLevel::Info,
                LogComponent::Biometric,
                LogEventCode::BiometricApproved,
                session_tag.clone(),
                None,
            );
        }
        self.emit_log(
            LogLevel::Info,
            LogComponent::Transport,
            LogEventCode::SessionStarting,
            session_tag,
            None,
        );
        Ok(status)
    }

    /// Transitions any active or pending session idempotently back to [`SessionLifecycleState::Idle`].
    ///
    /// When a live `modorid_transport::TransportSession` handle is attached, this method
    /// transitions through `Stopping`, invokes
    /// `session.disconnect(modorid_protocol::DisconnectReason::USER_CLOSED)`, and drops the handle.
    pub fn stop_session(&self) -> Result<SessionStatus, CommandError> {
        let mut guard = self.state.lock().map_err(|_| CommandError::StatePoisoned)?;
        let stopped_tag = if guard.state != SessionLifecycleState::Idle {
            guard.state = SessionLifecycleState::Stopping;
            guard.state = SessionLifecycleState::Idle;
            guard.target_mode = None;
            guard.active_lane = None;
            guard.active_session_tag.take()
        } else {
            None
        };
        let status = guard.to_status();
        let was_active = stopped_tag.is_some();
        drop(guard);
        if was_active {
            self.emit_log(
                LogLevel::Info,
                LogComponent::Transport,
                LogEventCode::SessionStopped,
                stopped_tag,
                None,
            );
        }
        Ok(status)
    }

    /// Returns the current session lifecycle snapshot without exposing network targets or secrets.
    pub fn get_session_status(&self) -> SessionStatus {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .to_status()
    }

    /// Returns the current allowlisted security and privacy toggle settings.
    pub fn get_security_settings(&self) -> SecuritySettingsDto {
        let backend = self.biometric_verifier.backend_kind().as_str();
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .to_security_settings(backend)
    }

    /// Updates user-controlled security and privacy toggles, emitting allowlisted transition logs.
    pub fn update_security_settings(
        &self,
        req: UpdateSecuritySettingsRequest,
    ) -> Result<SecuritySettingsDto, CommandError> {
        let backend = self.biometric_verifier.backend_kind().as_str();
        let (settings, dark_screen_event, clipboard_toggled) = {
            let mut guard = self.state.lock().map_err(|_| CommandError::StatePoisoned)?;
            if let Some(required) = req.biometric_required {
                guard.biometric_required = required;
            }
            let mut dark_screen_event = None;
            if let Some(enabled) = req.dark_screen_enabled {
                if enabled != guard.dark_screen_enabled {
                    guard.dark_screen_enabled = enabled;
                    dark_screen_event = Some(if enabled {
                        LogEventCode::DarkScreenEnabled
                    } else {
                        LogEventCode::DarkScreenRestored
                    });
                }
            }
            if let Some(abort) = req.abort_on_physical_unlock {
                guard.abort_on_physical_unlock = abort;
            }
            let mut clipboard_toggled = false;
            if let Some(enabled) = req.clipboard_sync_enabled {
                if enabled != guard.clipboard_policy.is_enabled() {
                    guard.clipboard_policy.set_enabled(enabled);
                    clipboard_toggled = true;
                }
            }
            (
                guard.to_security_settings(backend),
                dark_screen_event,
                clipboard_toggled,
            )
        };

        if let Some(event) = dark_screen_event {
            self.emit_log(LogLevel::Info, LogComponent::Display, event, None, None);
        }
        if clipboard_toggled {
            self.emit_log(
                LogLevel::Info,
                LogComponent::Clipboard,
                LogEventCode::ClipboardSyncToggled,
                None,
                None,
            );
        }
        Ok(settings)
    }

    /// Returns the configured biometric backend kind and most recent verification outcome.
    pub fn get_biometric_status(&self) -> BiometricStatusDto {
        let backend = self.biometric_verifier.backend_kind().as_str().to_string();
        let last_outcome = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .last_biometric_outcome
            .map(|o| o.as_str().to_string());
        BiometricStatusDto {
            last_outcome,
            backend,
        }
    }

    /// Validates an outgoing clipboard payload against [`ClipboardSyncPolicy`], returning only
    /// the accepted UTF-8 byte count so clipboard text never echoes into IPC responses or logs.
    pub fn sanitize_clipboard_outgoing(
        &self,
        mime_type: &str,
        text: &str,
    ) -> Result<usize, CommandError> {
        let result = {
            let guard = self.state.lock().map_err(|_| CommandError::StatePoisoned)?;
            guard.clipboard_policy.sanitize_outgoing(mime_type, text)
        };
        match result {
            Ok(sanitized) => Ok(sanitized.len()),
            Err(reason) => {
                self.emit_log(
                    LogLevel::Warn,
                    LogComponent::Clipboard,
                    LogEventCode::ClipboardSyncDropped,
                    None,
                    Some(reason.as_str()),
                );
                Err(CommandError::ClipboardRejected {
                    reason: reason.as_str().to_string(),
                })
            }
        }
    }

    /// Aborts an active session back to `Idle` when `abort_on_physical_unlock` is enabled.
    pub fn trigger_physical_unlock(&self) -> Result<SessionStatus, CommandError> {
        let (aborted_tag, status) = {
            let mut guard = self.state.lock().map_err(|_| CommandError::StatePoisoned)?;
            let aborted_tag = if guard.abort_on_physical_unlock
                && matches!(
                    guard.state,
                    SessionLifecycleState::Connecting | SessionLifecycleState::Streaming
                ) {
                guard.state = SessionLifecycleState::Stopping;
                guard.state = SessionLifecycleState::Idle;
                guard.target_mode = None;
                guard.active_lane = None;
                Some(guard.active_session_tag.take())
            } else {
                None
            };
            (aborted_tag, guard.to_status())
        };

        if let Some(tag) = aborted_tag {
            self.emit_log(
                LogLevel::Warn,
                LogComponent::Display,
                LogEventCode::PhysicalUnlockAbort,
                tag,
                None,
            );
        }
        Ok(status)
    }

    /// Returns a strictly re-scrubbed diagnostic JSONL log export bundle (`NFR-09`, `T-08`).
    ///
    /// When running in volatile mode (no rotating file logger attached), returns an empty valid
    /// [`ExportedLogsBundle`].
    pub fn export_sanitized_logs(&self) -> Result<ExportedLogsBundle, CommandError> {
        let now = SystemTime::now();
        let bundle = match &self.log_writer {
            Some(writer) => {
                let config = writer.config();
                export_logs_bundle(&config, now)
                    .map_err(|err| CommandError::Logging(err.to_string()))?
            }
            None => ExportedLogsBundle {
                schema_version: EXPORT_SCHEMA_VERSION,
                exported_at: format_system_time_utc(now),
                record_count: 0,
                dropped_line_count: 0,
                redaction_count: 0,
                jsonl: String::new(),
            },
        };
        self.emit_log(
            LogLevel::Info,
            LogComponent::Logging,
            LogEventCode::LogExported,
            None,
            None,
        );
        Ok(bundle)
    }

    /// Transitions BLE discovery from `Idle` to `Scanning` while no session is active.
    pub fn start_ble_scan(&self) -> Result<DiscoveryStatusDto, CommandError> {
        let mut guard = self.state.lock().map_err(|_| CommandError::StatePoisoned)?;
        if guard.state != SessionLifecycleState::Idle
            || guard.scan_state != DiscoveryScanState::Idle
        {
            return Err(CommandError::InvalidStateTransition {
                current: guard.state,
                action: "start_ble_scan".to_string(),
            });
        }
        guard.scan_state = DiscoveryScanState::Scanning;
        guard.discovered_peer = None;
        guard.fallback_reason = FallbackReasonDto::None;
        guard.active_lane = None;
        Ok(guard.to_discovery_status())
    }

    /// Idempotently stops BLE discovery, resetting `Scanning` or `PeerFound` back to `Idle`.
    pub fn stop_ble_scan(&self) -> Result<DiscoveryStatusDto, CommandError> {
        let mut guard = self.state.lock().map_err(|_| CommandError::StatePoisoned)?;
        if matches!(
            guard.scan_state,
            DiscoveryScanState::Scanning | DiscoveryScanState::PeerFound
        ) {
            guard.scan_state = DiscoveryScanState::Idle;
            guard.discovered_peer = None;
            guard.fallback_reason = FallbackReasonDto::None;
            if guard.state == SessionLifecycleState::Idle {
                guard.active_lane = None;
            }
        }
        Ok(guard.to_discovery_status())
    }

    /// Returns the current non-PII discovery and transport lane snapshot.
    pub fn get_discovery_status(&self) -> DiscoveryStatusDto {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .to_discovery_status()
    }

    /// Rust-internal hook recording a cryptographically verified peer from `modorid-discovery`.
    ///
    /// Intentionally NOT exposed as a `#[tauri::command]` so untrusted frontend JS cannot forge
    /// peers. Enforces `CON-04` via [`LaneSecurityPolicy::validate`] before mutating state.
    pub fn record_discovered_peer(
        &self,
        peer: DiscoveredPeerDto,
        fallback_reason: FallbackReasonDto,
    ) -> Result<DiscoveryStatusDto, CommandError> {
        LaneSecurityPolicy::validate(peer.lane.into(), peer.security_mode.into())
            .map_err(|_| CommandError::PlaintextFallbackRefused)?;

        let mut guard = self.state.lock().map_err(|_| CommandError::StatePoisoned)?;
        if guard.state != SessionLifecycleState::Idle
            || !matches!(
                guard.scan_state,
                DiscoveryScanState::Scanning | DiscoveryScanState::PeerFound
            )
        {
            return Err(CommandError::InvalidStateTransition {
                current: guard.state,
                action: "record_discovered_peer".to_string(),
            });
        }
        guard.scan_state = DiscoveryScanState::PeerFound;
        guard.discovered_peer = Some(peer);
        guard.fallback_reason = fallback_reason;
        Ok(guard.to_discovery_status())
    }

    /// Validates peer identity, `CON-04` lane policy, NV12 shader integrity, and fresh
    /// per-session biometric authorization, transitioning `Idle -> Connecting` on the discovered
    /// peer's encrypted carrier lane.
    pub fn connect_discovered_peer(&self, peer_id: &str) -> Result<SessionStatus, CommandError> {
        let (biometric_required, session_tag) = {
            let mut guard = self.state.lock().map_err(|_| CommandError::StatePoisoned)?;
            if guard.state != SessionLifecycleState::Idle {
                return Err(CommandError::InvalidStateTransition {
                    current: guard.state,
                    action: "connect_discovered_peer".to_string(),
                });
            }
            let peer = guard
                .discovered_peer
                .as_ref()
                .filter(|candidate| candidate.peer_id == peer_id)
                .ok_or(CommandError::PeerNotFound)?
                .clone();

            LaneSecurityPolicy::validate(peer.lane.into(), peer.security_mode.into())
                .map_err(|_| CommandError::PlaintextFallbackRefused)?;
            validate_nv12_shader().map_err(CommandError::ShaderValidationFailed)?;
            let tag = guard.next_session_tag();
            (guard.biometric_required, tag)
        };

        // Run verifier without holding the state mutex so UI polling cannot stall on OS prompts.
        let auth_result = self.authorize_attempt(biometric_required, session_tag.clone());

        let mut guard = self.state.lock().map_err(|_| CommandError::StatePoisoned)?;
        if guard.state != SessionLifecycleState::Idle {
            return Err(CommandError::InvalidStateTransition {
                current: guard.state,
                action: "connect_discovered_peer".to_string(),
            });
        }

        if let Err(outcome) = auth_result {
            guard.last_biometric_outcome = Some(outcome);
            guard.active_lane = None;
            drop(guard);
            self.emit_log(
                LogLevel::Warn,
                LogComponent::Biometric,
                LogEventCode::BiometricBlocked,
                session_tag,
                Some(outcome.as_str()),
            );
            return Err(CommandError::BiometricBlocked {
                outcome: outcome.as_str().to_string(),
            });
        }

        // Re-check peer and CON-04 policy after unlocking during the biometric prompt (TOCTOU guard).
        let peer = guard
            .discovered_peer
            .as_ref()
            .filter(|candidate| candidate.peer_id == peer_id)
            .ok_or(CommandError::PeerNotFound)?
            .clone();
        LaneSecurityPolicy::validate(peer.lane.into(), peer.security_mode.into())
            .map_err(|_| CommandError::PlaintextFallbackRefused)?;

        if biometric_required {
            guard.last_biometric_outcome = Some(BiometricOutcome::Authenticated);
        }
        guard.state = SessionLifecycleState::Connecting;
        guard.target_mode = Some(peer.security_mode);
        guard.active_lane = Some(peer.lane);
        guard.active_session_tag = session_tag.clone();
        let status = guard.to_status();
        drop(guard);

        if biometric_required {
            self.emit_log(
                LogLevel::Info,
                LogComponent::Biometric,
                LogEventCode::BiometricApproved,
                session_tag.clone(),
                None,
            );
        }
        self.emit_log(
            LogLevel::Info,
            LogComponent::Transport,
            LogEventCode::SessionStarting,
            session_tag,
            None,
        );
        Ok(status)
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
    use modorid_logging::ExportedLogsBundle;

    use super::{
        CommandError, DiscoveryStatusDto, SecuritySettingsDto, SessionController, SessionStatus,
        StartSessionRequest, UpdateSecuritySettingsRequest,
    };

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

    #[tauri::command]
    fn start_ble_scan(
        controller: tauri::State<'_, SessionController>,
    ) -> Result<DiscoveryStatusDto, CommandError> {
        controller.start_ble_scan()
    }

    #[tauri::command]
    fn stop_ble_scan(
        controller: tauri::State<'_, SessionController>,
    ) -> Result<DiscoveryStatusDto, CommandError> {
        controller.stop_ble_scan()
    }

    #[tauri::command]
    fn get_discovery_status(controller: tauri::State<'_, SessionController>) -> DiscoveryStatusDto {
        controller.get_discovery_status()
    }

    #[tauri::command]
    fn connect_discovered_peer(
        controller: tauri::State<'_, SessionController>,
        peer_id: String,
    ) -> Result<SessionStatus, CommandError> {
        controller.connect_discovered_peer(&peer_id)
    }

    #[tauri::command]
    fn get_security_settings(
        controller: tauri::State<'_, SessionController>,
    ) -> SecuritySettingsDto {
        controller.get_security_settings()
    }

    #[tauri::command]
    fn update_security_settings(
        controller: tauri::State<'_, SessionController>,
        req: UpdateSecuritySettingsRequest,
    ) -> Result<SecuritySettingsDto, CommandError> {
        controller.update_security_settings(req)
    }

    #[tauri::command]
    fn export_sanitized_logs(
        controller: tauri::State<'_, SessionController>,
    ) -> Result<ExportedLogsBundle, CommandError> {
        controller.export_sanitized_logs()
    }

    /// Starts the Tauri v2 desktop application window (requires `build.rs` + `tauri-build` in Phase 3/4).
    pub fn run() {
        tauri::Builder::default()
            .manage(SessionController::new())
            .invoke_handler(tauri::generate_handler![
                start_session,
                stop_session,
                get_session_status,
                start_ble_scan,
                stop_ble_scan,
                get_discovery_status,
                connect_discovered_peer,
                get_security_settings,
                update_security_settings,
                export_sanitized_logs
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

    use modorid_core::biometric::MockBiometricVerifier;

    use super::*;

    fn allow_controller() -> SessionController {
        SessionController::with_biometric_verifier(Arc::new(MockBiometricVerifier::always(
            BiometricOutcome::Authenticated,
        )))
    }

    fn req(host: &str, port: u16, allow_insecure_lan_dev: bool) -> StartSessionRequest {
        StartSessionRequest {
            host: host.to_string(),
            port,
            allow_insecure_lan_dev,
        }
    }

    #[test]
    fn initial_status_is_idle_with_protocol_version() {
        let controller = allow_controller();
        let status = controller.get_session_status();
        assert_eq!(status.state, SessionLifecycleState::Idle);
        assert_eq!(status.protocol_version, PROTOCOL_VERSION);
        assert_eq!(status.target_mode, None);
    }

    #[test]
    fn start_session_loopback_transitions_to_connecting() {
        for host in ["127.0.0.1", "::1", "[::1]"] {
            let controller = allow_controller();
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
        let controller = allow_controller();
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
        let controller = allow_controller();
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
        let controller = allow_controller();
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
            let controller = allow_controller();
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
        let controller = allow_controller();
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
        let controller = allow_controller();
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

    fn sample_peer(lane: TransportLaneDto, security_mode: SessionSecurityMode) -> DiscoveredPeerDto {
        DiscoveredPeerDto {
            peer_id: "peer-01".to_string(),
            rotating_hash_hex: "0f0871d250da260d".to_string(),
            short_token_id: "0f08-260d".to_string(),
            rssi_dbm: Some(-54),
            lane,
            security_mode,
        }
    }

    #[test]
    fn discovery_start_record_connect_stop_lifecycle() {
        let controller = allow_controller();
        let initial = controller.get_discovery_status();
        assert_eq!(initial.scan_state, DiscoveryScanState::Idle);
        assert_eq!(initial.peer, None);
        assert_eq!(initial.fallback_reason, FallbackReasonDto::None);
        assert_eq!(initial.active_lane, None);
        assert_eq!(initial.protocol_version, PROTOCOL_VERSION);

        let scanning = controller.start_ble_scan().expect("scan starts from idle");
        assert_eq!(scanning.scan_state, DiscoveryScanState::Scanning);
        assert_eq!(scanning.peer, None);
        assert_eq!(scanning.active_lane, None);

        let peer = sample_peer(
            TransportLaneDto::WifiDirectP2p,
            SessionSecurityMode::Tls13Pinned,
        );
        let found = controller
            .record_discovered_peer(peer.clone(), FallbackReasonDto::None)
            .expect("valid TLS 1.3 peer is recorded");
        assert_eq!(found.scan_state, DiscoveryScanState::PeerFound);
        assert_eq!(found.peer, Some(peer));
        assert_eq!(found.fallback_reason, FallbackReasonDto::None);
        assert_eq!(found.active_lane, None);

        let connecting = controller
            .connect_discovered_peer("peer-01")
            .expect("connect succeeds for matched TLS 1.3 peer");
        assert_eq!(connecting.state, SessionLifecycleState::Connecting);
        assert_eq!(connecting.target_mode, Some(SessionSecurityMode::Tls13Pinned));
        assert_eq!(
            controller.get_discovery_status().active_lane,
            Some(TransportLaneDto::WifiDirectP2p)
        );

        let stopped = controller.stop_session().expect("stop succeeds");
        assert_eq!(stopped.state, SessionLifecycleState::Idle);
        assert_eq!(stopped.target_mode, None);
        assert_eq!(controller.get_discovery_status().active_lane, None);

        let scan_stopped = controller.stop_ble_scan().expect("stop_ble_scan succeeds");
        assert_eq!(scan_stopped.scan_state, DiscoveryScanState::Idle);
        assert_eq!(scan_stopped.peer, None);
        assert_eq!(scan_stopped.fallback_reason, FallbackReasonDto::None);
        assert_eq!(
            controller.stop_ble_scan().expect("repeated stop is idempotent"),
            scan_stopped
        );
    }

    #[test]
    fn connect_discovered_peer_rejects_mismatch_and_invalid_transitions() {
        let controller = allow_controller();
        assert_eq!(
            controller
                .connect_discovered_peer("peer-01")
                .expect_err("cannot connect without a discovered peer"),
            CommandError::PeerNotFound
        );

        let peer = sample_peer(
            TransportLaneDto::LanFallback,
            SessionSecurityMode::Tls13Pinned,
        );
        assert_eq!(
            controller
                .record_discovered_peer(peer.clone(), FallbackReasonDto::HotspotActive)
                .expect_err("cannot record peer while scan is idle"),
            CommandError::InvalidStateTransition {
                current: SessionLifecycleState::Idle,
                action: "record_discovered_peer".to_string(),
            }
        );

        controller.start_ble_scan().expect("scan starts");
        assert_eq!(
            controller
                .start_ble_scan()
                .expect_err("double scan must fail"),
            CommandError::InvalidStateTransition {
                current: SessionLifecycleState::Idle,
                action: "start_ble_scan".to_string(),
            }
        );

        let recorded = controller
            .record_discovered_peer(peer, FallbackReasonDto::HotspotActive)
            .expect("peer recorded");
        assert_eq!(recorded.fallback_reason, FallbackReasonDto::HotspotActive);

        assert_eq!(
            controller
                .connect_discovered_peer("wrong-peer")
                .expect_err("mismatched peer_id must fail"),
            CommandError::PeerNotFound
        );
        assert_eq!(
            controller.get_session_status().state,
            SessionLifecycleState::Idle
        );
        assert_eq!(controller.get_discovery_status().active_lane, None);

        controller
            .connect_discovered_peer("peer-01")
            .expect("matching peer connects");
        assert_eq!(
            controller
                .connect_discovered_peer("peer-01")
                .expect_err("second connect while connecting must fail"),
            CommandError::InvalidStateTransition {
                current: SessionLifecycleState::Connecting,
                action: "connect_discovered_peer".to_string(),
            }
        );
    }

    #[test]
    fn record_and_connect_refuse_plaintext_on_non_loopback_lanes_con04() {
        let controller = allow_controller();
        controller.start_ble_scan().expect("scan starts");

        for (lane, mode) in [
            (
                TransportLaneDto::WifiDirectP2p,
                SessionSecurityMode::InsecureLanDevOnly,
            ),
            (
                TransportLaneDto::WifiDirectP2p,
                SessionSecurityMode::LoopbackOnly,
            ),
            (
                TransportLaneDto::LanFallback,
                SessionSecurityMode::InsecureLanDevOnly,
            ),
            (
                TransportLaneDto::LanFallback,
                SessionSecurityMode::LoopbackOnly,
            ),
            (
                TransportLaneDto::UsbLoopback,
                SessionSecurityMode::InsecureLanDevOnly,
            ),
        ] {
            let err = controller
                .record_discovered_peer(sample_peer(lane, mode), FallbackReasonDto::None)
                .expect_err("CON-04 must reject non-TLS non-loopback or insecure peers");
            assert_eq!(err, CommandError::PlaintextFallbackRefused);
        }

        let after_refusals = controller.get_discovery_status();
        assert_eq!(after_refusals.scan_state, DiscoveryScanState::Scanning);
        assert_eq!(after_refusals.peer, None);
        assert_eq!(after_refusals.active_lane, None);

        // Defense-in-depth: even if state already held a non-TLS Wi-Fi Direct or LAN peer,
        // connect_discovered_peer independently refuses it without mutating state.
        for lane in [
            TransportLaneDto::WifiDirectP2p,
            TransportLaneDto::LanFallback,
        ] {
            let controller = allow_controller();
            {
                let mut guard = controller.state.lock().expect("lock succeeds");
                guard.scan_state = DiscoveryScanState::PeerFound;
                guard.discovered_peer = Some(sample_peer(
                    lane,
                    SessionSecurityMode::InsecureLanDevOnly,
                ));
            }
            assert_eq!(
                controller
                    .connect_discovered_peer("peer-01")
                    .expect_err("connect must enforce CON-04"),
                CommandError::PlaintextFallbackRefused
            );
            assert_eq!(
                controller.get_session_status().state,
                SessionLifecycleState::Idle
            );
            assert_eq!(controller.get_discovery_status().active_lane, None);
        }
    }

    #[test]
    fn discovery_dto_conversions_cover_all_variants() {
        assert_eq!(
            TransportLaneDto::from(TransportLane::WifiDirectP2p),
            TransportLaneDto::WifiDirectP2p
        );
        assert_eq!(
            TransportLaneDto::from(TransportLane::LanFallback),
            TransportLaneDto::LanFallback
        );
        assert_eq!(
            TransportLaneDto::from(TransportLane::UsbLoopback),
            TransportLaneDto::UsbLoopback
        );
        assert_eq!(
            FallbackReasonDto::from(FallbackReason::None),
            FallbackReasonDto::None
        );
        assert_eq!(
            FallbackReasonDto::from(FallbackReason::WifiDirectDisabled),
            FallbackReasonDto::WifiDirectDisabled
        );
        assert_eq!(
            FallbackReasonDto::from(FallbackReason::WifiDirectUnsupported),
            FallbackReasonDto::WifiDirectUnsupported
        );
        assert_eq!(
            FallbackReasonDto::from(FallbackReason::HotspotActive),
            FallbackReasonDto::HotspotActive
        );
        assert_eq!(
            FallbackReasonDto::from(FallbackReason::ChannelMatchUnsupported),
            FallbackReasonDto::ChannelMatchUnsupported
        );
        assert_eq!(
            FallbackReasonDto::from(FallbackReason::ProbeTimeout),
            FallbackReasonDto::ProbeTimeout
        );
        assert_eq!(
            FallbackReasonDto::from(FallbackReason::P2pGroupFailed),
            FallbackReasonDto::P2pGroupFailed
        );
    }

    #[test]
    fn discovery_status_dto_json_omits_pii_and_secrets() {
        let controller = allow_controller();
        controller.start_ble_scan().expect("scan starts");
        controller
            .record_discovered_peer(
                sample_peer(
                    TransportLaneDto::LanFallback,
                    SessionSecurityMode::Tls13Pinned,
                ),
                FallbackReasonDto::WifiDirectDisabled,
            )
            .expect("peer recorded");
        controller
            .connect_discovered_peer("peer-01")
            .expect("connect succeeds");

        let status = controller.get_discovery_status();
        let json_text = serde_json::to_string(&status).expect("discovery status serializes");
        let value: serde_json::Value =
            serde_json::from_str(&json_text).expect("JSON parses cleanly");
        let obj = value.as_object().expect("status must be a JSON object");

        let top_keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
        let expected_top: BTreeSet<&str> = [
            "active_lane",
            "fallback_reason",
            "peer",
            "protocol_version",
            "scan_state",
        ]
        .into_iter()
        .collect();
        assert_eq!(top_keys, expected_top);

        let peer_obj = obj["peer"].as_object().expect("peer must be a JSON object");
        let peer_keys: BTreeSet<&str> = peer_obj.keys().map(String::as_str).collect();
        let expected_peer: BTreeSet<&str> = [
            "lane",
            "peer_id",
            "rotating_hash_hex",
            "rssi_dbm",
            "security_mode",
            "short_token_id",
        ]
        .into_iter()
        .collect();
        assert_eq!(peer_keys, expected_peer);

        let forbidden_keys = [
            "email",
            "mac",
            "mac_address",
            "ip",
            "ip_address",
            "host",
            "port",
            "secret",
            "ble_secret",
            "token",
            "oauth_token",
            "access_token",
            "refresh_token",
            "device_name",
            "name",
        ];
        for key in forbidden_keys {
            assert!(!top_keys.contains(key), "forbidden top-level key: {key}");
            assert!(!peer_keys.contains(key), "forbidden peer key: {key}");
        }

        assert_eq!(obj["scan_state"], "peer_found");
        assert_eq!(obj["active_lane"], "lan_fallback");
        assert_eq!(obj["fallback_reason"], "wifi_direct_disabled");
        assert_eq!(peer_obj["security_mode"], "tls13_pinned");
        assert_eq!(peer_obj["short_token_id"], "0f08-260d");
        assert!(!json_text.contains('@'));
        assert!(!json_text.contains("fe80::"));
        assert!(!json_text.contains("192.168."));
        assert!(!json_text.contains("127.0.0.1"));
    }
}
