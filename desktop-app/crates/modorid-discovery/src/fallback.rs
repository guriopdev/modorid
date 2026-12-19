use modorid_transport::TransportSecurityMode;
use serde::{Deserialize, Serialize};

use crate::error::DiscoveryError;

/// Carrier transport lane selected for a mirroring session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportLane {
    WifiDirectP2p,
    LanFallback,
    UsbLoopback,
}

impl TransportLane {
    /// Returns the static allowlisted log identifier for this lane.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WifiDirectP2p => "wifi_direct_p2p",
            Self::LanFallback => "lan_fallback",
            Self::UsbLoopback => "usb_loopback",
        }
    }
}

/// Allowlisted non-PII reason explaining why Wi-Fi Direct fell back to LAN (`T-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackReason {
    None,
    WifiDirectDisabled,
    WifiDirectUnsupported,
    HotspotActive,
    ChannelMatchUnsupported,
    ProbeTimeout,
    P2pGroupFailed,
}

impl FallbackReason {
    /// Returns the static allowlisted log identifier for this fallback reason.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::WifiDirectDisabled => "wifi_direct_disabled",
            Self::WifiDirectUnsupported => "wifi_direct_unsupported",
            Self::HotspotActive => "hotspot_active",
            Self::ChannelMatchUnsupported => "channel_match_unsupported",
            Self::ProbeTimeout => "probe_timeout",
            Self::P2pGroupFailed => "p2p_group_failed",
        }
    }
}

/// Deterministic discovery and lane selection states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryLaneState {
    Idle,
    ScanningBle,
    PeerFound,
    ProbingWifiDirect,
    ConnectedWifiDirect,
    ConnectedLanFallback,
    Disconnecting,
}

impl DiscoveryLaneState {
    /// Returns the static allowlisted log identifier for this state.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::ScanningBle => "scanning_ble",
            Self::PeerFound => "peer_found",
            Self::ProbingWifiDirect => "probing_wifi_direct",
            Self::ConnectedWifiDirect => "connected_wifi_direct",
            Self::ConnectedLanFallback => "connected_lan_fallback",
            Self::Disconnecting => "disconnecting",
        }
    }
}

/// Enforces `CON-04`: zero plaintext or non-pinned fallback on Wi-Fi Direct or LAN.
#[derive(Debug, Clone, Copy, Default)]
pub struct LaneSecurityPolicy;

impl LaneSecurityPolicy {
    /// Validates that `mode` satisfies `CON-04` for `lane`.
    pub fn validate(
        lane: TransportLane,
        mode: TransportSecurityMode,
    ) -> Result<(), DiscoveryError> {
        match (lane, mode) {
            (
                TransportLane::WifiDirectP2p | TransportLane::LanFallback,
                TransportSecurityMode::Tls13Pinned,
            ) => Ok(()),
            (TransportLane::WifiDirectP2p | TransportLane::LanFallback, _) => {
                Err(DiscoveryError::PlaintextFallbackRefused)
            }
            (
                TransportLane::UsbLoopback,
                TransportSecurityMode::LoopbackOnly | TransportSecurityMode::Tls13Pinned,
            ) => Ok(()),
            (TransportLane::UsbLoopback, TransportSecurityMode::InsecureLanDevOnly) => {
                Err(DiscoveryError::PlaintextFallbackRefused)
            }
        }
    }
}

/// Reported radio capabilities used to choose channel-matched Wi-Fi Direct vs. LAN fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WifiDirectEnvironment {
    pub supported: bool,
    pub enabled: bool,
    pub hotspot_active: bool,
    pub sta_frequency_mhz: Option<u32>,
    pub channel_match_supported: bool,
}

/// Deterministic Wi-Fi Direct -> LAN fallback state machine mirroring Android `WifiDirectFallbackPolicy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackStateMachine {
    state: DiscoveryLaneState,
    active_lane: Option<TransportLane>,
    fallback_reason: FallbackReason,
    target_frequency_mhz: Option<u32>,
    active_security_mode: Option<TransportSecurityMode>,
}

impl Default for FallbackStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl FallbackStateMachine {
    /// Constructs a state machine starting in [`DiscoveryLaneState::Idle`].
    pub fn new() -> Self {
        Self {
            state: DiscoveryLaneState::Idle,
            active_lane: None,
            fallback_reason: FallbackReason::None,
            target_frequency_mhz: None,
            active_security_mode: None,
        }
    }

    pub fn state(&self) -> DiscoveryLaneState {
        self.state
    }

    pub fn active_lane(&self) -> Option<TransportLane> {
        self.active_lane
    }

    pub fn fallback_reason(&self) -> FallbackReason {
        self.fallback_reason
    }

    pub fn target_frequency_mhz(&self) -> Option<u32> {
        self.target_frequency_mhz
    }

    pub fn active_security_mode(&self) -> Option<TransportSecurityMode> {
        self.active_security_mode
    }

    /// Transitions `Idle -> ScanningBle`.
    pub fn start_ble_scan(&mut self) -> Result<DiscoveryLaneState, DiscoveryError> {
        self.expect_state(DiscoveryLaneState::Idle, "start_ble_scan")?;
        self.state = DiscoveryLaneState::ScanningBle;
        self.active_lane = None;
        self.fallback_reason = FallbackReason::None;
        self.target_frequency_mhz = None;
        self.active_security_mode = None;
        tracing::info!(event = "DISCOVERY_STATE", state = self.state.as_str());
        Ok(self.state)
    }

    /// Transitions `ScanningBle -> PeerFound`.
    pub fn on_peer_found(&mut self) -> Result<DiscoveryLaneState, DiscoveryError> {
        self.expect_state(DiscoveryLaneState::ScanningBle, "on_peer_found")?;
        self.state = DiscoveryLaneState::PeerFound;
        tracing::info!(event = "DISCOVERY_STATE", state = self.state.as_str());
        Ok(self.state)
    }

    /// Begins connecting from `PeerFound`, selecting channel-matched Wi-Fi Direct or automatic LAN fallback.
    ///
    /// Enforces `CON-04` (`TransportSecurityMode::Tls13Pinned`) before mutating state.
    pub fn begin_connect(
        &mut self,
        env: WifiDirectEnvironment,
        security_mode: TransportSecurityMode,
    ) -> Result<DiscoveryLaneState, DiscoveryError> {
        self.expect_state(DiscoveryLaneState::PeerFound, "begin_connect")?;

        let immediate_fallback = if !env.supported {
            Some(FallbackReason::WifiDirectUnsupported)
        } else if !env.enabled {
            Some(FallbackReason::WifiDirectDisabled)
        } else if env.hotspot_active {
            Some(FallbackReason::HotspotActive)
        } else if env.sta_frequency_mhz.is_some() && !env.channel_match_supported {
            Some(FallbackReason::ChannelMatchUnsupported)
        } else {
            None
        };

        if let Some(reason) = immediate_fallback {
            LaneSecurityPolicy::validate(TransportLane::LanFallback, security_mode)?;
            self.state = DiscoveryLaneState::ConnectedLanFallback;
            self.active_lane = Some(TransportLane::LanFallback);
            self.fallback_reason = reason;
            self.target_frequency_mhz = None;
            self.active_security_mode = Some(security_mode);
            tracing::info!(
                event = "P2P_FALLBACK_LAN",
                state = self.state.as_str(),
                lane = TransportLane::LanFallback.as_str(),
                reason = reason.as_str()
            );
            return Ok(self.state);
        }

        LaneSecurityPolicy::validate(TransportLane::WifiDirectP2p, security_mode)?;
        self.state = DiscoveryLaneState::ProbingWifiDirect;
        self.active_lane = Some(TransportLane::WifiDirectP2p);
        self.fallback_reason = FallbackReason::None;
        self.target_frequency_mhz = env.sta_frequency_mhz;
        self.active_security_mode = Some(security_mode);
        tracing::info!(
            event = "P2P_PROBING",
            state = self.state.as_str(),
            lane = TransportLane::WifiDirectP2p.as_str(),
            freq_mhz = ?self.target_frequency_mhz
        );
        Ok(self.state)
    }

    /// Transitions `ProbingWifiDirect -> ConnectedWifiDirect`.
    pub fn on_wifi_direct_ready(&mut self) -> Result<DiscoveryLaneState, DiscoveryError> {
        self.expect_state(DiscoveryLaneState::ProbingWifiDirect, "on_wifi_direct_ready")?;
        let mode = self
            .active_security_mode
            .ok_or(DiscoveryError::PlaintextFallbackRefused)?;
        LaneSecurityPolicy::validate(TransportLane::WifiDirectP2p, mode)?;
        self.state = DiscoveryLaneState::ConnectedWifiDirect;
        tracing::info!(
            event = "P2P_CONNECTED",
            state = self.state.as_str(),
            lane = TransportLane::WifiDirectP2p.as_str(),
            freq_mhz = ?self.target_frequency_mhz
        );
        Ok(self.state)
    }

    /// Transitions `ProbingWifiDirect -> ConnectedLanFallback` after validating `CON-04`.
    pub fn on_wifi_direct_failed(
        &mut self,
        reason: FallbackReason,
        lan_security_mode: TransportSecurityMode,
    ) -> Result<DiscoveryLaneState, DiscoveryError> {
        self.expect_state(DiscoveryLaneState::ProbingWifiDirect, "on_wifi_direct_failed")?;
        if reason == FallbackReason::None {
            return Err(DiscoveryError::InvalidStateTransition {
                current: self.state.as_str(),
                action: "on_wifi_direct_failed(none)",
            });
        }
        LaneSecurityPolicy::validate(TransportLane::LanFallback, lan_security_mode)?;
        self.state = DiscoveryLaneState::ConnectedLanFallback;
        self.active_lane = Some(TransportLane::LanFallback);
        self.fallback_reason = reason;
        self.target_frequency_mhz = None;
        self.active_security_mode = Some(lan_security_mode);
        tracing::info!(
            event = "P2P_FALLBACK_LAN",
            state = self.state.as_str(),
            lane = TransportLane::LanFallback.as_str(),
            reason = reason.as_str()
        );
        Ok(self.state)
    }

    /// Confirms readiness of the encrypted LAN fallback lane.
    pub fn on_lan_fallback_ready(&mut self) -> Result<DiscoveryLaneState, DiscoveryError> {
        self.expect_state(
            DiscoveryLaneState::ConnectedLanFallback,
            "on_lan_fallback_ready",
        )?;
        let mode = self
            .active_security_mode
            .ok_or(DiscoveryError::PlaintextFallbackRefused)?;
        LaneSecurityPolicy::validate(TransportLane::LanFallback, mode)?;
        tracing::info!(
            event = "LAN_FALLBACK_READY",
            state = self.state.as_str(),
            lane = TransportLane::LanFallback.as_str(),
            reason = self.fallback_reason.as_str()
        );
        Ok(self.state)
    }

    /// Transitions any active discovery/connected state to `Disconnecting` and clears lane fields.
    pub fn disconnect(&mut self) -> Result<DiscoveryLaneState, DiscoveryError> {
        match self.state {
            DiscoveryLaneState::ScanningBle
            | DiscoveryLaneState::PeerFound
            | DiscoveryLaneState::ProbingWifiDirect
            | DiscoveryLaneState::ConnectedWifiDirect
            | DiscoveryLaneState::ConnectedLanFallback => {
                self.state = DiscoveryLaneState::Disconnecting;
                self.active_lane = None;
                self.fallback_reason = FallbackReason::None;
                self.target_frequency_mhz = None;
                self.active_security_mode = None;
                tracing::info!(event = "DISCOVERY_DISCONNECTING", state = self.state.as_str());
                Ok(self.state)
            }
            DiscoveryLaneState::Idle | DiscoveryLaneState::Disconnecting => {
                Err(DiscoveryError::InvalidStateTransition {
                    current: self.state.as_str(),
                    action: "disconnect",
                })
            }
        }
    }

    /// Transitions `Disconnecting -> Idle` after teardown completes.
    pub fn complete_disconnect(&mut self) -> Result<DiscoveryLaneState, DiscoveryError> {
        self.expect_state(DiscoveryLaneState::Disconnecting, "complete_disconnect")?;
        self.state = DiscoveryLaneState::Idle;
        tracing::info!(event = "DISCOVERY_STATE", state = self.state.as_str());
        Ok(self.state)
    }

    fn expect_state(
        &self,
        expected: DiscoveryLaneState,
        action: &'static str,
    ) -> Result<(), DiscoveryError> {
        if self.state != expected {
            return Err(DiscoveryError::InvalidStateTransition {
                current: self.state.as_str(),
                action,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_5ghz_env() -> WifiDirectEnvironment {
        WifiDirectEnvironment {
            supported: true,
            enabled: true,
            hotspot_active: false,
            sta_frequency_mhz: Some(5180),
            channel_match_supported: true,
        }
    }

    #[test]
    fn channel_matched_wifi_direct_connects_and_disconnects_cleanly() {
        let mut sm = FallbackStateMachine::new();
        assert_eq!(sm.state(), DiscoveryLaneState::Idle);
        assert_eq!(sm.start_ble_scan().unwrap(), DiscoveryLaneState::ScanningBle);
        assert_eq!(sm.on_peer_found().unwrap(), DiscoveryLaneState::PeerFound);
        assert_eq!(
            sm.begin_connect(healthy_5ghz_env(), TransportSecurityMode::Tls13Pinned)
                .unwrap(),
            DiscoveryLaneState::ProbingWifiDirect
        );
        assert_eq!(sm.target_frequency_mhz(), Some(5180));
        assert_eq!(sm.active_lane(), Some(TransportLane::WifiDirectP2p));
        assert_eq!(sm.fallback_reason(), FallbackReason::None);

        assert_eq!(
            sm.on_wifi_direct_ready().unwrap(),
            DiscoveryLaneState::ConnectedWifiDirect
        );
        assert_eq!(
            sm.active_security_mode(),
            Some(TransportSecurityMode::Tls13Pinned)
        );

        assert_eq!(sm.disconnect().unwrap(), DiscoveryLaneState::Disconnecting);
        assert_eq!(sm.active_lane(), None);
        assert_eq!(sm.target_frequency_mhz(), None);
        assert_eq!(sm.complete_disconnect().unwrap(), DiscoveryLaneState::Idle);
    }

    #[test]
    fn automatic_lan_fallback_on_environment_constraints_and_probe_timeout() {
        let cases = [
            (
                WifiDirectEnvironment {
                    supported: false,
                    ..healthy_5ghz_env()
                },
                FallbackReason::WifiDirectUnsupported,
            ),
            (
                WifiDirectEnvironment {
                    enabled: false,
                    ..healthy_5ghz_env()
                },
                FallbackReason::WifiDirectDisabled,
            ),
            (
                WifiDirectEnvironment {
                    hotspot_active: true,
                    ..healthy_5ghz_env()
                },
                FallbackReason::HotspotActive,
            ),
            (
                WifiDirectEnvironment {
                    channel_match_supported: false,
                    ..healthy_5ghz_env()
                },
                FallbackReason::ChannelMatchUnsupported,
            ),
        ];

        for (env, expected_reason) in cases {
            let mut sm = FallbackStateMachine::new();
            sm.start_ble_scan().unwrap();
            sm.on_peer_found().unwrap();
            assert_eq!(
                sm.begin_connect(env, TransportSecurityMode::Tls13Pinned)
                    .unwrap(),
                DiscoveryLaneState::ConnectedLanFallback
            );
            assert_eq!(sm.active_lane(), Some(TransportLane::LanFallback));
            assert_eq!(sm.fallback_reason(), expected_reason);
            assert_eq!(sm.target_frequency_mhz(), None);
            assert_eq!(
                sm.on_lan_fallback_ready().unwrap(),
                DiscoveryLaneState::ConnectedLanFallback
            );
        }

        // ProbeTimeout and P2pGroupFailed after ProbingWifiDirect.
        for reason in [FallbackReason::ProbeTimeout, FallbackReason::P2pGroupFailed] {
            let mut sm = FallbackStateMachine::new();
            sm.start_ble_scan().unwrap();
            sm.on_peer_found().unwrap();
            assert_eq!(
                sm.begin_connect(healthy_5ghz_env(), TransportSecurityMode::Tls13Pinned)
                    .unwrap(),
                DiscoveryLaneState::ProbingWifiDirect
            );
            assert_eq!(
                sm.on_wifi_direct_failed(reason, TransportSecurityMode::Tls13Pinned)
                    .unwrap(),
                DiscoveryLaneState::ConnectedLanFallback
            );
            assert_eq!(sm.fallback_reason(), reason);
            assert_eq!(sm.target_frequency_mhz(), None);
            assert_eq!(
                sm.active_security_mode(),
                Some(TransportSecurityMode::Tls13Pinned)
            );
        }
    }

    #[test]
    fn plaintext_or_loopback_refused_on_non_loopback_lanes_without_mutation() {
        for lane in [TransportLane::WifiDirectP2p, TransportLane::LanFallback] {
            assert_eq!(
                LaneSecurityPolicy::validate(lane, TransportSecurityMode::LoopbackOnly)
                    .unwrap_err(),
                DiscoveryError::PlaintextFallbackRefused
            );
            assert_eq!(
                LaneSecurityPolicy::validate(lane, TransportSecurityMode::InsecureLanDevOnly)
                    .unwrap_err(),
                DiscoveryError::PlaintextFallbackRefused
            );
            assert!(LaneSecurityPolicy::validate(lane, TransportSecurityMode::Tls13Pinned).is_ok());
        }

        assert!(LaneSecurityPolicy::validate(
            TransportLane::UsbLoopback,
            TransportSecurityMode::LoopbackOnly
        )
        .is_ok());
        assert!(LaneSecurityPolicy::validate(
            TransportLane::UsbLoopback,
            TransportSecurityMode::Tls13Pinned
        )
        .is_ok());
        assert_eq!(
            LaneSecurityPolicy::validate(
                TransportLane::UsbLoopback,
                TransportSecurityMode::InsecureLanDevOnly
            )
            .unwrap_err(),
            DiscoveryError::PlaintextFallbackRefused
        );

        let mut sm = FallbackStateMachine::new();
        sm.start_ble_scan().unwrap();
        sm.on_peer_found().unwrap();
        assert_eq!(
            sm.begin_connect(healthy_5ghz_env(), TransportSecurityMode::InsecureLanDevOnly)
                .unwrap_err(),
            DiscoveryError::PlaintextFallbackRefused
        );
        assert_eq!(sm.state(), DiscoveryLaneState::PeerFound);
        assert_eq!(sm.active_lane(), None);

        sm.begin_connect(healthy_5ghz_env(), TransportSecurityMode::Tls13Pinned)
            .unwrap();
        assert_eq!(
            sm.on_wifi_direct_failed(
                FallbackReason::ProbeTimeout,
                TransportSecurityMode::LoopbackOnly
            )
            .unwrap_err(),
            DiscoveryError::PlaintextFallbackRefused
        );
        assert_eq!(sm.state(), DiscoveryLaneState::ProbingWifiDirect);
        assert_eq!(sm.active_lane(), Some(TransportLane::WifiDirectP2p));
    }

    #[test]
    fn invalid_state_transitions_leave_state_unchanged() {
        let mut sm = FallbackStateMachine::new();
        assert!(matches!(
            sm.on_peer_found(),
            Err(DiscoveryError::InvalidStateTransition { .. })
        ));
        assert!(matches!(
            sm.disconnect(),
            Err(DiscoveryError::InvalidStateTransition { .. })
        ));
        assert_eq!(sm.state(), DiscoveryLaneState::Idle);

        sm.start_ble_scan().unwrap();
        assert!(matches!(
            sm.begin_connect(healthy_5ghz_env(), TransportSecurityMode::Tls13Pinned),
            Err(DiscoveryError::InvalidStateTransition { .. })
        ));
        assert_eq!(sm.state(), DiscoveryLaneState::ScanningBle);

        sm.on_peer_found().unwrap();
        sm.begin_connect(healthy_5ghz_env(), TransportSecurityMode::Tls13Pinned)
            .unwrap();
        assert!(matches!(
            sm.on_wifi_direct_failed(FallbackReason::None, TransportSecurityMode::Tls13Pinned),
            Err(DiscoveryError::InvalidStateTransition { .. })
        ));
        assert!(matches!(
            sm.complete_disconnect(),
            Err(DiscoveryError::InvalidStateTransition { .. })
        ));
        assert_eq!(sm.state(), DiscoveryLaneState::ProbingWifiDirect);
    }
}
