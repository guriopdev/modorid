//! Modorid Level 3 discovery crate:
//! - Rotating truncated-hash BLE beacon derivation & constant-time matching (`CON-02`, `T-04`),
//! - Opaque [`BleScanner`] trait + deterministic [`MockBleScanner`] proving `<= 3 s` discovery
//!   (`NFR-07`), with real `btleplug` isolated behind optional feature `btleplug-scanner`,
//! - Scoped link-local IPv6 (`fe80::/10%scope_id`) peer address parsing and validation,
//! - `CON-04`-enforcing Wi-Fi Direct -> LAN fallback state machine requiring
//!   `TransportSecurityMode::Tls13Pinned` on every non-loopback carrier.

pub mod beacon;
#[cfg(feature = "btleplug-scanner")]
pub mod btleplug_adapter;
pub mod error;
pub mod fallback;
pub mod ipv6;
pub mod scanner;

pub use beacon::{
    audit_ad_no_static_pii, derive_ble_token, encode_ble_service_data, epoch_to_bucket,
    format_short_token_id, parse_ble_service_data, BleDerivationSecret, MatchedBeacon,
    PairedBeaconEntry, RotatingHashMatcher, BLE_DOMAIN_TAG, BLE_ROTATION_WINDOW_SECS,
    BLE_SECRET_LEN, BLE_SERVICE_UUID_LE, BLE_SERVICE_UUID_STR, BLE_TOKEN_LEN, ENCODED_ADV_LEN,
    MAX_LEGACY_ADV_BYTES,
};
#[cfg(feature = "btleplug-scanner")]
pub use btleplug_adapter::{BtleplugScanner, MODORID_SERVICE_UUID};
pub use error::DiscoveryError;
pub use fallback::{
    DiscoveryLaneState, FallbackReason, FallbackStateMachine, LaneSecurityPolicy, TransportLane,
    WifiDirectEnvironment,
};
pub use ipv6::{
    is_link_local_ipv6, parse_link_local_v6_peer, PeerEndpoint, PeerEndpointResolver,
    StaticPeerResolver, DEFAULT_MIRROR_PORT,
};
pub use scanner::{
    BleAdvertisement, BleScanner, DiscoveryService, DiscoveredPeer, MockBleScanner,
    DEFAULT_DISCOVERY_SLO,
};
