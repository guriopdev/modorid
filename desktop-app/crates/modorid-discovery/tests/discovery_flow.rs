use std::net::{Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use modorid_discovery::{
    audit_ad_no_static_pii, derive_ble_token, encode_ble_service_data, epoch_to_bucket,
    format_short_token_id, is_link_local_ipv6, parse_ble_service_data, parse_link_local_v6_peer,
    BleAdvertisement, BleDerivationSecret, DiscoveryError, DiscoveryLaneState, DiscoveryService,
    FallbackReason, FallbackStateMachine, LaneSecurityPolicy, MockBleScanner, PairedBeaconEntry,
    PeerEndpoint, PeerEndpointResolver, RotatingHashMatcher, StaticPeerResolver, TransportLane,
    WifiDirectEnvironment, BLE_SECRET_LEN, DEFAULT_DISCOVERY_SLO, DEFAULT_MIRROR_PORT,
    ENCODED_ADV_LEN, MAX_LEGACY_ADV_BYTES,
};
use modorid_transport::{encode_hex, TransportSecurityMode};

const GOLDEN_EPOCH_SECS: u64 = 1_766_158_200;
const GOLDEN_BUCKET: u64 = 5_887_194;
const NEXT_EPOCH_SECS: u64 = 1_766_158_500;
const NEXT_BUCKET: u64 = 5_887_195;

fn sequential_secret_bytes() -> [u8; BLE_SECRET_LEN] {
    let mut bytes = [0u8; BLE_SECRET_LEN];
    for (idx, b) in bytes.iter_mut().enumerate() {
        *b = idx as u8;
    }
    bytes
}

#[test]
fn golden_ble_vector_matches_optional_java_env() {
    let raw_secret = sequential_secret_bytes();
    let secret = BleDerivationSecret::new(raw_secret);

    let bucket = epoch_to_bucket(GOLDEN_EPOCH_SECS);
    assert_eq!(bucket, GOLDEN_BUCKET);

    let token = derive_ble_token(&secret, bucket).expect("HKDF-SHA256 derivation must succeed");
    let token_hex = encode_hex(&token);
    println!("RUST_GOLDEN_BLE_VECTOR bucket={bucket} token={token_hex}");

    let ad = encode_ble_service_data(&token);
    assert_eq!(ad.len(), ENCODED_ADV_LEN);
    assert_eq!(ad.len(), 29);
    assert!(ad.len() <= MAX_LEGACY_ADV_BYTES);
    assert_eq!(parse_ble_service_data(&ad), Some(token));

    audit_ad_no_static_pii(
        &ad,
        &raw_secret,
        &["alice@example.com", "Pixel-9", "AA:BB:CC:DD:EE:FF"],
    )
    .expect("encoded Modorid BLE payload must contain zero static PII or secret bytes");

    if let Ok(expected_java) = std::env::var("EXPECTED_JAVA_BLE_TOKEN") {
        let expected_trimmed = expected_java.trim();
        assert_eq!(
            expected_trimmed.len(),
            16,
            "EXPECTED_JAVA_BLE_TOKEN must be 16 lowercase hex chars"
        );
        assert_eq!(
            token_hex, expected_trimmed,
            "Rust derive_ble_token must match Java RotatingBleToken byte-for-byte"
        );
        println!("CROSS_LANG_BLE_PARITY_VERIFIED java={expected_trimmed} rust={token_hex}");
    }
}

#[tokio::test]
async fn end_to_end_ble_discovery_ipv6_and_wifi_direct_to_lan_fallback() {
    let raw_secret = sequential_secret_bytes();
    let mut secret_for_wipe = BleDerivationSecret::new(raw_secret);
    let peer_id = "peer-android-01";
    let key_fp = "a1b2c3d4e5f60708";

    // Derive rotating tokens across two consecutive 300-second windows and verify AD framing + audit.
    let token_w1 = derive_ble_token(&secret_for_wipe, GOLDEN_BUCKET).expect("window 1 token");
    let token_w2 = derive_ble_token(&secret_for_wipe, NEXT_BUCKET).expect("window 2 token");
    assert_ne!(token_w1, token_w2, "token must rotate across 300 s bucket boundary");

    let ad_w1 = encode_ble_service_data(&token_w1);
    let ad_w2 = encode_ble_service_data(&token_w2);
    for ad in [&ad_w1, &ad_w2] {
        assert_eq!(ad.len(), 29);
        audit_ad_no_static_pii(
            ad,
            &raw_secret,
            &["user@example.com", "Android-Phone", "DE:AD:BE:EF:00:01"],
        )
        .expect("rotated AD frame must pass PII audit");
    }
    let parsed_w1 = parse_ble_service_data(&ad_w1).expect("parse window 1 AD");
    let parsed_w2 = parse_ble_service_data(&ad_w2).expect("parse window 2 AD");
    assert_eq!(parsed_w1, token_w1);
    assert_eq!(parsed_w2, token_w2);

    // Unknown noise beacons broadcast alongside the real rotated advertisement.
    let noise_1 = [0x11u8; 8];
    let noise_2 = [0x22u8; 8];
    let noise_3 = [0x33u8; 8];

    let matcher = RotatingHashMatcher::new(vec![PairedBeaconEntry::new(
        peer_id,
        key_fp,
        BleDerivationSecret::new(raw_secret),
    )]);

    // Window 1 discovery completes well within NFR-07 <= 3 s SLO.
    let mut scanner_w1 = MockBleScanner::new(vec![
        (Duration::from_millis(10), BleAdvertisement::new(noise_1, Some(-84))),
        (Duration::from_millis(15), BleAdvertisement::new(noise_2, Some(-79))),
        (Duration::from_millis(15), BleAdvertisement::new(noise_3, Some(-88))),
        (Duration::from_millis(20), BleAdvertisement::new(parsed_w1, Some(-52))),
    ]);
    let start_w1 = Instant::now();
    let discovered_w1 = DiscoveryService::new()
        .discover_paired_peer(&mut scanner_w1, &matcher, GOLDEN_EPOCH_SECS, DEFAULT_DISCOVERY_SLO)
        .await
        .expect("window 1 paired peer must be discovered");
    let elapsed_w1 = start_w1.elapsed();
    assert!(
        elapsed_w1 <= DEFAULT_DISCOVERY_SLO,
        "window 1 discovery exceeded 3 s SLO: {elapsed_w1:?}"
    );
    assert_eq!(scanner_w1.stop_call_count(), 1);
    assert!(!scanner_w1.is_scanning());
    assert_eq!(discovered_w1.peer_id, peer_id);
    assert_eq!(discovered_w1.key_fingerprint_hex, key_fp);
    assert_eq!(discovered_w1.rotating_hash_hex, encode_hex(&token_w1));
    assert_eq!(discovered_w1.short_token_id, format_short_token_id(&token_w1));
    assert_eq!(discovered_w1.rssi, Some(-52));

    // Window 2 discovery confirms rotated beacon matches in the next bucket without static IDs.
    let mut scanner_w2 = MockBleScanner::new(vec![
        (Duration::from_millis(10), BleAdvertisement::new(noise_1, Some(-82))),
        (Duration::from_millis(10), BleAdvertisement::new(noise_2, Some(-76))),
        (Duration::from_millis(10), BleAdvertisement::new(noise_3, Some(-90))),
        (Duration::from_millis(15), BleAdvertisement::new(parsed_w2, Some(-50))),
    ]);
    let start_w2 = Instant::now();
    let discovered_w2 = DiscoveryService::new()
        .discover_paired_peer(&mut scanner_w2, &matcher, NEXT_EPOCH_SECS, DEFAULT_DISCOVERY_SLO)
        .await
        .expect("window 2 rotated paired peer must be discovered");
    let elapsed_w2 = start_w2.elapsed();
    assert!(
        elapsed_w2 <= DEFAULT_DISCOVERY_SLO,
        "window 2 discovery exceeded 3 s SLO: {elapsed_w2:?}"
    );
    assert_eq!(discovered_w2.peer_id, peer_id);
    assert_eq!(discovered_w2.key_fingerprint_hex, key_fp);
    assert_ne!(discovered_w2.rotating_hash_hex, discovered_w1.rotating_hash_hex);
    assert_eq!(discovered_w2.rotating_hash_hex, encode_hex(&token_w2));

    // Resolve scoped link-local IPv6 peer address for Wi-Fi Direct carrier.
    let v6_addr = parse_link_local_v6_peer("[fe80::1%12]:27183", DEFAULT_MIRROR_PORT, |_| None)
        .expect("valid scoped link-local IPv6 must parse");
    assert!(is_link_local_ipv6(v6_addr.ip()));
    assert_eq!(v6_addr.ip(), &"fe80::1".parse::<Ipv6Addr>().unwrap());
    assert_eq!(v6_addr.scope_id(), 12);
    assert_eq!(v6_addr.port(), 27183);

    let socket_addr = SocketAddr::V6(v6_addr);
    // CON-04: refuse InsecureLanDevOnly on both Wi-Fi Direct and LAN fallback endpoints.
    assert_eq!(
        PeerEndpoint::new(
            socket_addr,
            TransportLane::WifiDirectP2p,
            TransportSecurityMode::InsecureLanDevOnly,
        )
        .unwrap_err(),
        DiscoveryError::PlaintextFallbackRefused
    );
    assert_eq!(
        PeerEndpoint::new(
            socket_addr,
            TransportLane::LanFallback,
            TransportSecurityMode::InsecureLanDevOnly,
        )
        .unwrap_err(),
        DiscoveryError::PlaintextFallbackRefused
    );
    assert_eq!(
        LaneSecurityPolicy::validate(
            TransportLane::WifiDirectP2p,
            TransportSecurityMode::InsecureLanDevOnly,
        )
        .unwrap_err(),
        DiscoveryError::PlaintextFallbackRefused
    );
    assert_eq!(
        LaneSecurityPolicy::validate(
            TransportLane::LanFallback,
            TransportSecurityMode::InsecureLanDevOnly,
        )
        .unwrap_err(),
        DiscoveryError::PlaintextFallbackRefused
    );

    let p2p_endpoint = PeerEndpoint::new(
        socket_addr,
        TransportLane::WifiDirectP2p,
        TransportSecurityMode::Tls13Pinned,
    )
    .expect("TLS 1.3 pinned Wi-Fi Direct endpoint allowed");
    let resolver = StaticPeerResolver::single(&discovered_w2.peer_id, p2p_endpoint.clone())
        .expect("static resolver creation");
    assert_eq!(
        resolver.resolve(&discovered_w2.peer_id).await.expect("resolve peer"),
        p2p_endpoint
    );

    let healthy_5ghz = WifiDirectEnvironment {
        supported: true,
        enabled: true,
        hotspot_active: false,
        sta_frequency_mhz: Some(5180),
        channel_match_supported: true,
    };
    let hotspot_active = WifiDirectEnvironment {
        hotspot_active: true,
        ..healthy_5ghz
    };

    // Pass 1: ConnectedWifiDirect with TLS 1.3 pinned and channel-matched 5180 MHz.
    let mut sm = FallbackStateMachine::new();
    assert_eq!(sm.start_ble_scan().unwrap(), DiscoveryLaneState::ScanningBle);
    assert_eq!(sm.on_peer_found().unwrap(), DiscoveryLaneState::PeerFound);
    assert_eq!(
        sm.begin_connect(healthy_5ghz, TransportSecurityMode::InsecureLanDevOnly)
            .unwrap_err(),
        DiscoveryError::PlaintextFallbackRefused
    );
    assert_eq!(sm.state(), DiscoveryLaneState::PeerFound);

    assert_eq!(
        sm.begin_connect(healthy_5ghz, TransportSecurityMode::Tls13Pinned)
            .unwrap(),
        DiscoveryLaneState::ProbingWifiDirect
    );
    assert_eq!(sm.target_frequency_mhz(), Some(5180));
    assert_eq!(
        sm.on_wifi_direct_ready().unwrap(),
        DiscoveryLaneState::ConnectedWifiDirect
    );
    assert_eq!(sm.active_lane(), Some(TransportLane::WifiDirectP2p));
    assert_eq!(sm.active_security_mode(), Some(TransportSecurityMode::Tls13Pinned));
    assert_eq!(sm.fallback_reason(), FallbackReason::None);

    // Teardown before HotspotActive reconnection.
    assert_eq!(sm.disconnect().unwrap(), DiscoveryLaneState::Disconnecting);
    assert_eq!(sm.complete_disconnect().unwrap(), DiscoveryLaneState::Idle);

    // Pass 2: HotspotActive triggers automatic LAN fallback while preserving TLS 1.3 pinned.
    assert_eq!(sm.start_ble_scan().unwrap(), DiscoveryLaneState::ScanningBle);
    assert_eq!(sm.on_peer_found().unwrap(), DiscoveryLaneState::PeerFound);
    assert_eq!(
        sm.begin_connect(hotspot_active, TransportSecurityMode::InsecureLanDevOnly)
            .unwrap_err(),
        DiscoveryError::PlaintextFallbackRefused
    );
    assert_eq!(sm.state(), DiscoveryLaneState::PeerFound);

    assert_eq!(
        sm.begin_connect(hotspot_active, TransportSecurityMode::Tls13Pinned)
            .unwrap(),
        DiscoveryLaneState::ConnectedLanFallback
    );
    assert_eq!(sm.active_lane(), Some(TransportLane::LanFallback));
    assert_eq!(sm.fallback_reason(), FallbackReason::HotspotActive);
    assert_eq!(sm.target_frequency_mhz(), None);
    assert_eq!(sm.active_security_mode(), Some(TransportSecurityMode::Tls13Pinned));
    assert_eq!(
        sm.on_lan_fallback_ready().unwrap(),
        DiscoveryLaneState::ConnectedLanFallback
    );

    // Teardown before P2pGroupFailed reconnection.
    assert_eq!(sm.disconnect().unwrap(), DiscoveryLaneState::Disconnecting);
    assert_eq!(sm.complete_disconnect().unwrap(), DiscoveryLaneState::Idle);

    // Pass 3: P2pGroupFailed during probing transitions automatically to encrypted LAN fallback.
    assert_eq!(sm.start_ble_scan().unwrap(), DiscoveryLaneState::ScanningBle);
    assert_eq!(sm.on_peer_found().unwrap(), DiscoveryLaneState::PeerFound);
    assert_eq!(
        sm.begin_connect(healthy_5ghz, TransportSecurityMode::Tls13Pinned)
            .unwrap(),
        DiscoveryLaneState::ProbingWifiDirect
    );
    assert_eq!(
        sm.on_wifi_direct_failed(
            FallbackReason::P2pGroupFailed,
            TransportSecurityMode::InsecureLanDevOnly,
        )
        .unwrap_err(),
        DiscoveryError::PlaintextFallbackRefused
    );
    assert_eq!(sm.state(), DiscoveryLaneState::ProbingWifiDirect);

    assert_eq!(
        sm.on_wifi_direct_failed(
            FallbackReason::P2pGroupFailed,
            TransportSecurityMode::Tls13Pinned,
        )
        .unwrap(),
        DiscoveryLaneState::ConnectedLanFallback
    );
    assert_eq!(sm.active_lane(), Some(TransportLane::LanFallback));
    assert_eq!(sm.fallback_reason(), FallbackReason::P2pGroupFailed);
    assert_eq!(sm.target_frequency_mhz(), None);
    assert_eq!(sm.active_security_mode(), Some(TransportSecurityMode::Tls13Pinned));
    assert_eq!(
        sm.on_lan_fallback_ready().unwrap(),
        DiscoveryLaneState::ConnectedLanFallback
    );

    // Wipe derivation secret and verify all 32 bytes are zeroed.
    assert!(!secret_for_wipe.is_zeroized());
    secret_for_wipe.wipe();
    assert!(secret_for_wipe.is_zeroized());
    assert_eq!(secret_for_wipe.as_bytes(), &[0u8; BLE_SECRET_LEN]);
    assert_eq!(format!("{secret_for_wipe:?}"), "[redacted]");
    println!(
        "END_TO_END_FLOW_OK w1_ms={} w2_ms={} v6={} freq=5180",
        elapsed_w1.as_millis(),
        elapsed_w2.as_millis(),
        v6_addr
    );
}
