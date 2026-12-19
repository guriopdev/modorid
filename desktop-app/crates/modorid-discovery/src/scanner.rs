use std::collections::VecDeque;
use std::time::{Duration, Instant};

use modorid_transport::{encode_hex, BoxFuture};
use tokio::sync::Mutex;

use crate::beacon::{format_short_token_id, RotatingHashMatcher, BLE_TOKEN_LEN};
use crate::error::DiscoveryError;

/// Default BLE discovery latency objective (`NFR-07`: <= 3 seconds).
pub const DEFAULT_DISCOVERY_SLO: Duration = Duration::from_secs(3);

/// Minimal opaque BLE advertisement passed from scanners to `DiscoveryService` (`CON-02`).
///
/// Intentionally carries zero MAC address, zero local device name, and zero email metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BleAdvertisement {
    pub token: [u8; BLE_TOKEN_LEN],
    pub rssi: Option<i16>,
    pub observed_at: Instant,
}

impl BleAdvertisement {
    /// Creates an advertisement sample stamped at `Instant::now()`.
    pub fn new(token: [u8; BLE_TOKEN_LEN], rssi: Option<i16>) -> Self {
        Self {
            token,
            rssi,
            observed_at: Instant::now(),
        }
    }
}

/// Non-PII paired peer match surfaced to the desktop Connect UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredPeer {
    pub peer_id: String,
    pub rotating_hash_hex: String,
    pub short_token_id: String,
    pub key_fingerprint_hex: String,
    pub rssi: Option<i16>,
    pub observed_at: Instant,
}

/// Abstract BLE central scanner contract (`CON-02`).
///
/// Implementations must strip static device identifiers (MAC address, local name, manufacturer
/// data) before returning [`BleAdvertisement`].
pub trait BleScanner: Send {
    /// Begins scanning for Modorid BLE service data advertisements.
    fn start_scan(&mut self) -> BoxFuture<'_, Result<(), DiscoveryError>>;

    /// Awaits the next opaque advertisement, returning `Ok(None)` if the scanner stops cleanly.
    fn next_advertisement(
        &mut self,
    ) -> BoxFuture<'_, Result<Option<BleAdvertisement>, DiscoveryError>>;

    /// Stops scanning and releases radio resources idempotently.
    fn stop_scan(&mut self) -> BoxFuture<'_, Result<(), DiscoveryError>>;
}

/// Deterministic in-memory [`BleScanner`] for hardware-free unit and SLO tests.
pub struct MockBleScanner {
    events: Mutex<VecDeque<(Duration, BleAdvertisement)>>,
    scanning: bool,
    stop_calls: usize,
}

impl MockBleScanner {
    /// Constructs a mock scanner yielding the given `(delay, advertisement)` sequence in order.
    pub fn new(events: Vec<(Duration, BleAdvertisement)>) -> Self {
        Self {
            events: Mutex::new(VecDeque::from(events)),
            scanning: false,
            stop_calls: 0,
        }
    }

    /// Convenience constructor accepting `(delay, token, rssi)` tuples.
    pub fn from_tokens(events: Vec<(Duration, [u8; BLE_TOKEN_LEN], Option<i16>)>) -> Self {
        let queue = events
            .into_iter()
            .map(|(delay, token, rssi)| (delay, BleAdvertisement::new(token, rssi)))
            .collect();
        Self::new(queue)
    }

    /// Returns `true` if a scan is currently active.
    pub fn is_scanning(&self) -> bool {
        self.scanning
    }

    /// Returns how many times `stop_scan` has been invoked.
    pub fn stop_call_count(&self) -> usize {
        self.stop_calls
    }
}

impl BleScanner for MockBleScanner {
    fn start_scan(&mut self) -> BoxFuture<'_, Result<(), DiscoveryError>> {
        self.scanning = true;
        Box::pin(async { Ok(()) })
    }

    fn next_advertisement(
        &mut self,
    ) -> BoxFuture<'_, Result<Option<BleAdvertisement>, DiscoveryError>> {
        Box::pin(async move {
            let next = {
                let mut guard = self.events.lock().await;
                guard.pop_front()
            };
            let Some((delay, mut adv)) = next else {
                return Ok(None);
            };
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            adv.observed_at = Instant::now();
            Ok(Some(adv))
        })
    }

    fn stop_scan(&mut self) -> BoxFuture<'_, Result<(), DiscoveryError>> {
        self.scanning = false;
        self.stop_calls += 1;
        Box::pin(async { Ok(()) })
    }
}

/// Orchestrates bounded BLE discovery against a [`RotatingHashMatcher`].
#[derive(Debug, Default, Clone, Copy)]
pub struct DiscoveryService;

impl DiscoveryService {
    /// Creates a new discovery service instance.
    pub fn new() -> Self {
        Self
    }

    /// Scans until a paired rotating BLE token matches at `now_epoch_secs` or `timeout` elapses.
    ///
    /// Guarantees `scanner.stop_scan()` is called on success, timeout, EOF, and scanner errors.
    pub async fn discover_paired_peer(
        &self,
        scanner: &mut dyn BleScanner,
        matcher: &RotatingHashMatcher,
        now_epoch_secs: u64,
        timeout: Duration,
    ) -> Result<DiscoveredPeer, DiscoveryError> {
        scanner.start_scan().await?;
        tracing::info!(event = "BLE_SCAN_STARTED", timeout_ms = timeout.as_millis() as u64);

        let result = tokio::time::timeout(timeout, async {
            loop {
                match scanner.next_advertisement().await {
                    Ok(Some(adv)) => {
                        if let Some(matched) = matcher.match_token(&adv.token, now_epoch_secs) {
                            let peer = DiscoveredPeer {
                                peer_id: matched.peer_id,
                                rotating_hash_hex: encode_hex(&adv.token),
                                short_token_id: format_short_token_id(&adv.token),
                                key_fingerprint_hex: matched.key_fingerprint_hex,
                                rssi: adv.rssi,
                                observed_at: adv.observed_at,
                            };
                            return Ok(peer);
                        }
                        tracing::debug!(event = "BLE_BEACON_IGNORED");
                    }
                    Ok(None) => return Err(DiscoveryError::PeerNotFound),
                    Err(err) => return Err(err),
                }
            }
        })
        .await;

        let _ = scanner.stop_scan().await;

        match result {
            Ok(Ok(peer)) => {
                tracing::info!(
                    event = "BLE_PEER_FOUND",
                    peer_id = %peer.peer_id,
                    rssi = ?peer.rssi
                );
                Ok(peer)
            }
            Ok(Err(err)) => {
                tracing::warn!(event = "BLE_SCAN_ABORTED");
                Err(err)
            }
            Err(_) => {
                tracing::warn!(event = "BLE_SCAN_TIMEOUT");
                Err(DiscoveryError::DiscoveryTimeout)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::{derive_ble_token, BleDerivationSecret, PairedBeaconEntry};

    fn test_secret() -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8) + 1;
        }
        s
    }

    #[tokio::test]
    async fn discovers_paired_beacon_after_noise_within_slo() {
        let epoch = 1_766_158_500u64;
        let bucket = epoch / 300;
        let secret_bytes = test_secret();
        let target = derive_ble_token(&BleDerivationSecret::new(secret_bytes), bucket).unwrap();

        let matcher = RotatingHashMatcher::new(vec![PairedBeaconEntry::new(
            "peer-one",
            "0102030405060708",
            BleDerivationSecret::new(secret_bytes),
        )]);
        let mut scanner = MockBleScanner::from_tokens(vec![
            (Duration::from_millis(10), [0xaa; 8], Some(-82)),
            (Duration::from_millis(15), [0xbb; 8], Some(-77)),
            (Duration::from_millis(20), target, Some(-54)),
        ]);

        let start = Instant::now();
        let peer = DiscoveryService::new()
            .discover_paired_peer(&mut scanner, &matcher, epoch, DEFAULT_DISCOVERY_SLO)
            .await
            .expect("paired beacon should match");
        let elapsed = start.elapsed();

        assert!(elapsed <= DEFAULT_DISCOVERY_SLO, "elapsed={elapsed:?}");
        assert_eq!(scanner.stop_call_count(), 1);
        assert!(!scanner.is_scanning());
        assert_eq!(peer.peer_id, "peer-one");
        assert_eq!(peer.rotating_hash_hex, encode_hex(&target));
        assert_eq!(peer.short_token_id, format_short_token_id(&target));
        assert_eq!(peer.key_fingerprint_hex, "0102030405060708");
        assert_eq!(peer.rssi, Some(-54));

        // Verify debug representation exposes only opaque metadata (no MAC, email, name, or secret).
        let dbg = format!("{peer:?}");
        assert!(!dbg.contains("mac"));
        assert!(!dbg.contains("email"));
        assert!(!dbg.contains("secret"));
    }

    #[tokio::test]
    async fn unmatched_noise_exceeding_timeout_returns_timeout_and_stops_scan() {
        let epoch = 1_766_158_500u64;
        let matcher = RotatingHashMatcher::new(vec![PairedBeaconEntry::new(
            "peer-one",
            "0102030405060708",
            BleDerivationSecret::new(test_secret()),
        )]);
        let mut scanner = MockBleScanner::from_tokens(vec![
            (Duration::from_millis(10), [0x11; 8], Some(-80)),
            (Duration::from_millis(250), [0x22; 8], Some(-85)),
        ]);

        let err = DiscoveryService::new()
            .discover_paired_peer(&mut scanner, &matcher, epoch, Duration::from_millis(100))
            .await
            .unwrap_err();

        assert_eq!(err, DiscoveryError::DiscoveryTimeout);
        assert_eq!(scanner.stop_call_count(), 1);
        assert!(!scanner.is_scanning());
    }

    #[tokio::test]
    async fn scanner_eof_without_match_returns_peer_not_found_and_stops_scan() {
        let matcher = RotatingHashMatcher::new(vec![]);
        let mut scanner = MockBleScanner::from_tokens(vec![(Duration::ZERO, [0x99; 8], None)]);

        let err = DiscoveryService::new()
            .discover_paired_peer(&mut scanner, &matcher, 1_766_158_500, DEFAULT_DISCOVERY_SLO)
            .await
            .unwrap_err();

        assert_eq!(err, DiscoveryError::PeerNotFound);
        assert_eq!(scanner.stop_call_count(), 1);
        assert!(!scanner.is_scanning());
    }
}
