use std::time::{Duration, Instant};

use crate::TransportError;

/// Lane B heartbeat send cadence (matches `mirror-helper/HeartbeatWatchdog.java`).
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(500);

/// Lane B heartbeat silence timeout triggering session teardown (`REQ-08`, `T-07`).
pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum end-to-end teardown budget including `zeroize` wipe (`NFR-06`, `T-07`).
pub const TEARDOWN_DEADLINE: Duration = Duration::from_secs(3);

/// Replay-resistant Lane B heartbeat timer and monotonic peer sequence tracker (`T-03`, `T-07`).
#[derive(Debug, Clone)]
pub struct HeartbeatWatchdog {
    interval: Duration,
    timeout: Duration,
    next_outbound_seq: u64,
    last_peer_seq: Option<u64>,
    last_peer_seen: Instant,
    last_sent: Option<Instant>,
}

impl HeartbeatWatchdog {
    /// Creates a watchdog with validated `interval > 0` and `timeout > interval`.
    pub fn new(interval: Duration, timeout: Duration, now: Instant) -> Result<Self, TransportError> {
        if interval.is_zero() || timeout <= interval {
            return Err(TransportError::HandshakeFailed(
                "invalid heartbeat watchdog configuration (require 0 < interval < timeout)"
                    .to_owned(),
            ));
        }
        Ok(Self {
            interval,
            timeout,
            next_outbound_seq: 1,
            last_peer_seq: None,
            last_peer_seen: now,
            last_sent: None,
        })
    }

    /// Creates a watchdog with Modorid defaults (`500 ms` interval, `2 s` timeout).
    pub fn with_defaults(now: Instant) -> Self {
        Self {
            interval: HEARTBEAT_INTERVAL,
            timeout: HEARTBEAT_TIMEOUT,
            next_outbound_seq: 1,
            last_peer_seq: None,
            last_peer_seen: now,
            last_sent: None,
        }
    }

    /// Returns the next strictly positive outbound heartbeat sequence number (`1, 2, 3, ...`).
    pub fn next_outbound_seq(&mut self) -> u64 {
        let seq = self.next_outbound_seq;
        self.next_outbound_seq = seq.checked_add(1).unwrap_or(1);
        seq
    }

    /// Returns `true` when at least `interval` has elapsed since the previous outbound heartbeat.
    pub fn should_send(&self, now: Instant) -> bool {
        match self.last_sent {
            None => true,
            Some(prev) => now.saturating_duration_since(prev) >= self.interval,
        }
    }

    /// Records that an outbound heartbeat was transmitted at `now`.
    pub fn mark_sent(&mut self, now: Instant) {
        self.last_sent = Some(now);
    }

    /// Validates an inbound peer heartbeat sequence and updates liveness on strict increase.
    ///
    /// Rejects `seq == 0` and any `seq <= last_peer_seq` with `TransportError::ReplayDetected`
    /// without refreshing `last_peer_seen` (`T-03`).
    pub fn record_peer(&mut self, seq: u64, now: Instant) -> Result<(), TransportError> {
        if seq == 0 || self.last_peer_seq.is_some_and(|prev| seq <= prev) {
            return Err(TransportError::ReplayDetected);
        }
        self.last_peer_seq = Some(seq);
        self.last_peer_seen = now;
        Ok(())
    }

    /// Returns `true` iff elapsed silence since the last valid peer heartbeat is `>= timeout`.
    pub fn is_timed_out(&self, now: Instant) -> bool {
        self.elapsed_since_last_peer(now) >= self.timeout
    }

    /// Returns the elapsed duration since connection start or the last valid peer heartbeat.
    pub fn elapsed_since_last_peer(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.last_peer_seen)
    }

    /// Returns the highest valid inbound peer heartbeat sequence observed so far.
    pub fn last_peer_seq(&self) -> Option<u64> {
        self.last_peer_seq
    }

    /// Returns the configured outbound heartbeat interval.
    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// Returns the configured peer silence timeout.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_boundary_and_send_interval_match_spec() {
        let t0 = Instant::now();
        let mut wd = HeartbeatWatchdog::with_defaults(t0);

        assert_eq!(wd.interval(), Duration::from_millis(500));
        assert_eq!(wd.timeout(), Duration::from_secs(2));
        assert_eq!(TEARDOWN_DEADLINE, Duration::from_secs(3));

        assert!(wd.should_send(t0));
        wd.mark_sent(t0);
        assert!(!wd.should_send(t0 + Duration::from_millis(499)));
        assert!(wd.should_send(t0 + Duration::from_millis(500)));

        assert!(!wd.is_timed_out(t0 + Duration::from_millis(1_999)));
        assert!(wd.is_timed_out(t0 + Duration::from_secs(2)));
        assert!(wd.is_timed_out(t0 + Duration::from_millis(2_500)));
    }

    #[test]
    fn monotonic_sequences_accepted_and_replays_do_not_refresh_liveness() {
        let t0 = Instant::now();
        let mut wd = HeartbeatWatchdog::with_defaults(t0);
        assert_eq!(wd.last_peer_seq(), None);

        assert!(matches!(
            wd.record_peer(0, t0 + Duration::from_millis(500)),
            Err(TransportError::ReplayDetected)
        ));
        assert_eq!(wd.last_peer_seq(), None);
        assert_eq!(
            wd.elapsed_since_last_peer(t0 + Duration::from_millis(500)),
            Duration::from_millis(500)
        );

        wd.record_peer(1, t0 + Duration::from_millis(500))
            .expect("seq 1 accepted");
        wd.record_peer(2, t0 + Duration::from_millis(1_000))
            .expect("seq 2 accepted");
        wd.record_peer(10, t0 + Duration::from_millis(1_500))
            .expect("seq 10 accepted");
        assert_eq!(wd.last_peer_seq(), Some(10));

        // Duplicate (10) and out-of-order (9) must fail without extending last_peer_seen.
        let t_replay = t0 + Duration::from_millis(3_000);
        assert!(matches!(
            wd.record_peer(10, t_replay),
            Err(TransportError::ReplayDetected)
        ));
        assert!(matches!(
            wd.record_peer(9, t_replay),
            Err(TransportError::ReplayDetected)
        ));
        assert_eq!(wd.last_peer_seq(), Some(10));
        assert_eq!(
            wd.elapsed_since_last_peer(t0 + Duration::from_millis(3_500)),
            Duration::from_secs(2)
        );
        assert!(wd.is_timed_out(t0 + Duration::from_millis(3_500)));
    }

    #[test]
    fn outbound_seq_starts_at_one_and_rejects_invalid_config() {
        let t0 = Instant::now();
        let mut wd = HeartbeatWatchdog::with_defaults(t0);
        assert_eq!(wd.next_outbound_seq(), 1);
        assert_eq!(wd.next_outbound_seq(), 2);
        assert_eq!(wd.next_outbound_seq(), 3);

        assert!(HeartbeatWatchdog::new(Duration::ZERO, Duration::from_secs(2), t0).is_err());
        assert!(
            HeartbeatWatchdog::new(Duration::from_secs(2), Duration::from_secs(2), t0).is_err()
        );
        assert!(
            HeartbeatWatchdog::new(Duration::from_secs(3), Duration::from_secs(2), t0).is_err()
        );
    }
}
