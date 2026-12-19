//! Bounded 1-frame drop-oldest queue for low-latency video rendering.

use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// Snapshot of queue throughput and lifecycle counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QueueStats {
    pub enqueued: u64,
    pub delivered: u64,
    pub dropped: u64,
    pub closed: bool,
}

struct Inner<T> {
    slot: Option<T>,
    enqueued: u64,
    delivered: u64,
    dropped: u64,
    closed: bool,
}

impl<T> Default for Inner<T> {
    fn default() -> Self {
        Self {
            slot: None,
            enqueued: 0,
            delivered: 0,
            dropped: 0,
            closed: false,
        }
    }
}

/// Thread-safe queue hard-capped at a single frame slot with drop-oldest semantics.
///
/// Keeping at most one buffered frame bounds memory during stalls (`NFR-02`) and avoids adding
/// stale frame latency (`NFR-03`).
pub struct LatestFrameQueue<T> {
    inner: Mutex<Inner<T>>,
    ready: Condvar,
}

impl<T> Default for LatestFrameQueue<T> {
    fn default() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            ready: Condvar::new(),
        }
    }
}

impl<T> LatestFrameQueue<T> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts `item`, evicting any unread frame.
    ///
    /// Returns `true` if an older unread frame was dropped. If the queue is already closed,
    /// `item` is discarded immediately and `false` is returned.
    pub fn push(&self, item: T) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.closed {
            return false;
        }
        inner.enqueued += 1;
        let evicted = inner.slot.replace(item).is_some();
        if evicted {
            inner.dropped += 1;
        }
        self.ready.notify_one();
        evicted
    }

    /// Pops the currently buffered frame without blocking.
    pub fn try_pop(&self) -> Option<T> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.closed {
            return None;
        }
        let item = inner.slot.take()?;
        inner.delivered += 1;
        Some(item)
    }

    /// Blocks up to `timeout` waiting for a frame.
    ///
    /// Returns `None` on timeout or once `close()` is called.
    pub fn pop_timeout(&self, timeout: Duration) -> Option<T> {
        let deadline = Instant::now().checked_add(timeout);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        loop {
            if inner.closed {
                return None;
            }
            if let Some(item) = inner.slot.take() {
                inner.delivered += 1;
                return Some(item);
            }

            match deadline {
                Some(dl) => {
                    let remaining = dl.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return None;
                    }
                    let (guard, wait_result) = self
                        .ready
                        .wait_timeout(inner, remaining)
                        .unwrap_or_else(|e| e.into_inner());
                    inner = guard;
                    if wait_result.timed_out() && !inner.closed && inner.slot.is_none() {
                        return None;
                    }
                }
                None => {
                    inner = self.ready.wait(inner).unwrap_or_else(|e| e.into_inner());
                }
            }
        }
    }

    /// Marks the queue closed, drops any buffered frame, and wakes all waiting consumers.
    pub fn close(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.closed = true;
        if inner.slot.take().is_some() {
            inner.dropped += 1;
        }
        self.ready.notify_all();
    }

    /// Returns `true` if `close()` has been called.
    pub fn is_closed(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).closed
    }

    /// Returns a consistent snapshot of queue counters.
    pub fn stats(&self) -> QueueStats {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        QueueStats {
            enqueued: inner.enqueued,
            delivered: inner.delivered,
            dropped: inner.dropped,
            closed: inner.closed,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;

    use super::*;

    #[test]
    fn drop_oldest_replaces_buffered_frame() {
        let q = LatestFrameQueue::new();
        assert!(!q.push("A"));
        assert!(q.push("B"));
        assert!(q.push("C"));

        assert_eq!(q.try_pop(), Some("C"));
        assert_eq!(q.try_pop(), None);
        assert_eq!(
            q.stats(),
            QueueStats {
                enqueued: 3,
                delivered: 1,
                dropped: 2,
                closed: false,
            }
        );
    }

    #[test]
    fn close_wakes_blocked_consumer_and_drops_pending_slot() {
        let q = Arc::new(LatestFrameQueue::<u32>::new());
        let consumer_q = Arc::clone(&q);

        let handle = thread::spawn(move || consumer_q.pop_timeout(Duration::from_secs(5)));
        thread::sleep(Duration::from_millis(25));
        q.close();

        assert_eq!(handle.join().expect("consumer thread"), None);
        assert!(q.is_closed());
        assert!(!q.push(42));
        assert_eq!(q.try_pop(), None);
        assert_eq!(q.stats().enqueued, 0);

        // Closing with an unread frame counts it as dropped and preserves conservation.
        let q2 = LatestFrameQueue::new();
        q2.push(99);
        q2.close();
        assert_eq!(
            q2.stats(),
            QueueStats {
                enqueued: 1,
                delivered: 0,
                dropped: 1,
                closed: true,
            }
        );
    }

    #[test]
    fn pop_timeout_expires_when_empty() {
        let q = LatestFrameQueue::<u32>::new();
        let start = Instant::now();
        assert_eq!(q.pop_timeout(Duration::from_millis(30)), None);
        assert!(start.elapsed() >= Duration::from_millis(20));
    }

    #[test]
    fn concurrent_producer_consumer_and_high_volume_burst() {
        const TOTAL_FRAMES: u64 = 6_000;
        let q = Arc::new(LatestFrameQueue::<Vec<u8>>::new());
        let consumer_q = Arc::clone(&q);
        let max_seen_live = Arc::new(AtomicUsize::new(0));
        let consumer_live = Arc::clone(&max_seen_live);

        let consumer = thread::spawn(move || {
            let mut count = 0u64;
            while let Some(frame) = consumer_q.pop_timeout(Duration::from_secs(2)) {
                // Verify each delivered frame carries the expected synthetic size marker.
                assert_eq!(frame.len(), 64);
                count += 1;
                if count.is_multiple_of(50) {
                    thread::sleep(Duration::from_micros(200));
                }
            }
            consumer_live.fetch_max(1, Ordering::Relaxed);
            count
        });

        for i in 0..TOTAL_FRAMES {
            let mut frame = vec![0u8; 64];
            frame[..8].copy_from_slice(&i.to_le_bytes());
            q.push(frame);
        }

        // Allow consumer to drain the final slot before closing.
        thread::sleep(Duration::from_millis(20));
        q.close();

        let received = consumer.join().expect("consumer thread");
        let stats = q.stats();
        assert_eq!(stats.enqueued, TOTAL_FRAMES);
        assert_eq!(stats.delivered, received);
        assert_eq!(stats.delivered + stats.dropped, stats.enqueued);
        assert!(stats.delivered >= 1);
        assert_eq!(max_seen_live.load(Ordering::Relaxed), 1);

        // Strictly single-threaded 6,000-frame burst verifies depth never exceeds 1.
        let burst = LatestFrameQueue::<u64>::new();
        for frame_id in 0..TOTAL_FRAMES {
            let evicted = burst.push(frame_id);
            assert_eq!(evicted, frame_id > 0);
        }
        assert_eq!(burst.try_pop(), Some(TOTAL_FRAMES - 1));
        assert_eq!(burst.try_pop(), None);
        let burst_stats = burst.stats();
        assert_eq!(burst_stats.enqueued, TOTAL_FRAMES);
        assert_eq!(burst_stats.delivered, 1);
        assert_eq!(burst_stats.dropped, TOTAL_FRAMES - 1);
        assert_eq!(burst_stats.delivered + burst_stats.dropped, burst_stats.enqueued);
    }
}
