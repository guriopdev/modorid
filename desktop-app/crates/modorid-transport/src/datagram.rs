use std::time::{Duration, Instant};

use modorid_protocol::{
    decode_video_frame, encode_video_frame, CodecId, VideoFlags, VideoFrame, VideoFrameInput,
    MAX_VIDEO_PAYLOAD,
};

use crate::TransportError;

/// Conservative minimum QUIC datagram size expected on Modorid peers.
pub const DEFAULT_MIN_DATAGRAM_BYTES: usize = 512;

/// Reserved headroom for FlatBuffers `VideoFrame` table/vtable/vector framing bytes.
pub const FLATBUFFER_VIDEO_OVERHEAD_RESERVE: usize = 96;

/// Minimum cooldown between consecutive `KeyframeRequest` triggers emitted on loss (`T-05`).
pub const DEFAULT_KEYFRAME_REQUEST_COOLDOWN: Duration = Duration::from_millis(100);

/// Maximum time an incomplete multi-fragment frame is held before eviction.
pub const DEFAULT_REASSEMBLY_TIMEOUT: Duration = Duration::from_millis(150);

const MIN_FRAGMENT_PAYLOAD_BYTES: usize = 64;

/// Metadata shared by every fragment belonging to a single encoded `VideoFrame`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VideoFrameMeta {
    pub frame_id: u64,
    pub timestamp_us: u64,
    pub is_keyframe: bool,
    pub codec_id: CodecId,
    pub flags: VideoFlags,
    pub width: u16,
    pub height: u16,
}

impl VideoFrameMeta {
    /// Extracts frame metadata from a verified `VideoFrame` view.
    pub fn from_frame(frame: &VideoFrame<'_>) -> Self {
        Self {
            frame_id: frame.frame_id(),
            timestamp_us: frame.timestamp_us(),
            is_keyframe: frame.is_keyframe(),
            codec_id: frame.codec_id(),
            flags: frame.flags(),
            width: frame.width(),
            height: frame.height(),
        }
    }

    fn matches_fragment_header(&self, other: &Self) -> bool {
        self.width == other.width
            && self.height == other.height
            && self.codec_id == other.codec_id
            && self.is_keyframe == other.is_keyframe
            && self.flags == other.flags
    }
}

/// Computes the maximum raw video payload bytes per Lane A datagram after header reserve.
pub fn max_fragment_payload_len(max_datagram_size: usize) -> Result<usize, TransportError> {
    let available = max_datagram_size
        .checked_sub(FLATBUFFER_VIDEO_OVERHEAD_RESERVE)
        .filter(|&n| n >= MIN_FRAGMENT_PAYLOAD_BYTES)
        .ok_or_else(|| {
            TransportError::DatagramError(format!(
                "negotiated QUIC max datagram size {max_datagram_size} bytes is too small"
            ))
        })?;
    let max_single = MAX_VIDEO_PAYLOAD.saturating_sub(FLATBUFFER_VIDEO_OVERHEAD_RESERVE);
    Ok(available.min(max_single))
}

/// Splits an encoded video payload into unprefixed Lane A `"MVID"` `VideoFrame` datagrams.
///
/// Per `protocol-spec/FRAMING.md` §4, Lane A omits the 5-byte stream envelope; every returned
/// `Vec<u8>` is a standalone FlatBuffers `VideoFrame` guaranteed `<= max_datagram_bytes`.
pub fn fragment_video_frame(
    meta: VideoFrameMeta,
    payload: &[u8],
    max_datagram_bytes: usize,
) -> Result<Vec<Vec<u8>>, TransportError> {
    if payload.is_empty() {
        return Err(TransportError::DatagramError(
            "video frame payload must not be empty".to_owned(),
        ));
    }
    if payload.len() > MAX_VIDEO_PAYLOAD {
        return Err(TransportError::DatagramError(format!(
            "video frame payload {} bytes exceeds maximum {MAX_VIDEO_PAYLOAD}",
            payload.len()
        )));
    }

    let mut chunk_size = max_fragment_payload_len(max_datagram_bytes)?;
    loop {
        let fragment_count = payload.len().div_ceil(chunk_size);
        if fragment_count == 0 || fragment_count > u16::MAX as usize {
            return Err(TransportError::DatagramError(format!(
                "video frame requires {fragment_count} fragments (exceeds u16::MAX)"
            )));
        }
        let fragment_count_u16 = fragment_count as u16;
        let mut datagrams = Vec::with_capacity(fragment_count);
        let mut max_excess = 0usize;

        for (idx, chunk) in payload.chunks(chunk_size).enumerate() {
            let encoded = encode_video_frame(VideoFrameInput {
                frame_id: meta.frame_id,
                timestamp_us: meta.timestamp_us,
                is_keyframe: meta.is_keyframe,
                codec_id: meta.codec_id,
                flags: meta.flags,
                width: meta.width,
                height: meta.height,
                fragment_index: idx as u16,
                fragment_count: fragment_count_u16,
                payload: chunk,
            })?;
            if encoded.len() > max_datagram_bytes {
                max_excess = max_excess.max(encoded.len() - max_datagram_bytes);
            }
            datagrams.push(encoded);
        }

        if max_excess == 0 {
            return Ok(datagrams);
        }
        chunk_size = chunk_size
            .checked_sub(max_excess.max(1))
            .filter(|&n| n > 0)
            .ok_or_else(|| {
                TransportError::DatagramError(
                    "unable to fit encoded VideoFrame within negotiated max datagram size"
                        .to_owned(),
                )
            })?;
    }
}

/// Outcome produced by feeding one unreliable Lane A datagram into `VideoReassembler`.
#[derive(Debug, Clone, PartialEq)]
pub enum ReassemblyEvent {
    /// Complete unfragmented `VideoFrame` ready for downstream decoding (`"MVID"`).
    FrameComplete {
        frame: Vec<u8>,
        meta: VideoFrameMeta,
        payload: Vec<u8>,
    },
    /// Fragment accepted; waiting for remaining fragments of the in-flight frame.
    Incomplete,
    /// Stale, mismatched, or post-loss non-keyframe data was discarded.
    DroppedStale {
        frame_id: u64,
        /// `Some(last_delivered_frame_id)` when a rate-limited `KeyframeRequest` should be sent.
        request_keyframe: Option<u64>,
    },
}

/// Bounded diagnostic counters exposed by `VideoReassembler`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReassemblerStats {
    pub completed_frames: u64,
    pub dropped_frames: u64,
    pub dropped_fragments: u64,
    pub keyframe_requests_emitted: u64,
    pub awaiting_keyframe: bool,
}

struct InFlightFrame {
    frame_id: u64,
    meta: VideoFrameMeta,
    slots: Vec<Option<Vec<u8>>>,
    received_count: usize,
    total_bytes: usize,
    started_at: Instant,
}

/// Bounded single-slot Lane A video frame reassembler with stale-frame drop and IDR recovery.
///
/// Tracks at most one `in_flight` frame at a time to prevent unbounded buffering under loss
/// floods (`T-06`).
pub struct VideoReassembler {
    in_flight: Option<InFlightFrame>,
    last_delivered_frame_id: Option<u64>,
    awaiting_keyframe: bool,
    require_keyframe_after_loss: bool,
    keyframe_request_cooldown: Duration,
    reassembly_timeout: Duration,
    last_keyframe_request: Option<Instant>,
    stats: ReassemblerStats,
}

impl VideoReassembler {
    /// Creates a reassembler with explicit loss-recovery, cooldown, and expiry settings.
    pub fn new(
        require_keyframe_after_loss: bool,
        keyframe_request_cooldown: Duration,
        reassembly_timeout: Duration,
    ) -> Self {
        Self {
            in_flight: None,
            last_delivered_frame_id: None,
            awaiting_keyframe: false,
            require_keyframe_after_loss,
            keyframe_request_cooldown,
            reassembly_timeout,
            last_keyframe_request: None,
            stats: ReassemblerStats::default(),
        }
    }

    /// Creates a reassembler with default IDR-on-loss recovery, 100 ms cooldown, and 150 ms expiry.
    pub fn with_defaults() -> Self {
        Self::new(
            true,
            DEFAULT_KEYFRAME_REQUEST_COOLDOWN,
            DEFAULT_REASSEMBLY_TIMEOUT,
        )
    }

    /// Returns a snapshot of current reassembly counters and recovery state.
    pub fn stats(&self) -> ReassemblerStats {
        ReassemblerStats {
            awaiting_keyframe: self.awaiting_keyframe,
            ..self.stats
        }
    }

    /// Returns the expiry instant of the currently buffered incomplete frame, if any.
    pub fn pending_frame_deadline(&self) -> Option<Instant> {
        self.in_flight
            .as_ref()
            .map(|f| f.started_at + self.reassembly_timeout)
    }

    /// Drops an incomplete in-flight frame if it has exceeded `reassembly_timeout`.
    ///
    /// Returns `Some(last_delivered_frame_id)` iff a rate-limited `KeyframeRequest` should fire.
    pub fn flush_expired(&mut self, now: Instant) -> Option<u64> {
        let expired = self
            .in_flight
            .as_ref()
            .is_some_and(|f| now.saturating_duration_since(f.started_at) >= self.reassembly_timeout);
        if !expired {
            return None;
        }
        self.in_flight = None;
        self.stats.dropped_frames += 1;
        if self.require_keyframe_after_loss {
            self.awaiting_keyframe = true;
        }
        self.maybe_request_keyframe(now)
    }

    /// Validates and integrates one unprefixed Lane A `"MVID"` datagram.
    pub fn push_datagram(
        &mut self,
        datagram: &[u8],
        now: Instant,
    ) -> Result<ReassemblyEvent, TransportError> {
        let decoded = match decode_video_frame(datagram) {
            Ok(v) => v,
            Err(err) => {
                self.stats.dropped_fragments += 1;
                return Err(err.into());
            }
        };

        let fragment_count = decoded.fragment_count();
        let fragment_index = decoded.fragment_index();
        if fragment_count == 0 || fragment_index >= fragment_count {
            self.stats.dropped_fragments += 1;
            return Err(TransportError::DatagramError(
                "invalid VideoFrame fragment index/count".to_owned(),
            ));
        }

        let frag_payload = decoded.payload().bytes();
        if frag_payload.is_empty() || frag_payload.len() > MAX_VIDEO_PAYLOAD {
            self.stats.dropped_fragments += 1;
            return Err(TransportError::DatagramError(
                "invalid VideoFrame fragment payload length".to_owned(),
            ));
        }

        let meta = VideoFrameMeta::from_frame(&decoded);
        let frag_count_usize = fragment_count as usize;
        let frag_idx_usize = fragment_index as usize;

        if self
            .last_delivered_frame_id
            .is_some_and(|last| meta.frame_id <= last)
        {
            self.stats.dropped_fragments += 1;
            return Ok(ReassemblyEvent::DroppedStale {
                frame_id: meta.frame_id,
                request_keyframe: None,
            });
        }

        let mut evicted_frame: Option<(u64, Option<u64>)> = None;

        if let Some(current) = self.in_flight.as_mut() {
            if meta.frame_id < current.frame_id {
                self.stats.dropped_fragments += 1;
                return Ok(ReassemblyEvent::DroppedStale {
                    frame_id: meta.frame_id,
                    request_keyframe: None,
                });
            } else if meta.frame_id > current.frame_id {
                let dropped_id = current.frame_id;
                self.in_flight = None;
                self.stats.dropped_frames += 1;
                if self.require_keyframe_after_loss {
                    self.awaiting_keyframe = true;
                }
                let req = self.maybe_request_keyframe(now);
                evicted_frame = Some((dropped_id, req));
            } else {
                // Same frame_id: enforce consistent frame metadata across all fragments (`T-06`).
                if current.slots.len() != frag_count_usize
                    || !current.meta.matches_fragment_header(&meta)
                {
                    self.in_flight = None;
                    self.stats.dropped_frames += 1;
                    self.stats.dropped_fragments += 1;
                    if self.require_keyframe_after_loss {
                        self.awaiting_keyframe = true;
                    }
                    let req = self.maybe_request_keyframe(now);
                    return Ok(ReassemblyEvent::DroppedStale {
                        frame_id: meta.frame_id,
                        request_keyframe: req,
                    });
                }
                if current.slots[frag_idx_usize].is_some() {
                    return Ok(ReassemblyEvent::Incomplete);
                }
                let new_total = current
                    .total_bytes
                    .checked_add(frag_payload.len())
                    .filter(|&total| total <= MAX_VIDEO_PAYLOAD);
                let Some(new_total) = new_total else {
                    self.in_flight = None;
                    self.stats.dropped_frames += 1;
                    self.stats.dropped_fragments += 1;
                    if self.require_keyframe_after_loss {
                        self.awaiting_keyframe = true;
                    }
                    return Err(TransportError::DatagramError(
                        "reassembled VideoFrame exceeds MAX_VIDEO_PAYLOAD".to_owned(),
                    ));
                };
                current.slots[frag_idx_usize] = Some(frag_payload.to_vec());
                current.received_count += 1;
                current.total_bytes = new_total;
            }
        }

        if self.in_flight.is_none() {
            let mut slots = vec![None; frag_count_usize];
            slots[frag_idx_usize] = Some(frag_payload.to_vec());
            self.in_flight = Some(InFlightFrame {
                frame_id: meta.frame_id,
                meta,
                slots,
                received_count: 1,
                total_bytes: frag_payload.len(),
                started_at: now,
            });
        }

        let is_complete = self
            .in_flight
            .as_ref()
            .is_some_and(|f| f.received_count == f.slots.len());
        if !is_complete {
            return if let Some((dropped_id, request_keyframe)) = evicted_frame {
                Ok(ReassemblyEvent::DroppedStale {
                    frame_id: dropped_id,
                    request_keyframe,
                })
            } else {
                Ok(ReassemblyEvent::Incomplete)
            };
        }

        let finished = self
            .in_flight
            .take()
            .expect("checked complete in-flight frame exists");
        let is_config = finished.meta.flags.contains(VideoFlags::CONFIG);
        if self.awaiting_keyframe && !finished.meta.is_keyframe && !is_config {
            self.stats.dropped_frames += 1;
            let request_keyframe = evicted_frame
                .and_then(|(_, req)| req)
                .or_else(|| self.maybe_request_keyframe(now));
            return Ok(ReassemblyEvent::DroppedStale {
                frame_id: finished.frame_id,
                request_keyframe,
            });
        }

        if finished.meta.is_keyframe {
            self.awaiting_keyframe = false;
        }

        let mut payload = Vec::with_capacity(finished.total_bytes);
        let was_single_fragment = finished.slots.len() == 1;
        for chunk in finished.slots.into_iter().flatten() {
            payload.extend_from_slice(&chunk);
        }

        let frame = if was_single_fragment {
            datagram.to_vec()
        } else {
            encode_video_frame(VideoFrameInput {
                frame_id: finished.meta.frame_id,
                timestamp_us: finished.meta.timestamp_us,
                is_keyframe: finished.meta.is_keyframe,
                codec_id: finished.meta.codec_id,
                flags: finished.meta.flags,
                width: finished.meta.width,
                height: finished.meta.height,
                fragment_index: 0,
                fragment_count: 1,
                payload: &payload,
            })?
        };

        self.last_delivered_frame_id = Some(finished.frame_id);
        self.stats.completed_frames += 1;
        Ok(ReassemblyEvent::FrameComplete {
            frame,
            meta: finished.meta,
            payload,
        })
    }

    fn maybe_request_keyframe(&mut self, now: Instant) -> Option<u64> {
        let cooldown_elapsed = match self.last_keyframe_request {
            None => true,
            Some(prev) => now.saturating_duration_since(prev) >= self.keyframe_request_cooldown,
        };
        if cooldown_elapsed {
            self.last_keyframe_request = Some(now);
            self.stats.keyframe_requests_emitted += 1;
            Some(self.last_delivered_frame_id.unwrap_or(0))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_meta(frame_id: u64, is_keyframe: bool, flags: VideoFlags) -> VideoFrameMeta {
        VideoFrameMeta {
            frame_id,
            timestamp_us: frame_id * 16_666,
            is_keyframe,
            codec_id: CodecId::H264,
            flags,
            width: 1920,
            height: 1080,
        }
    }

    fn pattern_payload(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| seed.wrapping_add(i as u8)).collect()
    }

    #[test]
    fn single_datagram_frame_round_trips_without_stream_header() {
        let meta = sample_meta(0, true, VideoFlags::empty());
        let payload = pattern_payload(128, 7);
        let dgrams = fragment_video_frame(meta, &payload, DEFAULT_MIN_DATAGRAM_BYTES)
            .expect("fragment single frame");
        assert_eq!(dgrams.len(), 1);
        assert!(dgrams[0].len() <= DEFAULT_MIN_DATAGRAM_BYTES);
        assert_eq!(&dgrams[0][4..8], b"MVID");

        let mut reassembler = VideoReassembler::with_defaults();
        match reassembler
            .push_datagram(&dgrams[0], Instant::now())
            .expect("reassemble single")
        {
            ReassemblyEvent::FrameComplete {
                frame,
                meta: out_meta,
                payload: out_payload,
            } => {
                assert_eq!(out_meta, meta);
                assert_eq!(out_payload, payload);
                let decoded = decode_video_frame(&frame).expect("decoded unfragmented frame");
                assert_eq!(decoded.fragment_count(), 1);
                assert_eq!(decoded.fragment_index(), 0);
                assert_eq!(decoded.payload().bytes(), payload.as_slice());
            }
            other => panic!("expected FrameComplete, got {other:?}"),
        }
        assert_eq!(reassembler.stats().completed_frames, 1);
    }

    #[test]
    fn multi_fragment_out_of_order_and_duplicate_fragments_reassemble_cleanly() {
        let meta = sample_meta(10, true, VideoFlags::empty());
        let payload = pattern_payload(950, 3);
        let dgrams = fragment_video_frame(meta, &payload, 512).expect("fragment into 3 datagrams");
        assert_eq!(dgrams.len(), 3);
        for d in &dgrams {
            assert!(d.len() <= 512);
        }

        let now = Instant::now();
        let mut reassembler = VideoReassembler::with_defaults();
        assert_eq!(
            reassembler.push_datagram(&dgrams[2], now).expect("frag 2"),
            ReassemblyEvent::Incomplete
        );
        // Duplicate fragment 2 must not double-count received_count.
        assert_eq!(
            reassembler.push_datagram(&dgrams[2], now).expect("dup frag 2"),
            ReassemblyEvent::Incomplete
        );
        assert_eq!(
            reassembler.push_datagram(&dgrams[0], now).expect("frag 0"),
            ReassemblyEvent::Incomplete
        );
        match reassembler.push_datagram(&dgrams[1], now).expect("frag 1") {
            ReassemblyEvent::FrameComplete {
                frame,
                meta: out_meta,
                payload: out_payload,
            } => {
                assert_eq!(out_meta, meta);
                assert_eq!(out_payload, payload);
                let decoded = decode_video_frame(&frame).expect("re-encoded single frame");
                assert_eq!(decoded.fragment_count(), 1);
                assert_eq!(decoded.fragment_index(), 0);
                assert_eq!(decoded.payload().bytes(), payload.as_slice());
            }
            other => panic!("expected FrameComplete, got {other:?}"),
        }
        // Late fragment for already-delivered frame 10 is silently dropped as stale.
        assert_eq!(
            reassembler.push_datagram(&dgrams[0], now).expect("late frag"),
            ReassemblyEvent::DroppedStale {
                frame_id: 10,
                request_keyframe: None
            }
        );
        assert_eq!(reassembler.stats().dropped_fragments, 1);
    }

    #[test]
    fn loss_triggers_stale_drop_keyframe_recovery_cooldown_and_config_passthrough() {
        let t0 = Instant::now();
        let mut reassembler = VideoReassembler::with_defaults();

        let f1 = fragment_video_frame(sample_meta(1, true, VideoFlags::empty()), &pattern_payload(64, 1), 512)
            .expect("f1");
        assert!(matches!(
            reassembler.push_datagram(&f1[0], t0).expect("deliver f1"),
            ReassemblyEvent::FrameComplete { .. }
        ));

        // Frame 2 loses fragment 1; only fragment 0 arrives.
        let f2 = fragment_video_frame(sample_meta(2, false, VideoFlags::empty()), &pattern_payload(600, 2), 512)
            .expect("f2");
        assert_eq!(f2.len(), 2);
        assert_eq!(
            reassembler.push_datagram(&f2[0], t0).expect("f2[0]"),
            ReassemblyEvent::Incomplete
        );

        // Frame 3 arrives (fragment 0 of 2): evicts incomplete frame 2, enters awaiting_keyframe,
        // and emits KeyframeRequest(1).
        let f3 = fragment_video_frame(sample_meta(3, false, VideoFlags::empty()), &pattern_payload(600, 3), 512)
            .expect("f3");
        assert_eq!(
            reassembler
                .push_datagram(&f3[0], t0 + Duration::from_millis(10))
                .expect("f3[0]"),
            ReassemblyEvent::DroppedStale {
                frame_id: 2,
                request_keyframe: Some(1)
            }
        );
        assert!(reassembler.stats().awaiting_keyframe);

        // Completing non-keyframe 3 within 100 ms cooldown drops it without emitting another IDR request.
        assert_eq!(
            reassembler
                .push_datagram(&f3[1], t0 + Duration::from_millis(50))
                .expect("f3[1]"),
            ReassemblyEvent::DroppedStale {
                frame_id: 3,
                request_keyframe: None
            }
        );

        // CONFIG packet (SPS/PPS) passes through even while awaiting_keyframe.
        let cfg = fragment_video_frame(sample_meta(4, false, VideoFlags::CONFIG), &pattern_payload(32, 4), 512)
            .expect("cfg");
        assert!(matches!(
            reassembler
                .push_datagram(&cfg[0], t0 + Duration::from_millis(60))
                .expect("cfg passthrough"),
            ReassemblyEvent::FrameComplete { .. }
        ));
        assert!(reassembler.stats().awaiting_keyframe);

        // Non-keyframe after cooldown elapsed (> 100 ms after t0+10ms) emits a new IDR request referencing 4.
        let f5 = fragment_video_frame(sample_meta(5, false, VideoFlags::empty()), &pattern_payload(64, 5), 512)
            .expect("f5");
        assert_eq!(
            reassembler
                .push_datagram(&f5[0], t0 + Duration::from_millis(120))
                .expect("f5 dropped with new req"),
            ReassemblyEvent::DroppedStale {
                frame_id: 5,
                request_keyframe: Some(4)
            }
        );

        // Keyframe 6 clears awaiting_keyframe and resumes delivery.
        let f6 = fragment_video_frame(sample_meta(6, true, VideoFlags::empty()), &pattern_payload(64, 6), 512)
            .expect("f6");
        assert!(matches!(
            reassembler
                .push_datagram(&f6[0], t0 + Duration::from_millis(130))
                .expect("f6 delivered"),
            ReassemblyEvent::FrameComplete { .. }
        ));
        let stats = reassembler.stats();
        assert!(!stats.awaiting_keyframe);
        assert_eq!(stats.completed_frames, 3);
        assert_eq!(stats.dropped_frames, 3);
        assert_eq!(stats.keyframe_requests_emitted, 2);
    }

    #[test]
    fn rejects_malformed_fragment_bounds_mismatched_metadata_and_small_mtu() {
        assert!(matches!(
            max_fragment_payload_len(120),
            Err(TransportError::DatagramError(_))
        ));
        assert!(matches!(
            fragment_video_frame(sample_meta(1, true, VideoFlags::empty()), &[], 512),
            Err(TransportError::DatagramError(_))
        ));
        assert!(matches!(
            fragment_video_frame(
                sample_meta(1, true, VideoFlags::empty()),
                &vec![0u8; MAX_VIDEO_PAYLOAD + 1],
                512
            ),
            Err(TransportError::DatagramError(_))
        ));

        let mut reassembler = VideoReassembler::with_defaults();
        let now = Instant::now();
        assert!(reassembler.push_datagram(b"BAD!", now).is_err());

        // fragment_count == 0 must be rejected.
        let zero_count = encode_video_frame(VideoFrameInput {
            frame_id: 1,
            timestamp_us: 1,
            is_keyframe: true,
            codec_id: CodecId::H264,
            flags: VideoFlags::empty(),
            width: 1280,
            height: 720,
            fragment_index: 0,
            fragment_count: 0,
            payload: &[1, 2, 3, 4],
        })
        .expect("encode zero_count");
        assert!(matches!(
            reassembler.push_datagram(&zero_count, now),
            Err(TransportError::DatagramError(_))
        ));

        // fragment_index >= fragment_count must be rejected.
        let oob_idx = encode_video_frame(VideoFrameInput {
            frame_id: 1,
            timestamp_us: 1,
            is_keyframe: true,
            codec_id: CodecId::H264,
            flags: VideoFlags::empty(),
            width: 1280,
            height: 720,
            fragment_index: 2,
            fragment_count: 2,
            payload: &[1, 2, 3, 4],
        })
        .expect("encode oob_idx");
        assert!(matches!(
            reassembler.push_datagram(&oob_idx, now),
            Err(TransportError::DatagramError(_))
        ));

        // Mismatched dimensions across fragments of the same frame_id drop the frame cleanly.
        let good_f0 = encode_video_frame(VideoFrameInput {
            frame_id: 2,
            timestamp_us: 2,
            is_keyframe: true,
            codec_id: CodecId::H264,
            flags: VideoFlags::empty(),
            width: 1920,
            height: 1080,
            fragment_index: 0,
            fragment_count: 2,
            payload: &[1, 2, 3, 4],
        })
        .expect("good_f0");
        let bad_f1 = encode_video_frame(VideoFrameInput {
            frame_id: 2,
            timestamp_us: 2,
            is_keyframe: true,
            codec_id: CodecId::H264,
            flags: VideoFlags::empty(),
            width: 1280,
            height: 720,
            fragment_index: 1,
            fragment_count: 2,
            payload: &[5, 6, 7, 8],
        })
        .expect("bad_f1");
        assert_eq!(
            reassembler.push_datagram(&good_f0, now).expect("good_f0"),
            ReassemblyEvent::Incomplete
        );
        assert_eq!(
            reassembler.push_datagram(&bad_f1, now).expect("bad_f1"),
            ReassemblyEvent::DroppedStale {
                frame_id: 2,
                request_keyframe: Some(0)
            }
        );
        assert!(reassembler.stats().awaiting_keyframe);
    }

    #[test]
    fn flush_expired_drops_abandoned_in_flight_frame() {
        let t0 = Instant::now();
        let mut reassembler = VideoReassembler::with_defaults();
        let f1 = fragment_video_frame(sample_meta(1, true, VideoFlags::empty()), &pattern_payload(600, 9), 512)
            .expect("f1");
        assert_eq!(
            reassembler.push_datagram(&f1[0], t0).expect("f1[0]"),
            ReassemblyEvent::Incomplete
        );
        assert_eq!(
            reassembler.flush_expired(t0 + Duration::from_millis(149)),
            None
        );
        assert_eq!(
            reassembler.flush_expired(t0 + Duration::from_millis(150)),
            Some(0)
        );
        assert!(reassembler.stats().awaiting_keyframe);
        assert_eq!(reassembler.stats().dropped_frames, 1);
    }
}
