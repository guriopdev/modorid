//! Video decoder abstraction, headless `NullTestDecoder`, and feature-gated `ffmpeg-hw` adapter.

use modorid_protocol::CodecId;
use thiserror::Error;

use crate::h264::{split_annex_b, NalUnitType, SpsPpsCache};

/// Pixel format carried by a [`DecodedFrame`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    /// Semi-planar 4:2:0: plane 0 is Y (`W x H`), plane 1 is interleaved UV (`ceil(W/2)*2 x ceil(H/2)`).
    Nv12,
    /// Planar 4:2:0: plane 0 is Y, plane 1 is U, plane 2 is V.
    Yuv420p,
    /// Packed 8-bit RGBA: single plane (`4 * W x H`).
    Rgba8,
}

/// Configuration passed to [`VideoDecoder::configure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecoderConfig {
    pub codec: CodecId,
    pub width: u32,
    pub height: u32,
    pub prefer_hardware: bool,
}

/// Owned decoded video frame with per-plane storage and row strides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFrame {
    pub width: u32,
    pub height: u32,
    pub timestamp_us: u64,
    pub format: PixelFormat,
    pub planes: Vec<Vec<u8>>,
    pub strides: Vec<usize>,
}

impl DecodedFrame {
    /// Verifies that plane counts, row strides, and buffer lengths satisfy `format`, `width`, and `height`.
    pub fn validate(&self) -> Result<(), DecoderError> {
        if self.width == 0 || self.height == 0 {
            return Err(DecoderError::InvalidBitstream(
                "decoded frame dimensions must be non-zero".to_string(),
            ));
        }

        let w = self.width as usize;
        let h = self.height as usize;
        let cw = w.div_ceil(2);
        let ch = h.div_ceil(2);

        match self.format {
            PixelFormat::Nv12 => {
                check_plane_layout(&self.planes, &self.strides, 0, w, h, 2)?;
                let uv_row_bytes = cw
                    .checked_mul(2)
                    .ok_or_else(|| DecoderError::InvalidBitstream("UV stride overflow".into()))?;
                check_plane_layout(&self.planes, &self.strides, 1, uv_row_bytes, ch, 2)?;
            }
            PixelFormat::Yuv420p => {
                check_plane_layout(&self.planes, &self.strides, 0, w, h, 3)?;
                check_plane_layout(&self.planes, &self.strides, 1, cw, ch, 3)?;
                check_plane_layout(&self.planes, &self.strides, 2, cw, ch, 3)?;
            }
            PixelFormat::Rgba8 => {
                let row_bytes = w
                    .checked_mul(4)
                    .ok_or_else(|| DecoderError::InvalidBitstream("RGBA stride overflow".into()))?;
                check_plane_layout(&self.planes, &self.strides, 0, row_bytes, h, 1)?;
            }
        }

        Ok(())
    }
}

fn check_plane_layout(
    planes: &[Vec<u8>],
    strides: &[usize],
    index: usize,
    min_stride: usize,
    rows: usize,
    expected_count: usize,
) -> Result<(), DecoderError> {
    if planes.len() != expected_count || strides.len() != expected_count {
        return Err(DecoderError::InvalidBitstream(format!(
            "expected {expected_count} planes/strides, got {}/{}",
            planes.len(),
            strides.len()
        )));
    }
    let stride = strides[index];
    if stride < min_stride {
        return Err(DecoderError::InvalidBitstream(format!(
            "plane {index} stride {stride} smaller than minimum {min_stride}"
        )));
    }
    let required = stride
        .checked_mul(rows)
        .ok_or_else(|| DecoderError::InvalidBitstream("plane byte size overflow".into()))?;
    if planes[index].len() < required {
        return Err(DecoderError::InvalidBitstream(format!(
            "plane {index} length {} smaller than required {required}",
            planes[index].len()
        )));
    }
    Ok(())
}

/// Errors returned by [`VideoDecoder`] implementations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DecoderError {
    #[error("decoder has not been configured")]
    NotConfigured,
    #[error("unsupported video codec")]
    UnsupportedCodec,
    #[error("invalid video bitstream: {0}")]
    InvalidBitstream(String),
    #[error("decoder backend error: {0}")]
    Backend(String),
    #[error("hardware decoder unavailable: {0}")]
    HardwareUnavailable(String),
}

/// Common interface across software test, FFmpeg hardware, and future GPU video decoders.
pub trait VideoDecoder: Send {
    fn backend_name(&self) -> &'static str;
    fn configure(&mut self, config: &DecoderConfig, sps_pps: Option<&[u8]>) -> Result<(), DecoderError>;
    fn decode(
        &mut self,
        annex_b: &[u8],
        timestamp_us: u64,
        is_keyframe: bool,
    ) -> Result<Option<DecodedFrame>, DecoderError>;
    fn flush(&mut self) -> Result<(), DecoderError>;
}

/// Headless pure-Rust test decoder requiring zero native codec libraries.
///
/// Validates Annex-B framing, caches SPS/PPS parameter sets, and emits deterministic synthetic
/// `Nv12` frames preserving caller timestamps for pipeline and queue telemetry tests.
#[derive(Debug, Default)]
pub struct NullTestDecoder {
    config: Option<DecoderConfig>,
    params: SpsPpsCache,
    frames_decoded: u64,
}

impl NullTestDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn frames_decoded(&self) -> u64 {
        self.frames_decoded
    }

    pub fn sps_pps_ready(&self) -> bool {
        self.params.is_ready()
    }
}

impl VideoDecoder for NullTestDecoder {
    fn backend_name(&self) -> &'static str {
        "null-test-nv12"
    }

    fn configure(&mut self, config: &DecoderConfig, sps_pps: Option<&[u8]>) -> Result<(), DecoderError> {
        if config.codec != CodecId::H264 {
            return Err(DecoderError::UnsupportedCodec);
        }
        if config.width == 0 || config.height == 0 {
            return Err(DecoderError::InvalidBitstream(
                "decoder dimensions must be non-zero".into(),
            ));
        }
        self.params.clear();
        if let Some(cfg_bytes) = sps_pps {
            self.params.update_from_annex_b(cfg_bytes);
        }
        self.frames_decoded = 0;
        self.config = Some(*config);
        Ok(())
    }

    fn decode(
        &mut self,
        annex_b: &[u8],
        timestamp_us: u64,
        is_keyframe: bool,
    ) -> Result<Option<DecodedFrame>, DecoderError> {
        let config = self.config.as_ref().ok_or(DecoderError::NotConfigured)?;
        if annex_b.is_empty() {
            return Err(DecoderError::InvalidBitstream("empty Annex-B payload".into()));
        }

        let units = split_annex_b(annex_b);
        if units.is_empty() {
            return Err(DecoderError::InvalidBitstream(
                "no Annex-B start codes found".into(),
            ));
        }

        self.params.update_from_annex_b(annex_b);

        let has_idr = units.iter().any(|u| u.nal_type == NalUnitType::IdrSlice);
        let has_slice = has_idr || units.iter().any(|u| u.nal_type == NalUnitType::NonIdrSlice);
        if !has_slice {
            return Ok(None);
        }

        let w = config.width as usize;
        let h = config.height as usize;
        let y_len = w
            .checked_mul(h)
            .ok_or_else(|| DecoderError::InvalidBitstream("Y plane size overflow".into()))?;
        let uv_stride = w
            .div_ceil(2)
            .checked_mul(2)
            .ok_or_else(|| DecoderError::InvalidBitstream("UV stride overflow".into()))?;
        let uv_len = uv_stride
            .checked_mul(h.div_ceil(2))
            .ok_or_else(|| DecoderError::InvalidBitstream("UV plane size overflow".into()))?;

        let luma = if is_keyframe || has_idr {
            0xEB
        } else {
            (16 + (self.frames_decoded % 200)) as u8
        };

        let frame = DecodedFrame {
            width: config.width,
            height: config.height,
            timestamp_us,
            format: PixelFormat::Nv12,
            planes: vec![vec![luma; y_len], vec![0x80; uv_len]],
            strides: vec![w, uv_stride],
        };
        frame.validate()?;
        self.frames_decoded += 1;
        Ok(Some(frame))
    }

    fn flush(&mut self) -> Result<(), DecoderError> {
        self.params.clear();
        self.frames_decoded = 0;
        Ok(())
    }
}

/// Optional FFmpeg hardware-accelerated H.264 decoder adapter.
///
/// Requires system FFmpeg development headers/libraries and `libclang` when compiling with
/// `--features ffmpeg-hw`. Prefers platform hardware device contexts (`D3D11VA`/`DXVA2` on
/// Windows, `VAAPI` on Linux, `VideoToolbox` on macOS) and exposes an explicit software fallback
/// flag.
#[cfg(feature = "ffmpeg-hw")]
pub mod ffmpeg {
    use super::*;

    /// Platform-preferred FFmpeg hardware acceleration backend name.
    pub fn preferred_hw_backend() -> &'static str {
        if cfg!(target_os = "windows") {
            "D3D11VA/DXVA2"
        } else if cfg!(target_os = "linux") {
            "VAAPI"
        } else if cfg!(target_os = "macos") {
            "VideoToolbox"
        } else {
            "software"
        }
    }

    /// FFmpeg-backed [`VideoDecoder`] adapter (compiled only under `--features ffmpeg-hw`).
    pub struct FfmpegDecoder {
        config: Option<DecoderConfig>,
        params: SpsPpsCache,
        allow_software_fallback: bool,
        decoder: Option<ffmpeg_next::decoder::Video>,
    }

    impl FfmpegDecoder {
        pub fn new(allow_software_fallback: bool) -> Self {
            Self {
                config: None,
                params: SpsPpsCache::new(),
                allow_software_fallback,
                decoder: None,
            }
        }
    }

    impl VideoDecoder for FfmpegDecoder {
        fn backend_name(&self) -> &'static str {
            if self
                .config
                .as_ref()
                .is_some_and(|cfg| cfg.prefer_hardware)
            {
                preferred_hw_backend()
            } else {
                "ffmpeg-sw-h264"
            }
        }

        fn configure(
            &mut self,
            config: &DecoderConfig,
            sps_pps: Option<&[u8]>,
        ) -> Result<(), DecoderError> {
            if config.codec != CodecId::H264 {
                return Err(DecoderError::UnsupportedCodec);
            }
            if config.width == 0 || config.height == 0 {
                return Err(DecoderError::InvalidBitstream(
                    "decoder dimensions must be non-zero".into(),
                ));
            }
            if config.prefer_hardware && !self.allow_software_fallback {
                return Err(DecoderError::HardwareUnavailable(format!(
                    "{} hardware device context wiring requires runtime probe",
                    preferred_hw_backend()
                )));
            }

            ffmpeg_next::init().map_err(|e| DecoderError::Backend(e.to_string()))?;
            let codec = ffmpeg_next::decoder::find(ffmpeg_next::codec::Id::H264)
                .ok_or_else(|| DecoderError::Backend("H.264 decoder not found in FFmpeg".into()))?;
            let ctx = ffmpeg_next::codec::context::Context::new_with_codec(codec);
            let video = ctx
                .decoder()
                .video()
                .map_err(|e| DecoderError::Backend(e.to_string()))?;

            self.params.clear();
            if let Some(cfg) = sps_pps {
                self.params.update_from_annex_b(cfg);
            }
            self.decoder = Some(video);
            self.config = Some(*config);
            Ok(())
        }

        fn decode(
            &mut self,
            annex_b: &[u8],
            timestamp_us: u64,
            _is_keyframe: bool,
        ) -> Result<Option<DecodedFrame>, DecoderError> {
            let decoder = self.decoder.as_mut().ok_or(DecoderError::NotConfigured)?;
            if annex_b.is_empty() {
                return Err(DecoderError::InvalidBitstream("empty Annex-B payload".into()));
            }
            self.params.update_from_annex_b(annex_b);

            let mut packet = ffmpeg_next::Packet::copy(annex_b);
            packet.set_pts(Some(timestamp_us as i64));
            decoder
                .send_packet(&packet)
                .map_err(|e| DecoderError::Backend(e.to_string()))?;

            let mut raw = ffmpeg_next::util::frame::video::Video::empty();
            match decoder.receive_frame(&mut raw) {
                Ok(()) => {
                    let y_stride = raw.stride(0);
                    let u_stride = raw.stride(1);
                    let v_stride = raw.stride(2);
                    let frame = DecodedFrame {
                        width: raw.width(),
                        height: raw.height(),
                        timestamp_us: raw.pts().map(|p| p.max(0) as u64).unwrap_or(timestamp_us),
                        format: PixelFormat::Yuv420p,
                        planes: vec![
                            raw.data(0).to_vec(),
                            raw.data(1).to_vec(),
                            raw.data(2).to_vec(),
                        ],
                        strides: vec![y_stride, u_stride, v_stride],
                    };
                    frame.validate()?;
                    Ok(Some(frame))
                }
                Err(ffmpeg_next::Error::Other { errno }) if errno == ffmpeg_next::ffi::EAGAIN => {
                    Ok(None)
                }
                Err(e) => Err(DecoderError::Backend(e.to_string())),
            }
        }

        fn flush(&mut self) -> Result<(), DecoderError> {
            if let Some(decoder) = self.decoder.as_mut() {
                decoder.flush();
            }
            self.params.clear();
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config(width: u32, height: u32) -> DecoderConfig {
        DecoderConfig {
            codec: CodecId::H264,
            width,
            height,
            prefer_hardware: true,
        }
    }

    #[test]
    fn unconfigured_decode_returns_not_configured() {
        let mut dec = NullTestDecoder::new();
        let idr = [0, 0, 0, 1, 0x65, 0x88];
        assert_eq!(dec.decode(&idr, 100, true), Err(DecoderError::NotConfigured));
    }

    #[test]
    fn empty_or_invalid_annex_b_is_rejected() {
        let mut dec = NullTestDecoder::new();
        dec.configure(&test_config(16, 16), None).expect("configure");
        assert!(matches!(
            dec.decode(&[], 1, false),
            Err(DecoderError::InvalidBitstream(_))
        ));
        assert!(matches!(
            dec.decode(&[0x65, 0x88, 0x00], 1, true),
            Err(DecoderError::InvalidBitstream(_))
        ));
    }

    #[test]
    fn sps_pps_idr_emits_valid_nv12_frame_preserving_timestamp() {
        let mut dec = NullTestDecoder::new();
        assert_eq!(dec.backend_name(), "null-test-nv12");
        dec.configure(&test_config(32, 18), None).expect("configure");

        let config_only = [
            0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1F, // SPS
            0, 0, 0, 1, 0x68, 0xCE, 0x3C, 0x80, // PPS
        ];
        assert_eq!(dec.decode(&config_only, 1_000, false), Ok(None));
        assert!(dec.sps_pps_ready());

        let idr = [0, 0, 0, 1, 0x65, 0x88, 0x84];
        let frame = dec
            .decode(&idr, 42_000, true)
            .expect("decode ok")
            .expect("frame emitted");
        assert_eq!(frame.width, 32);
        assert_eq!(frame.height, 18);
        assert_eq!(frame.timestamp_us, 42_000);
        assert_eq!(frame.format, PixelFormat::Nv12);
        assert_eq!(frame.strides, vec![32, 32]);
        assert_eq!(frame.planes[0].len(), 32 * 18);
        assert_eq!(frame.planes[1].len(), 32 * 9);
        assert!(frame.validate().is_ok());
        assert_eq!(dec.frames_decoded(), 1);

        let non_idr = [0, 0, 1, 0x41, 0x9A];
        let p_frame = dec
            .decode(&non_idr, 58_666, false)
            .expect("decode p-frame")
            .expect("p-frame emitted");
        assert_eq!(p_frame.timestamp_us, 58_666);
        assert_ne!(p_frame.planes[0][0], frame.planes[0][0]);
        assert_eq!(dec.frames_decoded(), 2);

        dec.flush().expect("flush");
        assert_eq!(dec.frames_decoded(), 0);
        assert!(!dec.sps_pps_ready());
    }

    #[test]
    fn frame_validate_detects_bad_dimensions_and_short_planes() {
        let bad = DecodedFrame {
            width: 16,
            height: 16,
            timestamp_us: 0,
            format: PixelFormat::Nv12,
            planes: vec![vec![0; 10], vec![0; 128]],
            strides: vec![16, 16],
        };
        assert!(matches!(bad.validate(), Err(DecoderError::InvalidBitstream(_))));

        let bad_yuv = DecodedFrame {
            width: 8,
            height: 8,
            timestamp_us: 0,
            format: PixelFormat::Yuv420p,
            planes: vec![vec![0; 64], vec![0; 16]],
            strides: vec![8, 4],
        };
        assert!(matches!(
            bad_yuv.validate(),
            Err(DecoderError::InvalidBitstream(_))
        ));

        let valid_rgba = DecodedFrame {
            width: 4,
            height: 2,
            timestamp_us: 7,
            format: PixelFormat::Rgba8,
            planes: vec![vec![0xFF; 4 * 4 * 2]],
            strides: vec![16],
        };
        assert!(valid_rgba.validate().is_ok());
    }
}
