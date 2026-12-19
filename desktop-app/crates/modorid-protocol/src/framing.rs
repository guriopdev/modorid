use std::io::{self, Read};

use thiserror::Error;

/// Fixed byte length of the cross-language stream frame envelope header.
pub const HEADER_LEN: usize = 5;

/// Hard maximum payload size for `Channel::Video` (4 MiB).
pub const MAX_VIDEO_PAYLOAD: usize = 4 * 1024 * 1024;

/// Hard maximum payload size for `Channel::Input` (strictly `< 64` bytes per NFR-01 / T-06).
pub const MAX_INPUT_PAYLOAD: usize = 63;

/// Hard maximum payload size for `Channel::Control` (4 KiB).
pub const MAX_CONTROL_PAYLOAD: usize = 4 * 1024;

/// Canonical wire protocol version exchanged in `Handshake.protocol_version`.
pub const PROTOCOL_VERSION: u16 = 1;

/// Multiplexed stream channel identifier in byte 0 of the frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Channel {
    Video = 0x01,
    Input = 0x02,
    Control = 0x03,
}

impl Channel {
    /// Returns the raw 1-byte wire identifier for this channel.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the hard maximum allowed unprefixed FlatBuffers payload length for this channel.
    pub const fn max_payload_len(self) -> usize {
        match self {
            Channel::Video => MAX_VIDEO_PAYLOAD,
            Channel::Input => MAX_INPUT_PAYLOAD,
            Channel::Control => MAX_CONTROL_PAYLOAD,
        }
    }
}

impl TryFrom<u8> for Channel {
    type Error = FramingError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Channel::Video),
            0x02 => Ok(Channel::Input),
            0x03 => Ok(Channel::Control),
            other => Err(FramingError::UnknownChannel(other)),
        }
    }
}

/// Errors returned while encoding, decoding, or reading 5-byte stream frames.
#[derive(Debug, Error)]
pub enum FramingError {
    #[error("unknown channel id: 0x{0:02x}")]
    UnknownChannel(u8),
    #[error("empty frame payload is not allowed")]
    EmptyPayload,
    #[error("payload length {len} exceeds maximum {max} for channel {channel:?}")]
    PayloadTooLarge {
        channel: Channel,
        len: usize,
        max: usize,
    },
    #[error("truncated frame header")]
    TruncatedHeader,
    #[error("frame payload length mismatch (truncated stream)")]
    LengthMismatch,
    #[error("stream I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Decoded 5-byte envelope header: `[1B channel_id][4B BE payload_len]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub channel: Channel,
    pub payload_len: u32,
}

impl FrameHeader {
    /// Constructs a validated frame header, rejecting empty and oversized payloads.
    pub fn new(channel: Channel, payload_len: usize) -> Result<Self, FramingError> {
        let max = channel.max_payload_len();
        if payload_len == 0 {
            return Err(FramingError::EmptyPayload);
        }
        if payload_len > max {
            return Err(FramingError::PayloadTooLarge {
                channel,
                len: payload_len,
                max,
            });
        }
        let len_u32 = u32::try_from(payload_len).map_err(|_| FramingError::PayloadTooLarge {
            channel,
            len: payload_len,
            max,
        })?;
        Ok(Self {
            channel,
            payload_len: len_u32,
        })
    }

    /// Serializes this header to `[channel_id, len_be[0], len_be[1], len_be[2], len_be[3]]`.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let len_bytes = self.payload_len.to_be_bytes();
        [
            self.channel.as_u8(),
            len_bytes[0],
            len_bytes[1],
            len_bytes[2],
            len_bytes[3],
        ]
    }

    /// Decodes and bounds-checks a 5-byte envelope header prior to payload allocation.
    pub fn decode(header: [u8; HEADER_LEN]) -> Result<Self, FramingError> {
        let channel = Channel::try_from(header[0])?;
        let raw_len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
        let len = usize::try_from(raw_len).map_err(|_| FramingError::PayloadTooLarge {
            channel,
            len: usize::MAX,
            max: channel.max_payload_len(),
        })?;
        Self::new(channel, len)
    }
}

/// Validates and wraps an unprefixed FlatBuffers payload inside the 5-byte stream frame envelope.
pub fn encode_frame(channel: Channel, payload: &[u8]) -> Result<Vec<u8>, FramingError> {
    let header = FrameHeader::new(channel, payload.len())?;
    let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
    frame.extend_from_slice(&header.encode());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Synchronously reads and validates one framed message.
///
/// Header channel and size bounds are validated strictly **before** allocating the payload buffer.
pub fn read_frame_sync<R: Read>(reader: &mut R) -> Result<(Channel, Vec<u8>), FramingError> {
    let mut header_bytes = [0u8; HEADER_LEN];
    reader.read_exact(&mut header_bytes).map_err(|err| {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            FramingError::TruncatedHeader
        } else {
            FramingError::Io(err)
        }
    })?;

    let header = FrameHeader::decode(header_bytes)?;
    let payload_len = header.payload_len as usize;
    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload).map_err(|err| {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            FramingError::LengthMismatch
        } else {
            FramingError::Io(err)
        }
    })?;

    Ok((header.channel, payload))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn header_round_trip_and_big_endian_encoding() {
        let cases = [
            (Channel::Video, 0x0001_0203usize, [0x01, 0x00, 0x01, 0x02, 0x03]),
            (Channel::Input, 48usize, [0x02, 0x00, 0x00, 0x00, 48]),
            (Channel::Control, MAX_CONTROL_PAYLOAD, [0x03, 0x00, 0x00, 0x10, 0x00]),
        ];
        for (channel, len, expected_bytes) in cases {
            let header = FrameHeader::new(channel, len).expect("valid header");
            let encoded = header.encode();
            assert_eq!(encoded, expected_bytes);
            let decoded = FrameHeader::decode(encoded).expect("decode header");
            assert_eq!(decoded, header);
        }
    }

    #[test]
    fn rejects_unknown_channel_ids() {
        for bad in [0x00u8, 0x04, 0x7F, 0xFF] {
            let err = FrameHeader::decode([bad, 0, 0, 0, 16]).expect_err("unknown channel");
            assert!(matches!(err, FramingError::UnknownChannel(v) if v == bad));
        }
    }

    #[test]
    fn rejects_empty_payloads() {
        for channel in [Channel::Video, Channel::Input, Channel::Control] {
            let raw = [channel.as_u8(), 0, 0, 0, 0];
            assert!(matches!(
                FrameHeader::decode(raw),
                Err(FramingError::EmptyPayload)
            ));
            assert!(matches!(
                encode_frame(channel, &[]),
                Err(FramingError::EmptyPayload)
            ));
        }
    }

    #[test]
    fn rejects_oversized_and_accepts_boundary_lengths() {
        assert!(FrameHeader::new(Channel::Input, MAX_INPUT_PAYLOAD).is_ok());
        assert!(matches!(
            FrameHeader::new(Channel::Input, 64),
            Err(FramingError::PayloadTooLarge {
                channel: Channel::Input,
                len: 64,
                max: 63
            })
        ));

        assert!(FrameHeader::new(Channel::Control, MAX_CONTROL_PAYLOAD).is_ok());
        assert!(matches!(
            FrameHeader::new(Channel::Control, 4_097),
            Err(FramingError::PayloadTooLarge {
                channel: Channel::Control,
                len: 4_097,
                max: 4_096
            })
        ));

        assert!(FrameHeader::new(Channel::Video, MAX_VIDEO_PAYLOAD).is_ok());
        assert!(matches!(
            FrameHeader::new(Channel::Video, 4_194_305),
            Err(FramingError::PayloadTooLarge {
                channel: Channel::Video,
                len: 4_194_305,
                max: 4_194_304
            })
        ));

        // Ensure u32::MAX is rejected in decode before any allocation attempt.
        let huge = [Channel::Video.as_u8(), 0xFF, 0xFF, 0xFF, 0xFF];
        assert!(matches!(
            FrameHeader::decode(huge),
            Err(FramingError::PayloadTooLarge {
                channel: Channel::Video,
                ..
            })
        ));
    }

    #[test]
    fn read_frame_sync_handles_valid_and_truncated_streams() {
        let payload = b"0123456789abcdef";
        let frame = encode_frame(Channel::Control, payload).expect("encode frame");
        let mut cursor = Cursor::new(frame);
        let (channel, decoded) = read_frame_sync(&mut cursor).expect("read frame");
        assert_eq!(channel, Channel::Control);
        assert_eq!(decoded, payload);

        let mut empty_cursor = Cursor::new(&[][..]);
        assert!(matches!(
            read_frame_sync(&mut empty_cursor),
            Err(FramingError::TruncatedHeader)
        ));

        let mut short_header = Cursor::new(&[0x02u8, 0x00, 0x00][..]);
        assert!(matches!(
            read_frame_sync(&mut short_header),
            Err(FramingError::TruncatedHeader)
        ));

        let mut short_payload = Cursor::new(&[0x02u8, 0x00, 0x00, 0x00, 0x10, 0xAA, 0xBB][..]);
        assert!(matches!(
            read_frame_sync(&mut short_payload),
            Err(FramingError::LengthMismatch)
        ));

        // Oversized header must error immediately without allocating or reading body bytes.
        let mut huge_header = Cursor::new(&[0x02u8, 0x00, 0x00, 0x00, 64][..]);
        assert!(matches!(
            read_frame_sync(&mut huge_header),
            Err(FramingError::PayloadTooLarge {
                channel: Channel::Input,
                len: 64,
                max: 63
            })
        ));
    }
}
