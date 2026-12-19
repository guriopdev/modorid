pub mod framing;
pub mod generated;

use flatbuffers::{FlatBufferBuilder, VerifierOptions};
use thiserror::Error;

pub use framing::{
    Channel, FrameHeader, FramingError, HEADER_LEN, MAX_CONTROL_PAYLOAD, MAX_INPUT_PAYLOAD,
    MAX_VIDEO_PAYLOAD, PROTOCOL_VERSION,
};
pub use generated::control_generated::modorid::protocol::{
    control_message_buffer_has_identifier, finish_control_message_buffer,
    root_as_control_message_with_opts, CapabilityFlags, ControlMessage, ControlMessageArgs,
    ControlPayload, DeviceCapabilities, DeviceCapabilitiesArgs, DisconnectNotice,
    DisconnectNoticeArgs, DisconnectReason, Handshake, HandshakeArgs, Heartbeat, HeartbeatArgs,
    KeyframeRequest, KeyframeRequestArgs, ScreenState, CONTROL_MESSAGE_IDENTIFIER,
};
pub use generated::input_generated::modorid::protocol::{
    finish_input_packet_buffer, input_packet_buffer_has_identifier, root_as_input_packet_with_opts,
    InputEvent, InputEventType, InputModifier, InputPacket, InputPacketArgs,
    INPUT_PACKET_IDENTIFIER,
};
pub use generated::video_generated::modorid::protocol::{
    finish_video_frame_buffer, root_as_video_frame_with_opts, video_frame_buffer_has_identifier,
    CodecId, VideoFlags, VideoFrame, VideoFrameArgs, VIDEO_FRAME_IDENTIFIER,
};

/// Errors produced by verified FlatBuffers encoding and decoding.
///
/// Error text intentionally excludes raw payloads, keycodes, and coordinates (`T-08`).
#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("missing or mismatched FlatBuffers file identifier")]
    InvalidFileIdentifier,
    #[error("malformed FlatBuffers payload: {0}")]
    InvalidFlatBuffer(#[from] flatbuffers::InvalidFlatbuffer),
    #[error("input packet size {0} bytes exceeds limit (< 64 bytes)")]
    InputTooLarge(usize),
    #[error("control message missing required payload variant")]
    MissingRequiredPayload,
    #[error(transparent)]
    Framing(#[from] FramingError),
}

/// Parameters for encoding a `VideoFrame` without exposing `FlatBufferBuilder` to callers.
#[derive(Clone, Copy)]
pub struct VideoFrameInput<'a> {
    pub frame_id: u64,
    pub timestamp_us: u64,
    pub is_keyframe: bool,
    pub codec_id: CodecId,
    pub flags: VideoFlags,
    pub width: u16,
    pub height: u16,
    pub fragment_index: u16,
    pub fragment_count: u16,
    pub payload: &'a [u8],
}

/// Owned device capability summary encoded inside `Handshake.capabilities`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DeviceCaps {
    pub max_width: u16,
    pub max_height: u16,
    pub max_fps: u8,
    pub capabilities: CapabilityFlags,
}

/// Minimum FlatBuffers byte length required for root offset (4 B) + `file_identifier` (4 B).
const MIN_FLATBUFFER_LEN: usize = 8;

fn verifier_opts(max_apparent_size: usize) -> VerifierOptions {
    VerifierOptions {
        max_depth: 16,
        max_tables: 64,
        max_apparent_size,
        ..Default::default()
    }
}

fn check_len(channel: Channel, len: usize) -> Result<(), ProtocolError> {
    let max = channel.max_payload_len();
    if len == 0 {
        return Err(ProtocolError::Framing(FramingError::EmptyPayload));
    }
    if len > max {
        return Err(ProtocolError::Framing(FramingError::PayloadTooLarge {
            channel,
            len,
            max,
        }));
    }
    Ok(())
}

/// Encodes a `VideoFrame` into an unprefixed FlatBuffers buffer with file identifier `"MVID"`.
pub fn encode_video_frame(input: VideoFrameInput<'_>) -> Result<Vec<u8>, ProtocolError> {
    let mut fbb = FlatBufferBuilder::with_capacity(input.payload.len().saturating_add(64));
    let payload_vec = fbb.create_vector(input.payload);
    let root = VideoFrame::create(
        &mut fbb,
        &VideoFrameArgs {
            frame_id: input.frame_id,
            timestamp_us: input.timestamp_us,
            is_keyframe: input.is_keyframe,
            codec_id: input.codec_id,
            flags: input.flags,
            width: input.width,
            height: input.height,
            fragment_index: input.fragment_index,
            fragment_count: input.fragment_count,
            payload: Some(payload_vec),
        },
    );
    finish_video_frame_buffer(&mut fbb, root);
    let bytes = fbb.finished_data().to_vec();
    check_len(Channel::Video, bytes.len())?;
    Ok(bytes)
}

/// Verifies bounds, `"MVID"` file identifier, and FlatBuffers integrity before returning a view.
pub fn decode_video_frame(bytes: &[u8]) -> Result<VideoFrame<'_>, ProtocolError> {
    check_len(Channel::Video, bytes.len())?;
    if bytes.len() < MIN_FLATBUFFER_LEN || !video_frame_buffer_has_identifier(bytes) {
        return Err(ProtocolError::InvalidFileIdentifier);
    }
    Ok(root_as_video_frame_with_opts(
        &verifier_opts(MAX_VIDEO_PAYLOAD),
        bytes,
    )?)
}

/// Encodes a single `InputEvent` wrapped in `InputPacket` (`"MINP"`), enforcing `< 64` bytes.
pub fn encode_input_packet(event: &InputEvent) -> Result<Vec<u8>, ProtocolError> {
    let mut fbb = FlatBufferBuilder::with_capacity(64);
    let root = InputPacket::create(&mut fbb, &InputPacketArgs { event: Some(event) });
    finish_input_packet_buffer(&mut fbb, root);
    let bytes = fbb.finished_data().to_vec();
    if bytes.is_empty() {
        return Err(ProtocolError::Framing(FramingError::EmptyPayload));
    }
    if bytes.len() > MAX_INPUT_PAYLOAD {
        return Err(ProtocolError::InputTooLarge(bytes.len()));
    }
    Ok(bytes)
}

/// Rejects empty or `>= 64`-byte buffers before verifying `"MINP"` and `InputPacket` integrity.
pub fn decode_input_packet(bytes: &[u8]) -> Result<InputPacket<'_>, ProtocolError> {
    if bytes.is_empty() {
        return Err(ProtocolError::Framing(FramingError::EmptyPayload));
    }
    if bytes.len() > MAX_INPUT_PAYLOAD {
        return Err(ProtocolError::InputTooLarge(bytes.len()));
    }
    if bytes.len() < MIN_FLATBUFFER_LEN || !input_packet_buffer_has_identifier(bytes) {
        return Err(ProtocolError::InvalidFileIdentifier);
    }
    Ok(root_as_input_packet_with_opts(
        &verifier_opts(MAX_INPUT_PAYLOAD),
        bytes,
    )?)
}

/// Encodes a `ControlMessage(Handshake)` buffer with file identifier `"MCTL"`.
pub fn encode_control_handshake(
    protocol_version: u16,
    rotating_ble_hash: &[u8],
    ephemeral_public_key: &[u8],
    key_id_fingerprint: Option<&[u8]>,
    capabilities: Option<DeviceCaps>,
    nonce: Option<&[u8]>,
) -> Result<Vec<u8>, ProtocolError> {
    let mut fbb = FlatBufferBuilder::with_capacity(256);
    let hash_vec = fbb.create_vector(rotating_ble_hash);
    let eph_vec = fbb.create_vector(ephemeral_public_key);
    let fp_vec = key_id_fingerprint.map(|v| fbb.create_vector(v));
    let caps_off = capabilities.map(|c| {
        DeviceCapabilities::create(
            &mut fbb,
            &DeviceCapabilitiesArgs {
                max_width: c.max_width,
                max_height: c.max_height,
                max_fps: c.max_fps,
                capabilities: c.capabilities,
            },
        )
    });
    let nonce_vec = nonce.map(|v| fbb.create_vector(v));

    let handshake = Handshake::create(
        &mut fbb,
        &HandshakeArgs {
            protocol_version,
            rotating_ble_hash: Some(hash_vec),
            ephemeral_public_key: Some(eph_vec),
            key_id_fingerprint: fp_vec,
            capabilities: caps_off,
            nonce: nonce_vec,
        },
    );
    finish_control_variant(&mut fbb, ControlPayload::Handshake, handshake.as_union_value())
}

/// Encodes a `ControlMessage(Heartbeat)` buffer with file identifier `"MCTL"`.
pub fn encode_control_heartbeat(
    sequence: u64,
    timestamp_us: u64,
    battery_percent: u8,
    is_charging: bool,
    screen_state: ScreenState,
) -> Result<Vec<u8>, ProtocolError> {
    let mut fbb = FlatBufferBuilder::with_capacity(96);
    let heartbeat = Heartbeat::create(
        &mut fbb,
        &HeartbeatArgs {
            sequence,
            timestamp_us,
            battery_percent,
            is_charging,
            screen_state,
        },
    );
    finish_control_variant(&mut fbb, ControlPayload::Heartbeat, heartbeat.as_union_value())
}

/// Encodes a `ControlMessage(KeyframeRequest)` buffer with file identifier `"MCTL"`.
pub fn encode_control_keyframe_request(
    last_received_frame_id: u64,
    timestamp_us: u64,
) -> Result<Vec<u8>, ProtocolError> {
    let mut fbb = FlatBufferBuilder::with_capacity(64);
    let req = KeyframeRequest::create(
        &mut fbb,
        &KeyframeRequestArgs {
            last_received_frame_id,
            timestamp_us,
        },
    );
    finish_control_variant(
        &mut fbb,
        ControlPayload::KeyframeRequest,
        req.as_union_value(),
    )
}

/// Encodes a `ControlMessage(DisconnectNotice)` buffer with file identifier `"MCTL"`.
pub fn encode_control_disconnect(reason: DisconnectReason) -> Result<Vec<u8>, ProtocolError> {
    let mut fbb = FlatBufferBuilder::with_capacity(64);
    let notice = DisconnectNotice::create(&mut fbb, &DisconnectNoticeArgs { reason });
    finish_control_variant(
        &mut fbb,
        ControlPayload::DisconnectNotice,
        notice.as_union_value(),
    )
}

fn finish_control_variant(
    fbb: &mut FlatBufferBuilder<'_>,
    payload_type: ControlPayload,
    payload: flatbuffers::WIPOffset<flatbuffers::UnionWIPOffset>,
) -> Result<Vec<u8>, ProtocolError> {
    let root = ControlMessage::create(
        fbb,
        &ControlMessageArgs {
            payload_type,
            payload: Some(payload),
        },
    );
    finish_control_message_buffer(fbb, root);
    let bytes = fbb.finished_data().to_vec();
    check_len(Channel::Control, bytes.len())?;
    Ok(bytes)
}

/// Verifies bounds, `"MCTL"` file identifier, FlatBuffers integrity, and non-`NONE` union payload.
pub fn decode_control_message(bytes: &[u8]) -> Result<ControlMessage<'_>, ProtocolError> {
    check_len(Channel::Control, bytes.len())?;
    if bytes.len() < MIN_FLATBUFFER_LEN || !control_message_buffer_has_identifier(bytes) {
        return Err(ProtocolError::InvalidFileIdentifier);
    }
    let msg = root_as_control_message_with_opts(&verifier_opts(MAX_CONTROL_PAYLOAD), bytes)?;
    let has_valid_payload = match msg.payload_type() {
        ControlPayload::Handshake => msg.payload_as_handshake().is_some(),
        ControlPayload::Heartbeat => msg.payload_as_heartbeat().is_some(),
        ControlPayload::KeyframeRequest => msg.payload_as_keyframe_request().is_some(),
        ControlPayload::DisconnectNotice => msg.payload_as_disconnect_notice().is_some(),
        _ => false,
    };
    if !has_valid_payload {
        return Err(ProtocolError::MissingRequiredPayload);
    }
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use core::mem::size_of;

    use super::*;

    /// Golden 48-byte `InputPacket(KEY)` emitted by `flatc 25.12.19 --binary protocol-spec/input.fbs`.
    const GOLDEN_FLATC_KEY_PACKET: [u8; 48] = [
        20, 0, 0, 0, 77, 73, 78, 80, 0, 0, 0, 0, 0, 0, 6, 0, 28, 0, 4, 0, 6, 0, 0, 0, 4, 7, 31,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 66, 0, 0, 0, 203, 4, 251, 113, 31, 1, 0, 0,
    ];

    #[test]
    fn input_event_struct_is_24_bytes() {
        assert_eq!(size_of::<InputEvent>(), 24);
    }

    #[test]
    fn all_five_input_event_types_serialize_under_64_bytes_and_round_trip() {
        let all_mods = InputModifier::SHIFT
            | InputModifier::CTRL
            | InputModifier::ALT
            | InputModifier::META
            | InputModifier::CAPS_LOCK;

        let cases = [
            InputEvent::new(InputEventType::TOUCH_DOWN, 9, all_mods, 0.9999, 0.0001, 0, u64::MAX),
            InputEvent::new(InputEventType::TOUCH_MOVE, 3, InputModifier::SHIFT, 0.5, 0.75, 0, 1001),
            InputEvent::new(InputEventType::TOUCH_UP, 9, InputModifier::empty(), 1.0, 1.0, 0, 2002),
            InputEvent::new(InputEventType::SCROLL, 0, InputModifier::CTRL, -12.5, 42.25, 0, 3003),
            InputEvent::new(InputEventType::KEY, 7, all_mods, 0.0, 0.0, 66, 1_234_567_890_123),
        ];

        for expected in cases {
            let bytes = encode_input_packet(&expected).expect("encode input");
            println!(
                "InputPacket({:?}): {} bytes",
                expected.type_(),
                bytes.len()
            );
            assert!(bytes.len() < 64, "InputPacket must be strictly < 64 B");
            assert_eq!(bytes.len(), 48);
            assert_eq!(&bytes[4..8], b"MINP");

            let decoded = decode_input_packet(&bytes).expect("decode input");
            let actual = decoded.event();
            assert_eq!(actual.type_(), expected.type_());
            assert_eq!(actual.pointer_id(), expected.pointer_id());
            assert_eq!(actual.modifiers(), expected.modifiers());
            assert_eq!(actual.x().to_bits(), expected.x().to_bits());
            assert_eq!(actual.y().to_bits(), expected.y().to_bits());
            assert_eq!(actual.keycode(), expected.keycode());
            assert_eq!(actual.timestamp_us(), expected.timestamp_us());
        }
    }

    #[test]
    fn decodes_golden_flatc_binary_key_vector() {
        let packet =
            decode_input_packet(&GOLDEN_FLATC_KEY_PACKET).expect("decode golden flatc KEY");
        let event = packet.event();
        assert_eq!(event.type_(), InputEventType::KEY);
        assert_eq!(event.pointer_id(), 7);
        assert_eq!(
            event.modifiers(),
            InputModifier::SHIFT
                | InputModifier::CTRL
                | InputModifier::ALT
                | InputModifier::META
                | InputModifier::CAPS_LOCK
        );
        assert_eq!(event.x(), 0.0);
        assert_eq!(event.y(), 0.0);
        assert_eq!(event.keycode(), 66);
        assert_eq!(event.timestamp_us(), 1_234_567_890_123);
    }

    #[test]
    fn video_frame_round_trip() {
        let nal = [0x00u8, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1F];
        let encoded = encode_video_frame(VideoFrameInput {
            frame_id: 42,
            timestamp_us: 999_999,
            is_keyframe: true,
            codec_id: CodecId::H264,
            flags: VideoFlags::CONFIG,
            width: 1920,
            height: 1080,
            fragment_index: 2,
            fragment_count: 5,
            payload: &nal,
        })
        .expect("encode video frame");
        assert_eq!(&encoded[4..8], b"MVID");

        let decoded = decode_video_frame(&encoded).expect("decode video frame");
        assert_eq!(decoded.frame_id(), 42);
        assert_eq!(decoded.timestamp_us(), 999_999);
        assert!(decoded.is_keyframe());
        assert_eq!(decoded.codec_id(), CodecId::H264);
        assert_eq!(decoded.flags(), VideoFlags::CONFIG);
        assert_eq!(decoded.width(), 1920);
        assert_eq!(decoded.height(), 1080);
        assert_eq!(decoded.fragment_index(), 2);
        assert_eq!(decoded.fragment_count(), 5);
        assert_eq!(decoded.payload().bytes(), &nal);
    }

    #[test]
    fn control_message_all_four_variants_round_trip() {
        // 1. Handshake
        let hash = [0xA1u8; 8];
        let eph = [0xB2u8; 32];
        let fp = [0xC3u8; 8];
        let nonce = [0xD4u8; 16];
        let caps = DeviceCaps {
            max_width: 1920,
            max_height: 1080,
            max_fps: 60,
            capabilities: CapabilityFlags::H264
                | CapabilityFlags::DARK_SCREEN
                | CapabilityFlags::BIOMETRIC_REQUIRED,
        };
        let hs_bytes = encode_control_handshake(
            PROTOCOL_VERSION,
            &hash,
            &eph,
            Some(&fp),
            Some(caps),
            Some(&nonce),
        )
        .expect("encode handshake");
        assert_eq!(&hs_bytes[4..8], b"MCTL");
        let hs_msg = decode_control_message(&hs_bytes).expect("decode handshake");
        assert_eq!(hs_msg.payload_type(), ControlPayload::Handshake);
        let hs = hs_msg.payload_as_handshake().expect("handshake variant");
        assert_eq!(hs.protocol_version(), PROTOCOL_VERSION);
        assert_eq!(hs.rotating_ble_hash().bytes(), &hash);
        assert_eq!(hs.ephemeral_public_key().bytes(), &eph);
        assert_eq!(hs.key_id_fingerprint().expect("fp").bytes(), &fp);
        assert_eq!(hs.nonce().expect("nonce").bytes(), &nonce);
        let dc = hs.capabilities().expect("caps");
        assert_eq!(dc.max_width(), 1920);
        assert_eq!(dc.max_height(), 1080);
        assert_eq!(dc.max_fps(), 60);
        assert_eq!(dc.capabilities(), caps.capabilities);

        // 2. Heartbeat
        let hb_bytes =
            encode_control_heartbeat(77, 123_456, 84, true, ScreenState::DARK_MIRROR)
                .expect("encode heartbeat");
        let hb_msg = decode_control_message(&hb_bytes).expect("decode heartbeat");
        assert_eq!(hb_msg.payload_type(), ControlPayload::Heartbeat);
        let hb = hb_msg.payload_as_heartbeat().expect("heartbeat variant");
        assert_eq!(hb.sequence(), 77);
        assert_eq!(hb.timestamp_us(), 123_456);
        assert_eq!(hb.battery_percent(), 84);
        assert!(hb.is_charging());
        assert_eq!(hb.screen_state(), ScreenState::DARK_MIRROR);

        // 3. KeyframeRequest
        let kf_bytes = encode_control_keyframe_request(55, 654_321).expect("encode keyframe req");
        let kf_msg = decode_control_message(&kf_bytes).expect("decode keyframe req");
        assert_eq!(kf_msg.payload_type(), ControlPayload::KeyframeRequest);
        let kf = kf_msg
            .payload_as_keyframe_request()
            .expect("keyframe request variant");
        assert_eq!(kf.last_received_frame_id(), 55);
        assert_eq!(kf.timestamp_us(), 654_321);

        // 4. DisconnectNotice
        let dn_bytes =
            encode_control_disconnect(DisconnectReason::PHYSICAL_UNLOCK).expect("encode disconnect");
        let dn_msg = decode_control_message(&dn_bytes).expect("decode disconnect");
        assert_eq!(dn_msg.payload_type(), ControlPayload::DisconnectNotice);
        let dn = dn_msg
            .payload_as_disconnect_notice()
            .expect("disconnect notice variant");
        assert_eq!(dn.reason(), DisconnectReason::PHYSICAL_UNLOCK);
    }

    #[test]
    fn rejects_wrong_identifiers_oversized_buffers_and_corruption() {
        let input_bytes =
            encode_input_packet(&InputEvent::new(InputEventType::TOUCH_UP, 0, InputModifier::empty(), 0.0, 0.0, 0, 1))
                .expect("encode input");

        // Wrong file_identifier (`MINP` fed to video and control decoders).
        assert!(matches!(
            decode_video_frame(&input_bytes),
            Err(ProtocolError::InvalidFileIdentifier)
        ));
        assert!(matches!(
            decode_control_message(&input_bytes),
            Err(ProtocolError::InvalidFileIdentifier)
        ));

        // Oversized buffers rejected prior to parsing.
        assert!(matches!(
            decode_input_packet(&[0u8; 64]),
            Err(ProtocolError::InputTooLarge(64))
        ));
        assert!(matches!(
            decode_control_message(&[0u8; MAX_CONTROL_PAYLOAD + 1]),
            Err(ProtocolError::Framing(FramingError::PayloadTooLarge {
                channel: Channel::Control,
                len: 4_097,
                max: 4_096
            }))
        ));
        assert!(matches!(
            decode_video_frame(&vec![0u8; MAX_VIDEO_PAYLOAD + 1]),
            Err(ProtocolError::Framing(FramingError::PayloadTooLarge {
                channel: Channel::Video,
                len: 4_194_305,
                max: 4_194_304
            }))
        ));

        // Truncated 3-byte and 7-byte slices rejected cleanly (buffer_has_identifier panics on < 8 B).
        for short in [&[1u8, 2, 3][..], &[0u8; 7][..]] {
            assert!(matches!(
                decode_input_packet(short),
                Err(ProtocolError::InvalidFileIdentifier)
            ));
            assert!(matches!(
                decode_video_frame(short),
                Err(ProtocolError::InvalidFileIdentifier)
            ));
            assert!(matches!(
                decode_control_message(short),
                Err(ProtocolError::InvalidFileIdentifier)
            ));
        }

        // Corrupted root offset inside valid `MINP` header rejected cleanly.
        let mut corrupted_root = input_bytes.clone();
        corrupted_root[0..4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        assert!(matches!(
            decode_input_packet(&corrupted_root),
            Err(ProtocolError::InvalidFlatBuffer(_))
        ));

        // Corrupted vtable offset inside valid `MINP` buffer rejected cleanly.
        let mut corrupted_vtable = input_bytes;
        corrupted_vtable[20] ^= 0xFF;
        assert!(matches!(
            decode_input_packet(&corrupted_vtable),
            Err(ProtocolError::InvalidFlatBuffer(_))
        ));

        // ControlMessage with payload_type = NONE (0) must be rejected.
        let mut fbb = FlatBufferBuilder::with_capacity(64);
        let dummy = DisconnectNotice::create(
            &mut fbb,
            &DisconnectNoticeArgs {
                reason: DisconnectReason::USER_CLOSED,
            },
        );
        let bad_ctrl = ControlMessage::create(
            &mut fbb,
            &ControlMessageArgs {
                payload_type: ControlPayload::NONE,
                payload: Some(dummy.as_union_value()),
            },
        );
        finish_control_message_buffer(&mut fbb, bad_ctrl);
        assert!(matches!(
            decode_control_message(fbb.finished_data()),
            Err(ProtocolError::InvalidFlatBuffer(_) | ProtocolError::MissingRequiredPayload)
        ));

        // ControlMessage with unknown union discriminant (99) slips past generated match `_ => Ok(())`,
        // so our explicit discriminant guard MUST reject it with MissingRequiredPayload.
        let mut fbb_unknown = FlatBufferBuilder::with_capacity(64);
        let dummy_unknown = DisconnectNotice::create(
            &mut fbb_unknown,
            &DisconnectNoticeArgs {
                reason: DisconnectReason::USER_CLOSED,
            },
        );
        let unknown_ctrl = ControlMessage::create(
            &mut fbb_unknown,
            &ControlMessageArgs {
                payload_type: ControlPayload(99),
                payload: Some(dummy_unknown.as_union_value()),
            },
        );
        finish_control_message_buffer(&mut fbb_unknown, unknown_ctrl);
        assert!(matches!(
            decode_control_message(fbb_unknown.finished_data()),
            Err(ProtocolError::MissingRequiredPayload)
        ));
    }
}
