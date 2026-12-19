pub mod adb;
pub mod crypto;
pub mod datagram;
pub mod error;
pub mod heartbeat;
pub mod quic;
pub mod tcp;
pub mod traits;
pub mod vault;

pub use adb::{
    build_forward_args, build_remove_forward_args, list_devices, parse_adb_devices,
    validate_serial, AdbDevice, AdbDeviceState, AdbForwardGuard, AdbRunner, SystemAdbRunner,
};
pub use crypto::{
    build_quic_client_config, build_quic_server_config, decode_ed25519_hex, encode_hex,
    extract_ed25519_public_key_from_cert_der, extract_ed25519_public_key_from_spki,
    key_id_fingerprint, random_bytes, DeviceIdentity, EphemeralKeyPair, EphemeralSessionSecrets,
    PeerPinSet, PinnedClientCertVerifier, PinnedServerCertVerifier, ED25519_PUBLIC_KEY_LEN,
    ED25519_SPKI_PREFIX, KEY_ID_FINGERPRINT_LEN, MODORID_ALPN, MODORID_SNI,
};
pub use datagram::{
    fragment_video_frame, max_fragment_payload_len, ReassemblerStats, ReassemblyEvent,
    VideoFrameMeta, VideoReassembler, DEFAULT_KEYFRAME_REQUEST_COOLDOWN,
    DEFAULT_MIN_DATAGRAM_BYTES, DEFAULT_REASSEMBLY_TIMEOUT, FLATBUFFER_VIDEO_OVERHEAD_RESERVE,
};
pub use error::TransportError;
pub use heartbeat::{
    HeartbeatWatchdog, HEARTBEAT_INTERVAL, HEARTBEAT_TIMEOUT, TEARDOWN_DEADLINE,
};
pub use quic::{QuicServer, QuicSession, QuicSessionStats, QuicVideoReceiver};
pub use tcp::{read_frame_async, validate_security, TcpSession, TcpTransportConfig};
pub use traits::{
    BoxFuture, ControlChannel, InboundMessage, InputSender, SessionTransport,
    TransportSecurityMode, TransportSession, VideoReceiver,
};
pub use vault::{InMemoryKeyVault, KeyVault};
