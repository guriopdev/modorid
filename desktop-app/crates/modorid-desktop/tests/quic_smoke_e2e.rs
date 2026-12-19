use modorid_desktop::{
    build_quic_pin_set, build_quic_target_addr, build_transport_config, parse_args,
    run_smoke_quic_loopback, RunMode,
};
use modorid_transport::{encode_hex, DeviceIdentity};

#[tokio::test]
async fn smoke_quic_loopback_end_to_end() {
    let stats = run_smoke_quic_loopback()
        .await
        .expect("smoke quic loopback passes");
    assert!(
        stats.frames_received >= 3,
        "expected >= 3 frames received, got {}",
        stats.frames_received
    );
    assert!(
        stats.frames_decoded >= 1,
        "expected >= 1 frame decoded, got {}",
        stats.frames_decoded
    );
    assert!(
        stats.input_sent >= 5,
        "expected >= 5 input packets sent, got {}",
        stats.input_sent
    );
    assert!(stats.bytes_received > 2_560);
    assert!(
        stats.clean_disconnect,
        "expected clean DisconnectNotice(USER_CLOSED)"
    );
    assert!(
        stats.ephemeral_secrets_wiped,
        "expected ephemeral session secrets wiped on teardown"
    );
}

#[test]
fn cli_quic_requires_valid_pinned_key_hex() {
    let missing = parse_args(["--mode", "quic", "--host", "127.0.0.1"]).expect("parse quic");
    assert_eq!(missing.mode, RunMode::Quic);
    assert!(build_quic_pin_set(&missing).is_err());

    let short = parse_args(["--mode", "quic", "--pinned-key-hex", "abcd"]).expect("parse short");
    assert!(build_quic_pin_set(&short).is_err());

    let too_long = parse_args(["--mode", "quic", "--pinned-key-hex", &"aa".repeat(33)])
        .expect("parse too long");
    assert!(build_quic_pin_set(&too_long).is_err());

    let non_hex = parse_args(["--mode", "quic", "--pinned-key-hex", &"zz".repeat(32)])
        .expect("parse non-hex");
    assert!(build_quic_pin_set(&non_hex).is_err());

    assert!(parse_args(["--mode", "quic", "--pinned-key-hex", ""]).is_err());

    let id = DeviceIdentity::generate().expect("generate identity");
    let valid_hex = encode_hex(&id.public_key_bytes());
    let valid = parse_args([
        "--mode",
        "quic",
        "--host",
        "127.0.0.1",
        "--port",
        "27443",
        "--pinned-key-hex",
        &valid_hex,
    ])
    .expect("parse valid quic");
    let pins = build_quic_pin_set(&valid).expect("valid pin set");
    assert!(!pins.is_empty());
    assert!(pins.is_trusted(&id.public_key_bytes()));
    let addr = build_quic_target_addr(&valid).expect("target addr");
    assert_eq!(addr.to_string(), "127.0.0.1:27443");

    let flag_smoke = parse_args(["--smoke-quic-loopback"]).expect("parse smoke quic");
    assert!(flag_smoke.smoke_quic_loopback);
}

#[test]
fn smoke_quic_loopback_rejects_plaintext_fallback() {
    let cli = parse_args([
        "--mode",
        "quic",
        "--host",
        "192.168.1.42",
        "--insecure-lan-dev-only",
    ])
    .expect("parse quic with insecure flag");
    assert_eq!(cli.mode, RunMode::Quic);
    assert!(
        build_quic_pin_set(&cli).is_err(),
        "quic must fail closed without a valid pinned key even when --insecure-lan-dev-only is set"
    );
    assert!(
        build_transport_config(&cli).is_err(),
        "quic must never build a plaintext TCP transport config"
    );
}
