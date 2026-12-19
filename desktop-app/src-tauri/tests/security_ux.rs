use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use modorid_core::biometric::{BiometricOutcome, MockBiometricVerifier};
use modorid_core::clipboard::MAX_CLIPBOARD_BYTES;
use modorid_logging::{LogConfig, SanitizedLogEvent};
use modorid_tauri::{
    CommandError, DiscoveredPeerDto, FallbackReasonDto, SessionController, SessionLifecycleState,
    SessionSecurityMode, StartSessionRequest, TransportLaneDto, UpdateSecuritySettingsRequest,
};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("modorid_sec_ux_{label}_{pid}_{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp log directory");
        Self { path }
    }

    fn log_config(&self) -> LogConfig {
        LogConfig::new(&self.path)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn loopback_req() -> StartSessionRequest {
    StartSessionRequest {
        host: "127.0.0.1".to_string(),
        port: 27183,
        allow_insecure_lan_dev: false,
    }
}

fn tls_peer() -> DiscoveredPeerDto {
    DiscoveredPeerDto {
        peer_id: "peer-sec-01".to_string(),
        rotating_hash_hex: "0f0871d250da260d".to_string(),
        short_token_id: "0f08-260d".to_string(),
        rssi_dbm: Some(-52),
        lane: TransportLaneDto::WifiDirectP2p,
        security_mode: SessionSecurityMode::Tls13Pinned,
    }
}

#[test]
fn default_controller_fails_closed_without_native_biometric_verifier() {
    let controller = SessionController::new();
    let settings = controller.get_security_settings();
    assert!(settings.biometric_required);
    assert!(!settings.dark_screen_enabled);
    assert!(settings.abort_on_physical_unlock);
    assert!(!settings.clipboard_sync_enabled);

    let err = controller
        .start_session(loopback_req())
        .expect_err("default controller must fail closed without native biometric auth");
    assert_eq!(
        err,
        CommandError::BiometricBlocked {
            outcome: "unavailable".to_string(),
        }
    );
    assert_eq!(
        controller.get_session_status().state,
        SessionLifecycleState::Idle
    );
    assert_eq!(controller.get_discovery_status().active_lane, None);
    assert_eq!(
        controller.get_biometric_status().last_outcome.as_deref(),
        Some("unavailable")
    );
}

#[test]
fn biometric_cancel_error_timeout_lockout_block_start_and_connect_100_percent() {
    let blocked_outcomes = [
        BiometricOutcome::Cancelled,
        BiometricOutcome::Error,
        BiometricOutcome::Timeout,
        BiometricOutcome::Lockout,
        BiometricOutcome::NotEnrolled,
        BiometricOutcome::Unavailable,
    ];

    for outcome in blocked_outcomes {
        let verifier = Arc::new(MockBiometricVerifier::always(outcome));
        let controller = SessionController::with_biometric_verifier(verifier.clone());

        let start_err = controller
            .start_session(loopback_req())
            .expect_err("start_session must block on non-auth biometric outcome");
        assert_eq!(
            start_err,
            CommandError::BiometricBlocked {
                outcome: outcome.as_str().to_string(),
            }
        );
        assert_eq!(
            controller.get_session_status().state,
            SessionLifecycleState::Idle
        );
        assert_eq!(controller.get_discovery_status().active_lane, None);

        controller.start_ble_scan().expect("scan starts");
        controller
            .record_discovered_peer(tls_peer(), FallbackReasonDto::None)
            .expect("peer recorded");

        let connect_err = controller
            .connect_discovered_peer("peer-sec-01")
            .expect_err("connect_discovered_peer must block on non-auth biometric outcome");
        assert_eq!(
            connect_err,
            CommandError::BiometricBlocked {
                outcome: outcome.as_str().to_string(),
            }
        );
        assert_eq!(
            controller.get_session_status().state,
            SessionLifecycleState::Idle
        );
        assert_eq!(controller.get_discovery_status().active_lane, None);
        assert_eq!(verifier.call_count(), 2);
    }
}

#[test]
fn approved_biometric_allows_single_session_then_reprompts_next_session() {
    let verifier = Arc::new(MockBiometricVerifier::from_sequence(vec![
        BiometricOutcome::Authenticated,
        BiometricOutcome::Cancelled,
    ]));
    let controller = SessionController::with_biometric_verifier(verifier.clone());

    let started = controller
        .start_session(loopback_req())
        .expect("first session approved");
    assert_eq!(started.state, SessionLifecycleState::Connecting);
    assert_eq!(verifier.call_count(), 1);

    let stopped = controller.stop_session().expect("stop succeeds");
    assert_eq!(stopped.state, SessionLifecycleState::Idle);

    let second_err = controller
        .start_session(loopback_req())
        .expect_err("second session must re-prompt and block without grant reuse");
    assert_eq!(
        second_err,
        CommandError::BiometricBlocked {
            outcome: "cancelled".to_string(),
        }
    );
    assert_eq!(
        controller.get_session_status().state,
        SessionLifecycleState::Idle
    );
    assert_eq!(verifier.call_count(), 2);
}

#[test]
fn physical_unlock_abort_respects_toggle() {
    let verifier = Arc::new(MockBiometricVerifier::always(
        BiometricOutcome::Authenticated,
    ));
    let controller = SessionController::with_biometric_verifier(verifier);

    controller
        .start_session(loopback_req())
        .expect("session starts");
    let aborted = controller
        .trigger_physical_unlock()
        .expect("unlock abort succeeds");
    assert_eq!(aborted.state, SessionLifecycleState::Idle);
    assert_eq!(aborted.target_mode, None);
    assert_eq!(controller.get_discovery_status().active_lane, None);

    let updated = controller
        .update_security_settings(UpdateSecuritySettingsRequest {
            abort_on_physical_unlock: Some(false),
            ..Default::default()
        })
        .expect("toggle updates");
    assert!(!updated.abort_on_physical_unlock);

    controller
        .start_session(loopback_req())
        .expect("session restarts");
    let stayed = controller
        .trigger_physical_unlock()
        .expect("unlock handler succeeds");
    assert_eq!(stayed.state, SessionLifecycleState::Connecting);
    assert_eq!(stayed.target_mode, Some(SessionSecurityMode::LoopbackOnly));
}

#[test]
fn clipboard_sync_defaults_off_and_never_leaks_text_into_logs_or_errors() {
    let temp = TempDirGuard::new("clipboard");
    let verifier = Arc::new(MockBiometricVerifier::always(
        BiometricOutcome::Authenticated,
    ));
    let controller = SessionController::with_components(verifier, Some(temp.log_config()))
        .expect("controller with rotating log opens");

    let secret = "SUPER_SECRET_CLIPBOARD_PASSWORD_123";
    assert!(!controller.get_security_settings().clipboard_sync_enabled);

    let disabled_err = controller
        .sanitize_clipboard_outgoing("text/plain", secret)
        .expect_err("disabled policy must drop clipboard text");
    assert_eq!(
        disabled_err,
        CommandError::ClipboardRejected {
            reason: "disabled".to_string(),
        }
    );
    let err_json = serde_json::to_string(&disabled_err).expect("error serializes");
    assert!(!err_json.contains(secret));
    assert!(!format!("{disabled_err}").contains(secret));

    let enabled = controller
        .update_security_settings(UpdateSecuritySettingsRequest {
            clipboard_sync_enabled: Some(true),
            ..Default::default()
        })
        .expect("clipboard opt-in succeeds");
    assert!(enabled.clipboard_sync_enabled);

    let accepted_len = controller
        .sanitize_clipboard_outgoing("text/plain", secret)
        .expect("opt-in accepts plain UTF-8 text");
    assert_eq!(accepted_len, secret.len());

    let mime_err = controller
        .sanitize_clipboard_outgoing("image/png", secret)
        .expect_err("non-text MIME rejected");
    assert_eq!(
        mime_err,
        CommandError::ClipboardRejected {
            reason: "non_text_mime".to_string(),
        }
    );

    let oversized = "x".repeat(MAX_CLIPBOARD_BYTES + 1);
    let size_err = controller
        .sanitize_clipboard_outgoing("text/plain", &oversized)
        .expect_err("oversized payload rejected");
    assert_eq!(
        size_err,
        CommandError::ClipboardRejected {
            reason: "exceeds_max_bytes".to_string(),
        }
    );

    controller
        .start_session(loopback_req())
        .expect("session starts");
    controller.stop_session().expect("session stops");

    let bundle = controller
        .export_sanitized_logs()
        .expect("log export succeeds");
    assert!(bundle.record_count >= 4);
    for forbidden in [
        secret,
        "127.0.0.1",
        "27183",
        "ya29.",
        "@",
        concat!("BEGIN ", "PRIVATE KEY"),
        "-----BEGIN",
    ] {
        assert!(
            !bundle.jsonl.contains(forbidden),
            "exported logs leaked forbidden substring: {forbidden}"
        );
    }
}

#[test]
fn export_sanitized_logs_scrubs_poisoned_disk_file_and_returns_valid_bundle_json() {
    let temp = TempDirGuard::new("poison");
    let config = temp.log_config();
    let verifier = Arc::new(MockBiometricVerifier::always(
        BiometricOutcome::Authenticated,
    ));
    let controller = SessionController::with_components(verifier, Some(config.clone()))
        .expect("controller with rotating log opens");

    controller
        .update_security_settings(UpdateSecuritySettingsRequest {
            dark_screen_enabled: Some(true),
            ..Default::default()
        })
        .expect("dark screen enabled");

    let mut active_file = OpenOptions::new()
        .append(true)
        .open(config.active_path())
        .expect("open active jsonl log file");
    writeln!(
        active_file,
        r#"{{"ts":"2026-12-19T12:00:00.000Z","level":"INFO","component":"auth","event":"session_starting","email":"alice@example.com","token":"ya29.supersecret"}}"#
    )
    .expect("append unknown-field poisoned line");
    writeln!(
        active_file,
        r#"{{"ts":"2026-12-19T12:00:01.000Z","level":"ERROR","component":"transport","event":"transport_error","error_code":"Bearer ya29.secret_token alice@example.com 192.168.1.42"}}"#
    )
    .expect("append poisoned error_code line");
    writeln!(active_file, "-----BEGIN {}-----", concat!("PRIVATE", " KEY"))
        .expect("append synthetic PEM line");
    writeln!(active_file, "mac=AA:BB:CC:DD:EE:FF host=127.0.0.1:27183")
        .expect("append raw garbage line");
    active_file.flush().expect("flush poisoned lines");
    drop(active_file);

    let bundle = controller
        .export_sanitized_logs()
        .expect("export re-scrubs disk file");
    assert!(bundle.dropped_line_count >= 3);
    assert!(bundle.redaction_count >= 1);
    assert!(bundle.record_count >= 2);

    let bundle_json = serde_json::to_string(&bundle).expect("bundle serializes");
    let value: serde_json::Value = serde_json::from_str(&bundle_json).expect("valid JSON");
    let obj = value.as_object().expect("bundle is JSON object");
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = [
        "dropped_line_count",
        "exported_at",
        "jsonl",
        "record_count",
        "redaction_count",
        "schema_version",
    ]
    .into_iter()
    .collect();
    assert_eq!(keys, expected);

    for forbidden in [
        "ya29.",
        "alice@example.com",
        "@",
        "AA:BB:CC:DD:EE:FF",
        "192.168.1.42",
        "127.0.0.1",
        "27183",
        concat!("BEGIN ", "PRIVATE KEY"),
        "-----BEGIN",
    ] {
        assert!(
            !bundle_json.contains(forbidden),
            "exported bundle JSON leaked forbidden substring: {forbidden}"
        );
    }

    for line in bundle.jsonl.lines() {
        let parsed: SanitizedLogEvent =
            serde_json::from_str(line).expect("exported line conforms to allowlist schema");
        assert!(parsed.validate().is_ok());
    }
}
