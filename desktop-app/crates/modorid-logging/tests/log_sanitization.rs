use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use modorid_logging::{
    export_sanitized_lines, export_sanitized_logs, format_utc_rfc3339_millis,
    is_valid_utc_rfc3339_millis, redact_sensitive_text, CodecTag, LogComponent, LogConfig,
    LogErrorCode, LogEventCode, LogLevel, LoggingError, RotatingJsonLogWriter, SanitizedLogEvent,
    SanitizedTracingSubscriber, SessionTag, EXPORT_SCHEMA_VERSION,
};

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

struct TempLogDir {
    path: PathBuf,
}

impl TempLogDir {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("modorid-logging-{label}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp log dir");
        Self { path }
    }
}

impl Drop for TempLogDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_event(seq: u64) -> SanitizedLogEvent {
    let mut ev = SanitizedLogEvent::new(
        "2026-12-19T12:00:00.000Z",
        LogLevel::Info,
        LogComponent::Transport,
        LogEventCode::SessionStreaming,
    )
    .expect("valid timestamp");
    ev.protocol_version = Some(1);
    ev.codec = Some(CodecTag::H264);
    ev.heartbeat_seq = Some(seq);
    ev.rtt_ms = Some(14);
    ev
}

#[test]
fn utc_rfc3339_formatting_handles_epoch_and_leap_years() {
    assert_eq!(format_utc_rfc3339_millis(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(
        format_utc_rfc3339_millis(1_709_251_199_500),
        "2024-02-29T23:59:59.500Z"
    );
    assert_eq!(
        format_utc_rfc3339_millis(1_797_683_696_789),
        "2026-12-19T12:34:56.789Z"
    );

    assert!(is_valid_utc_rfc3339_millis("2024-02-29T23:59:59.500Z"));
    assert!(!is_valid_utc_rfc3339_millis("2025-02-29T00:00:00.000Z"));
    assert!(!is_valid_utc_rfc3339_millis("ya29.FAKE_TOKEN"));
}

#[test]
fn redact_sensitive_text_scrubs_all_denylisted_secret_classes() {
    let pem_key = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MC4CAQAwBQYDK2VwBCIEIHFakeEd25519KeyBody123456\n",
        "-----END PRIVATE KEY-----"
    );
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQyIn0.SIG_PART_999";
    let hex_secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    let input = format!(
        "ver 1.2.3 path std::io::Error \
         auth1=\"Bearer ya29.A0ARrdaM_SYNTH_TOKEN_12345\" \
         auth2=\"Basic dXNlcjpzZWNyZXQ=\" \
         jwt={jwt} pem={pem_key} \
         email=alice@example.com \
         mac1=AA:BB:CC:DD:EE:FF mac2=aa-bb-cc-dd-ee-ff \
         ipv4=192.168.1.42 ipv6a=fe80::1%12 ipv6b=fe80::abcd:1234 ipv6c=2001:db8::1 ipv6d=::1 \
         blob={hex_secret} \
         password=hunter2 oauth_token=ya29.abc clipboard=SECRET_CLIPBOARD_99 \
         secret=TOP_SECRET_42 key=RAW_KEY_VAL authorization: Bearer HDR_SECRET_88 \
         err_192.168.9.10 err_fe80::99%7 peer_DE:AD:BE:EF:11:22 \
         ctrl=\x00\x1b[ok\r\n"
    );

    let res = redact_sensitive_text(&input);
    assert!(res.redactions >= 14, "unexpected redaction count: {}", res.redactions);

    let forbidden = [
        "ya29.A0ARrdaM_SYNTH_TOKEN_12345",
        "dXNlcjpzZWNyZXQ=",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "SIG_PART_999",
        "MC4CAQAwBQYDK2VwBCIEIHFakeEd25519KeyBody123456",
        concat!("BEGIN ", "PRIVATE KEY"),
        "alice@example.com",
        "AA:BB:CC:DD:EE:FF",
        "aa-bb-cc-dd-ee-ff",
        "192.168.1.42",
        "fe80::1%12",
        "fe80::abcd:1234",
        "2001:db8::1",
        "192.168.9.10",
        "fe80::99%7",
        "DE:AD:BE:EF:11:22",
        hex_secret,
        "hunter2",
        "ya29.abc",
        "SECRET_CLIPBOARD_99",
        "TOP_SECRET_42",
        "RAW_KEY_VAL",
        "HDR_SECRET_88",
        "\x00",
        "\x1b",
    ];
    for needle in forbidden {
        assert!(
            !res.text.contains(needle),
            "sentinel `{needle}` leaked in: {}",
            res.text
        );
    }

    assert!(res.text.contains("1.2.3"), "semver must be preserved: {}", res.text);
    assert!(
        res.text.contains("std::io::Error"),
        "Rust path must be preserved: {}",
        res.text
    );
    assert!(res.text.contains("[REDACTED_PEM]"));
    assert!(res.text.contains("[REDACTED_JWT]"));
    assert!(res.text.contains("[REDACTED_EMAIL]"));
    assert!(res.text.contains("[REDACTED_MAC]"));
    assert!(res.text.contains("[REDACTED_IP]"));
    assert!(res.text.contains("[REDACTED_HEX]"));

    // Second pass must be idempotent (zero new redactions).
    let second = redact_sensitive_text(&res.text);
    assert_eq!(second.redactions, 0, "second pass modified text: {}", second.text);
    assert_eq!(second.text, res.text);

    // Unclosed PEM header block discards truncated key body completely.
    let unclosed = "prefix -----BEGIN ED25519 PRIVATE KEY-----\nTRUNCATED_SECRET_BODY";
    let unclosed_res = redact_sensitive_text(unclosed);
    assert_eq!(unclosed_res.redactions, 1);
    assert_eq!(unclosed_res.text, "prefix [REDACTED_PEM]");
    assert!(!unclosed_res.text.contains("TRUNCATED_SECRET_BODY"));
}

#[test]
fn rotating_writer_caps_size_and_file_count() {
    let dir = TempLogDir::new("rotate");
    let config = LogConfig::new(&dir.path)
        .with_max_file_bytes(512)
        .expect("valid max_file_bytes")
        .with_max_files(3)
        .expect("valid max_files");
    let writer = RotatingJsonLogWriter::open(config.clone()).expect("open writer");

    for seq in 1..=40u64 {
        writer
            .write_event(&sample_event(seq))
            .expect("write event");
    }

    let files = writer.list_log_files().expect("list files");
    assert!(
        !files.is_empty() && files.len() <= 3,
        "expected 1..=3 files, found {}",
        files.len()
    );

    let mut combined = String::new();
    for path in &files {
        let size = fs::metadata(path).expect("metadata").len();
        assert!(
            size <= 512,
            "file {} exceeded 512 bytes: {size}",
            path.display()
        );
        combined.push_str(&fs::read_to_string(path).expect("read log file"));
    }

    assert!(
        !combined.contains("\"heartbeat_seq\":1,"),
        "oldest sequence 1 should have been evicted"
    );
    assert!(
        combined.contains("\"heartbeat_seq\":40,"),
        "newest sequence 40 must remain retained"
    );

    // Single-file mode truncates in place without creating backups.
    let single_dir = TempLogDir::new("single");
    let single_cfg = LogConfig::new(&single_dir.path)
        .with_max_file_bytes(256)
        .expect("valid size")
        .with_max_files(1)
        .expect("valid count");
    let single_writer = RotatingJsonLogWriter::open(single_cfg).expect("open single writer");
    for seq in 1..=10u64 {
        single_writer
            .write_event(&sample_event(seq))
            .expect("write event");
    }
    assert_eq!(single_writer.list_log_files().expect("list").len(), 1);

    // Single line exceeding max_file_bytes returns EventTooLarge cleanly.
    let tiny_dir = TempLogDir::new("tiny");
    let tiny_cfg = LogConfig::new(&tiny_dir.path)
        .with_max_file_bytes(128)
        .expect("min allowed");
    let tiny_writer = RotatingJsonLogWriter::open(tiny_cfg).expect("open tiny");
    let mut oversized = sample_event(99);
    oversized.error_code = Some(LogErrorCode::sanitize(&"E".repeat(64)).0);
    assert!(matches!(
        tiny_writer.write_event(&oversized),
        Err(LoggingError::EventTooLarge { .. })
    ));
}

#[test]
fn export_re_scrubs_poisoned_lines_and_drops_unknown_fields() {
    let dir = TempLogDir::new("export");
    let config = LogConfig::new(&dir.path);
    let writer = RotatingJsonLogWriter::open(config.clone()).expect("open writer");
    writer.write_event(&sample_event(1)).expect("write valid event");

    let mut raw = OpenOptions::new()
        .append(true)
        .open(config.active_path())
        .expect("open active log for poison injection");

    // 1. Unknown denylisted keys.
    writeln!(
        raw,
        r#"{{"ts":"2026-12-19T12:00:01.000Z","level":"INFO","component":"auth","event":"session_starting","oauth_token":"ya29.DISK_TOKEN","email":"victim@example.com","clipboard_text":"DISK_CLIP_SECRET","mac":"11:22:33:44:55:66","ip":"10.0.0.99"}}"#
    )
    .expect("write unknown-field line");

    // 2. Non-JSON line.
    writeln!(raw, "CORRUPTED_LINE ya29.RAW_NON_JSON").expect("write non-json");

    // 3. Invalid UTF-8 bytes.
    raw.write_all(b"\xff\xfe\xfdBAD_UTF8_SECRET\n")
        .expect("write bad utf8");

    // 4. Spoofed timestamp carrying a secret.
    writeln!(
        raw,
        r#"{{"ts":"ya29.SPOOFED_TS_SECRET","level":"INFO","component":"auth","event":"session_starting"}}"#
    )
    .expect("write spoofed ts");

    // 5. Valid schema line with secret-laden error_code (must be re-scrubbed, not leaked).
    writeln!(
        raw,
        r#"{{"ts":"2026-12-19T12:00:02.000Z","level":"ERROR","component":"transport","event":"transport_error","error_code":"oauth_token=ya29.ERR_SECRET_77"}}"#
    )
    .expect("write secret error_code line");

    // 6. Valid schema line with IP/email inside error_code.
    writeln!(
        raw,
        r#"{{"ts":"2026-12-19T12:00:03.000Z","level":"WARN","component":"ble","event":"ble_scan_state","error_code":"err_192.168.7.8_alice@example.com"}}"#
    )
    .expect("write pii error_code line");
    raw.flush().expect("flush poisoned log");
    drop(raw);

    let now = UNIX_EPOCH + Duration::from_secs(1_797_683_700);
    let bundle = export_sanitized_logs(&config, now).expect("export logs");

    assert_eq!(bundle.schema_version, EXPORT_SCHEMA_VERSION);
    assert_eq!(bundle.record_count, 3);
    assert_eq!(bundle.dropped_line_count, 4);
    assert!(
        bundle.redaction_count >= 3,
        "expected >=3 redactions, got {}",
        bundle.redaction_count
    );

    let forbidden = [
        "ya29.DISK_TOKEN",
        "victim@example.com",
        "DISK_CLIP_SECRET",
        "11:22:33:44:55:66",
        "10.0.0.99",
        "ya29.RAW_NON_JSON",
        "BAD_UTF8_SECRET",
        "ya29.SPOOFED_TS_SECRET",
        "ya29.ERR_SECRET_77",
        "192.168.7.8",
        "alice@example.com",
        "\"clipboard_text\"",
        "\"email\"",
        "\"mac\"",
        "\"ip\"",
    ];
    for needle in forbidden {
        assert!(
            !bundle.jsonl.contains(needle),
            "poisoned sentinel `{needle}` survived export: {}",
            bundle.jsonl
        );
    }

    // In-memory stream helper applies identical rules.
    let mem_bundle = export_sanitized_lines(
        &[
            r#"{"ts":"2026-12-19T12:00:00.000Z","level":"INFO","component":"logging","event":"log_exported"}"#,
            "not json",
            r#"{"ts":"2026-12-19T12:00:00.000Z","level":"INFO","component":"auth","event":"session_starting","secret":"NOPE"}"#,
            r#"{"ts":"2026-12-19T12:00:00.000Z","level":"ERROR","component":"auth","event":"policy_violation","error_code":"password=hunter2_mem"}"#,
        ],
        now,
    )
    .expect("export lines");
    assert_eq!(mem_bundle.record_count, 2);
    assert_eq!(mem_bundle.dropped_line_count, 2);
    assert!(mem_bundle.redaction_count >= 1);
    assert!(!mem_bundle.jsonl.contains("hunter2_mem"));
    assert!(!mem_bundle.jsonl.contains("NOPE"));
}

#[test]
fn tracing_subscriber_drops_denylisted_fields_end_to_end() {
    let dir = TempLogDir::new("tracing");
    let config = LogConfig::new(&dir.path);
    let writer = RotatingJsonLogWriter::open(config.clone()).expect("open writer");
    let subscriber = SanitizedTracingSubscriber::new(writer.clone(), tracing::Level::INFO);

    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(
            component = "biometric",
            event = "biometric_blocked",
            rtt_ms = 12,
            session_tag = "deadbeef01234567",
            oauth_token = "ya29.SUPER_SECRET",
            clipboard_text = "MY_SECRET_PW",
            email = "user@example.com",
            mac = "DE:AD:BE:EF:00:11",
            ip = "fe80::1234%5",
            password = "hunter2_tracing"
        );
        // Free-form event without allowlisted component/event must be dropped entirely.
        tracing::info!("raw secret ya29.FREE_FORM_LEAK");
        // Below min_level (DEBUG < INFO priority) must be ignored.
        tracing::debug!(
            component = "transport",
            event = "session_streaming",
            frame_count = 77
        );
    });

    let on_disk = fs::read_to_string(config.active_path()).expect("read raw log file");
    let bundle = export_sanitized_logs(&config, SystemTime::now()).expect("export logs");
    assert_eq!(bundle.record_count, 1);
    assert_eq!(bundle.dropped_line_count, 0);

    for target in [&on_disk, &bundle.jsonl] {
        assert!(target.contains("\"biometric\""));
        assert!(target.contains("\"biometric_blocked\""));
        assert!(target.contains("\"rtt_ms\":12"));
        assert!(target.contains("\"session_tag\":\"deadbeef01234567\""));
        assert!(!target.contains("\"frame_count\":77"));

        for forbidden in [
            "oauth_token",
            "ya29.SUPER_SECRET",
            "clipboard_text",
            "MY_SECRET_PW",
            "email",
            "user@example.com",
            "mac",
            "DE:AD:BE:EF:00:11",
            "fe80::1234%5",
            "password",
            "hunter2_tracing",
            "ya29.FREE_FORM_LEAK",
        ] {
            assert!(
                !target.contains(forbidden),
                "forbidden token `{forbidden}` appeared in: {target}"
            );
        }
    }
}

#[test]
fn file_stem_rejects_path_traversal() {
    let dir = TempLogDir::new("stem");
    for bad in ["../evil", "a/b", "a\\b", "", "foo.bar", "x".repeat(65).as_str()] {
        let err = LogConfig::new(&dir.path).with_file_stem(bad);
        assert!(
            matches!(err, Err(LoggingError::InvalidConfig { .. })),
            "expected InvalidConfig for stem `{bad}`"
        );
    }

    assert!(matches!(
        LogConfig::new(&dir.path).with_max_file_bytes(127),
        Err(LoggingError::InvalidConfig { .. })
    ));
    assert!(matches!(
        LogConfig::new(&dir.path).with_max_files(0),
        Err(LoggingError::InvalidConfig { .. })
    ));

    // SessionTag allows only 8..=16 lowercase hex characters.
    assert!(SessionTag::new("deadbeef").is_ok());
    assert!(SessionTag::new("0123456789abcdef").is_ok());
    assert!(SessionTag::new("abc").is_err());
    assert!(SessionTag::new("0123456789abcdef0").is_err());
    assert!(SessionTag::new("DEADBEEF").is_err());
    assert!(SessionTag::new("deadbeez").is_err());
}

#[test]
fn age_pruning_removes_expired_rotated_files() {
    let dir = TempLogDir::new("prune");
    let config = LogConfig::new(&dir.path)
        .with_max_file_bytes(256)
        .expect("valid size")
        .with_max_files(3)
        .expect("valid count")
        .with_max_age(Duration::from_secs(7 * 86_400));

    let writer = RotatingJsonLogWriter::open(config.clone()).expect("open writer");
    for seq in 1..=10u64 {
        writer
            .write_event(&sample_event(seq))
            .expect("write event");
    }

    let now = SystemTime::now();
    let old_path = config.rotated_path(1);
    assert!(old_path.exists(), "expected rotated backup .1.jsonl");
    let ten_days_ago = now - Duration::from_secs(10 * 86_400);
    File::options()
        .write(true)
        .open(&old_path)
        .expect("open rotated file")
        .set_modified(ten_days_ago)
        .expect("backdate mtime");

    let removed = writer.prune_expired(now).expect("prune expired");
    assert_eq!(removed, 1);
    assert!(!old_path.exists(), "expired backup must be deleted");
    assert!(config.active_path().exists(), "fresh active file must remain");

    // Writer remains usable even if active file itself expires and is deleted.
    let future = now + Duration::from_secs(30 * 86_400);
    let removed_all = writer.prune_expired(future).expect("prune all expired");
    assert!(removed_all >= 1);
    writer
        .write_event(&sample_event(11))
        .expect("write after full prune");
    assert!(config.active_path().exists());

    // Debug output prints only metadata, never event contents.
    let dbg = format!("{writer:?}");
    assert!(dbg.contains("RotatingJsonLogWriter"));
    assert!(!dbg.contains("heartbeat_seq"));
}
