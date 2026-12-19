---
phase: 3
plan: 2
completed_at: 2026-12-19T15:52:00Z
duration_minutes: 6
---

# Summary: Plan 3.2 — `modorid-discovery` Rust Crate

## Results
- 3/3 tasks completed
- All verifications passed (`cargo check`, `cargo test`, `cargo clippy -D warnings`, optional `--features btleplug-scanner` check & clippy)
- 17/17 `modorid-discovery` unit tests passed in `0.11s`
- Golden HKDF-SHA256 BLE vector matched Python `0f0871d250da260d` byte-for-byte
- Optional `btleplug-scanner` (`btleplug v0.13.6`, `windows v0.62.2` WinRT bindings) compiles and passes `clippy --all-targets -- -D warnings` on `stable-x86_64-pc-windows-gnu` while remaining disabled in `default = []`
- Zero modifications to Phase 2 `modorid-transport`, `desktop-app/Cargo.toml`, `android-app/`, `desktop-app/src-tauri/`, `mirror-helper/`, `.gsd/STATE.md`, or `.gsd/ROADMAP.md`
- No `git add` or `git commit` executed (orchestrator commits verified files)

## Tasks Completed
| Task | Description | Commit | Status |
|------|-------------|--------|--------|
| 1 | Create `modorid-discovery` manifest, `error.rs`, `beacon.rs`, and initial `lib.rs` | Pending (orchestrator) | ✅ |
| 2 | Implement `scanner.rs`, `ipv6.rs`, `fallback.rs`, optional `btleplug_adapter.rs`, and expanded `lib.rs` | Pending (orchestrator) | ✅ |
| 3 | Add unit tests across `beacon.rs`, `scanner.rs`, `ipv6.rs`, and `fallback.rs` + Clippy gate | Pending (orchestrator) | ✅ |

## Golden HKDF-SHA256 Cross-Language Vector
- Inputs: `secret = [0x00, 0x01, ..., 0x1F]` (32 B), `salt = b"modorid-ble-beacon-v1"`, `unix_epoch_secs = 1_766_158_499`, `bucket = 5_887_194` (`epoch / 300`, `info = bucket.to_be_bytes()`), `BLE_SERVICE_UUID_STR = "6d6f646f-7269-6431-8000-00805f9b34fb"`.
- Python (`C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe`): `0f0871d250da260d` (`[0x0f, 0x08, 0x71, 0xd2, 0x50, 0xda, 0x26, 0x0d]`).
- Rust (`beacon::tests::golden_hkdf_sha256_vector_matches_python`): `rust_golden_ble_token_hex=0f0871d250da260d`, short UI token ID `0f08-260d`.
- Boundary check: `1_766_158_499 -> 5_887_194`, `1_766_158_500 -> 5_887_195`.

## `btleplug-scanner` Feature Status
- Feature definition: `btleplug-scanner = ["dep:btleplug", "dep:futures", "dep:uuid"]` (`default = []`).
- Pinned versions resolved against crates.io: `btleplug = "0.13.6"`, `futures = "0.3"` (`0.3.34`, `default-features = false, features = ["std"]`), `uuid = "1.26"` (`1.29.3`).
- Build status on `stable-x86_64-pc-windows-gnu` (rustc `1.100.1`, MSYS2 gcc):
  - `cargo check -p modorid-discovery --features btleplug-scanner` — **exit 0** (`12.36s`, compiled `windows v0.62.2` cleanly with zero crate warnings).
  - `cargo clippy -p modorid-discovery --features btleplug-scanner --all-targets -- -D warnings` — **exit 0** (`1.11s`, zero crate warnings).
- Privacy enforcement: `BtleplugScanner` filters on `MODORID_SERVICE_UUID`, extracts only exact 8-byte service data slices from `CentralEvent::ServiceDataAdvertisement`, and discards `PeripheralId`, MAC address, local name, and manufacturer data (`CON-02`).

## Deviations Applied
- [Rule 3 - Blocking] Added optional `futures = { version = "0.3", default-features = false, features = ["std"], optional = true }` and `uuid = { version = "1.26", optional = true }` under `btleplug-scanner` in `desktop-app/crates/modorid-discovery/Cargo.toml` because `btleplug 0.13.6` exposes `futures::stream::Stream` in `Central::events` and `uuid::Uuid` in `ScanFilter` / `CentralEvent::ServiceDataAdvertisement`. Neither dependency is active in `default = []`.
- Added helper `complete_disconnect(&mut self)` on `FallbackStateMachine` (`Disconnecting -> Idle`) and `BleDerivationSecret::try_from_slice` for clean lifecycle and length-validation ergonomics.

## Files Changed
- `desktop-app/crates/modorid-discovery/Cargo.toml` — Crate manifest inheriting workspace metadata; `default = []`, optional `btleplug-scanner` feature (`btleplug 0.13.6`, `futures 0.3`, `uuid 1.26`).
- `desktop-app/crates/modorid-discovery/src/lib.rs` — Crate docs, module declarations (`btleplug_adapter` feature-gated), and public re-exports.
- `desktop-app/crates/modorid-discovery/src/error.rs` — Secret-free `DiscoveryError` enum (`T-08`, `CON-02`).
- `desktop-app/crates/modorid-discovery/src/beacon.rs` — Canonical BLE UUID/domain constants, `BleDerivationSecret` (`Zeroize`, `ZeroizeOnDrop`, redacted `Debug`), HKDF-SHA256 token derivation, 29-byte AD encoder, bounds-checked LTV parser, static-PII/secret auditor, constant-time `RotatingHashMatcher` over `[bucket-1, bucket, bucket+1]`, and 7 unit tests.
- `desktop-app/crates/modorid-discovery/src/scanner.rs` — `DEFAULT_DISCOVERY_SLO` (3 s), opaque `BleAdvertisement`/`DiscoveredPeer`, `BleScanner` trait (`BoxFuture`), `MockBleScanner`, `DiscoveryService` (guaranteed `stop_scan()` on match/timeout/EOF/error), and 3 async unit tests.
- `desktop-app/crates/modorid-discovery/src/ipv6.rs` — `DEFAULT_MIRROR_PORT` (`27183`), RFC 4291 `is_link_local_ipv6`, `parse_link_local_v6_peer` (`%scope_id` numeric or interface-name lookup, sanitized error messages), `PeerEndpoint`, `PeerEndpointResolver`, `StaticPeerResolver` enforcing `CON-04`, and 3 unit tests.
- `desktop-app/crates/modorid-discovery/src/fallback.rs` — `TransportLane`, `FallbackReason`, `DiscoveryLaneState`, `LaneSecurityPolicy` (`CON-04`), `WifiDirectEnvironment`, atomic `FallbackStateMachine`, and 4 unit tests.
- `desktop-app/crates/modorid-discovery/src/btleplug_adapter.rs` — Feature-gated `BtleplugScanner` implementing `BleScanner` over `btleplug 0.13.6`.
- `desktop-app/Cargo.lock` — Automatically updated by Cargo workspace resolution for `modorid-discovery` and its optional `btleplug-scanner` dependencies.

## Verification Outputs
- Python golden vector: `token_hex: 0f0871d250da260d`, `token_bytes: ['0xf', '0x8', '0x71', '0xd2', '0x50', '0xda', '0x26', '0xd']`, `bucket_1766158499: 5887194 bucket_1766158500: 5887195` — ✅ Passed
- `cargo check --manifest-path desktop-app/Cargo.toml -p modorid-discovery` (Task 1) — ✅ Passed (exit 0; `1m 02s`; only pre-existing workspace warnings for `bytes`/`serde_json` and Task 1 temporary `serde` unused warning cleared in Task 2)
- `cargo check --manifest-path desktop-app/Cargo.toml -p modorid-discovery` (Task 2) — ✅ Passed (exit 0; `0.72s`; zero crate warnings)
- `cargo check --manifest-path desktop-app/Cargo.toml -p modorid-discovery --features btleplug-scanner` — ✅ Passed (exit 0; `12.36s`; zero crate warnings)
- `cargo test --manifest-path desktop-app/Cargo.toml -p modorid-discovery -- --nocapture` — ✅ Passed (`17 passed; 0 failed; 0 ignored; finished in 0.11s`; printed `rust_golden_ble_token_hex=0f0871d250da260d`)
  - `beacon::tests` (7): `ad_roundtrip_and_malformed_record_rejection`, `bucket_zero_underflow_and_u64_max_overflow_are_safe`, `golden_hkdf_sha256_vector_matches_python`, `one_bit_secret_mismatch_rejected_and_second_entry_matches`, `privacy_audit_rejects_names_tx_power_mfr_pii_and_raw_secret`, `secret_debug_redacted_and_wipe_zeroizes`, `window_boundary_rotation_and_skew_tolerance`
  - `fallback::tests` (4): `automatic_lan_fallback_on_environment_constraints_and_probe_timeout`, `channel_matched_wifi_direct_connects_and_disconnects_cleanly`, `invalid_state_transitions_leave_state_unchanged`, `plaintext_or_loopback_refused_on_non_loopback_lanes_without_mutation`
  - `ipv6::tests` (3): `parses_valid_scoped_link_local_ipv6_addresses`, `rejects_non_link_local_missing_scope_zero_port_and_malformed_inputs`, `static_resolver_enforces_con04`
  - `scanner::tests` (3): `discovers_paired_beacon_after_noise_within_slo`, `scanner_eof_without_match_returns_peer_not_found_and_stops_scan`, `unmatched_noise_exceeding_timeout_returns_timeout_and_stops_scan`
- `cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-discovery --all-targets -- -D warnings` — ✅ Passed (exit 0; `1.99s`; zero crate warnings)
- `cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-discovery --features btleplug-scanner --all-targets -- -D warnings` — ✅ Passed (exit 0; `1.11s`; zero crate warnings)
- `git status --short` — confirmed only `M desktop-app/Cargo.lock`, `?? desktop-app/crates/modorid-discovery/`, pre-existing `?? .gsd/phases/3/`, and pre-existing `?? android-mirroring-blueprint.md`.

## Deferred / Out-of-Scope Notes
- Pre-existing workspace manifest warnings in `desktop-app/Cargo.toml` (`unused workspace dependency bytes` and `unused workspace dependency serde_json`) were left untouched per scope guard.
- Real Bluetooth LE hardware discovery latency (`NFR-07`) and RF sniffer PII audit remain for Level 3 physical hardware checklist verification.

## Suggested Commit Messages
1. `feat(phase-3): add modorid-discovery crate, error types, and HKDF BLE beacon matcher`
   - Files: `desktop-app/crates/modorid-discovery/Cargo.toml`, `desktop-app/crates/modorid-discovery/src/error.rs`, `desktop-app/crates/modorid-discovery/src/beacon.rs`, `desktop-app/crates/modorid-discovery/src/lib.rs`, `desktop-app/Cargo.lock`
2. `feat(phase-3): add BleScanner, link-local IPv6 parser, fallback SM, and btleplug adapter`
   - Files: `desktop-app/crates/modorid-discovery/src/scanner.rs`, `desktop-app/crates/modorid-discovery/src/ipv6.rs`, `desktop-app/crates/modorid-discovery/src/fallback.rs`, `desktop-app/crates/modorid-discovery/src/btleplug_adapter.rs`
3. (Or single combined commit if preferred by orchestrator:) `feat(phase-3): implement modorid-discovery crate with tests and btleplug feature gate`
