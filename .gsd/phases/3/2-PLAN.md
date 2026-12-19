---
phase: 3
plan: 2
wave: 1
depends_on: []
gap_closure: false
files_modified:
  - desktop-app/crates/modorid-discovery/Cargo.toml
  - desktop-app/crates/modorid-discovery/src/lib.rs
  - desktop-app/crates/modorid-discovery/src/error.rs
  - desktop-app/crates/modorid-discovery/src/beacon.rs
  - desktop-app/crates/modorid-discovery/src/scanner.rs
  - desktop-app/crates/modorid-discovery/src/ipv6.rs
  - desktop-app/crates/modorid-discovery/src/fallback.rs
  - desktop-app/crates/modorid-discovery/src/btleplug_adapter.rs
autonomous: true
must_haves:
  truths:
    - "`modorid-discovery` joins `desktop-app/` Cargo workspace automatically (`members = [\"crates/*\"]`) and compiles cleanly with default features on `stable-x86_64-pc-windows-gnu` with zero Bluetooth hardware or WinRT COM runtime dependency."
    - "`beacon.rs` derives 8-byte truncated rotating BLE tokens using workspace `hkdf` + `sha2` with the exact same RFC 5869 HKDF-SHA256 spec, UUID (`6d6f646f-7269-6431-8000-00805f9b34fb`), domain tag, and 300 s window as Android `RotatingBleToken` (`CON-02`, `T-04`), uses constant-time `subtle::ConstantTimeEq` matching across `[bucket-1, bucket, bucket+1]`, and implements `Zeroize` + `ZeroizeOnDrop` on `BleDerivationSecret`."
    - "`scanner.rs` defines the `BleScanner` trait, opaque `BleAdvertisement` (zero static MAC, zero local name, zero email), deterministic `MockBleScanner`, and `DiscoveryService` proving paired beacon detection within `<= 3 s` (`NFR-07`). Optional `btleplug-scanner` feature gate isolates real `btleplug` hardware access."
    - "`ipv6.rs` parses and validates link-local IPv6 peer addresses (`fe80::/10` with `%scope_id` numeric or interface-name resolution) while rejecting non-link-local, multicast, unspecified, and malformed inputs."
    - "`fallback.rs` implements the Wi-Fi Direct -> LAN fallback state machine enforcing `TransportSecurityMode::Tls13Pinned` on both non-loopback lanes (`CON-04`) and allowlisted non-PII transition reasons (`T-08`)."
  artifacts:
    - "desktop-app/crates/modorid-discovery/Cargo.toml"
    - "desktop-app/crates/modorid-discovery/src/lib.rs"
    - "desktop-app/crates/modorid-discovery/src/error.rs"
    - "desktop-app/crates/modorid-discovery/src/beacon.rs"
    - "desktop-app/crates/modorid-discovery/src/scanner.rs"
    - "desktop-app/crates/modorid-discovery/src/ipv6.rs"
    - "desktop-app/crates/modorid-discovery/src/fallback.rs"
    - "desktop-app/crates/modorid-discovery/src/btleplug_adapter.rs"
  key_links:
    - "`modorid-discovery` reuses `modorid_transport::TransportSecurityMode` and `modorid_transport::BoxFuture` without modifying any Phase 2 file."
    - "Cross-language HKDF-SHA256 formula and `BLE_SERVICE_UUID_LE` match Plan 3.1 `RotatingBleToken` / `BleAdvertisementBuilder` byte-for-byte."
---

# Plan 3.2: `modorid-discovery` Rust Crate (BLE Rotating-Hash Matcher, `BleScanner`, Link-Local IPv6 & Fallback SM)

## Objective
Create the portable `modorid-discovery` crate inside `desktop-app/crates/` providing rotating truncated-hash BLE beacon derivation and constant-time matching, the `BleScanner` trait (default pure-Rust with optional `btleplug-scanner` feature gate), link-local IPv6 `%scope_id` peer resolution, and the `CON-04`-enforcing Wi-Fi Direct -> LAN fallback state machine — fully unit-tested and Clippy-clean on `stable-x86_64-pc-windows-gnu` without requiring Bluetooth hardware.

## Context
Load these files for context:
- `.gsd/SPEC.md` (`CON-02`, `CON-04`)
- `.gsd/REQUIREMENTS.md` (`REQ-10`, `NFR-07`, `NFR-08`)
- `docs/THREAT_MODEL.md` (§3.3 `T-04`, §5.1)
- `desktop-app/Cargo.toml`
- `desktop-app/crates/modorid-transport/src/traits.rs`
- `desktop-app/crates/modorid-transport/src/crypto.rs`

Toolchain notes:
- `rustc`/`cargo` `1.100.1` (`stable-x86_64-pc-windows-gnu`, `clippy`, `rustfmt`) at `$env:USERPROFILE\.cargo\bin`; MSYS2 `gcc` at `C:\msys64\ucrt64\bin`.
- Reuse workspace deps: `hkdf`, `sha2`, `subtle`, `zeroize`, `thiserror`, `tokio`, `tracing`, `serde` (all already declared in `desktop-app/Cargo.toml`!).
- Do NOT run `git commit` or `git branch`; the orchestrator manages branch `feat/level-3-ble-wifidirect` and commits.

## Tasks

<task type="auto">
  <name>Create `modorid-discovery` manifest, `error.rs`, `beacon.rs`, and initial `lib.rs` (HKDF-SHA256 matcher + AD parser + privacy audit)</name>
  <files>
    desktop-app/crates/modorid-discovery/Cargo.toml
    desktop-app/crates/modorid-discovery/src/error.rs
    desktop-app/crates/modorid-discovery/src/beacon.rs
    desktop-app/crates/modorid-discovery/src/lib.rs
  </files>
  <action>
    1. `desktop-app/crates/modorid-discovery/Cargo.toml`:
       - Inherits `version.workspace = true`, `edition.workspace = true`, `license.workspace = true`.
       - `[features]`: `default = []`, `btleplug-scanner = ["dep:btleplug"]`.
       - `[dependencies]`: `hkdf.workspace = true`, `modorid-transport = { path = "../modorid-transport" }`, `serde.workspace = true`, `sha2.workspace = true`, `subtle.workspace = true`, `thiserror.workspace = true`, `tokio.workspace = true`, `tracing.workspace = true`, `zeroize.workspace = true`, and optional `btleplug` (check current crates.io version before pinning — never guess a stale version, and NEVER enable it in `default` features!).
       - Note: do NOT edit `desktop-app/Cargo.toml` unless strictly required (`members = ["crates/*"]` already picks up `modorid-discovery`!).
    2. `src/error.rs`:
       - Secret-free `DiscoveryError` enum (`thiserror::Error`, `T-08` — never embeds raw secrets, emails, MACs, or tokens!):
         - `InvalidSecretLength`
         - `InvalidEpoch`
         - `PlaintextFallbackRefused`
         - `InvalidLinkLocalIpv6(String)`
         - `InvalidStateTransition { current: &'static str, action: &'static str }`
         - `ScannerError(String)`
         - `DiscoveryTimeout`
         - `PeerNotFound`
         - `PrivacyAuditFailed(String)`
    3. `src/beacon.rs`:
       - Canonical constants matching Java `RotatingBleToken` / `BleAdvertisementBuilder` byte-for-byte:
         - `pub const BLE_SERVICE_UUID_STR: &str = "6d6f646f-7269-6431-8000-00805f9b34fb";`
         - `pub const BLE_SERVICE_UUID_LE: [u8; 16] = [0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80, 0x31, 0x64, 0x69, 0x72, 0x6f, 0x64, 0x6f, 0x6d];`
         - `pub const BLE_DOMAIN_TAG: &[u8] = b"modorid-ble-beacon-v1";`
         - `pub const BLE_SECRET_LEN: usize = 32;`
         - `pub const BLE_TOKEN_LEN: usize = 8;`
         - `pub const BLE_ROTATION_WINDOW_SECS: u64 = 300;`
         - `pub const MAX_LEGACY_ADV_BYTES: usize = 31;`
       - `BleDerivationSecret([u8; 32])` deriving `Zeroize`, `ZeroizeOnDrop`; custom `Debug` printing `"[redacted]"` (never leaks secret bytes!); `new(bytes: [u8; 32])`, `as_bytes()`, `wipe()`, `is_zeroized()`.
       - `pub fn epoch_to_bucket(unix_epoch_secs: u64) -> u64 { unix_epoch_secs / BLE_ROTATION_WINDOW_SECS }`.
       - `pub fn derive_ble_token(secret: &BleDerivationSecret, bucket: u64) -> Result<[u8; 8], DiscoveryError>`:
         - `let hk = Hkdf::<Sha256>::new(Some(BLE_DOMAIN_TAG), secret.as_bytes());`
         - `let mut out = [0u8; BLE_TOKEN_LEN];`
         - `hk.expand(&bucket.to_be_bytes(), &mut out)...`
       - `pub fn format_short_token_id(token: &[u8; 8]) -> String` (e.g., `"a1b2-c3d4"` using first 2 + last 2 bytes for safe UI display).
       - `pub fn encode_ble_service_data(token: &[u8; 8]) -> [u8; 29]` (Flags 3 B + `0x21` 128-bit Service Data 26 B).
       - `pub fn parse_ble_service_data(ad_payload: &[u8]) -> Option<[u8; 8]>` (bounds-checked LTV walker checking `0x21`, len `25`, exact `BLE_SERVICE_UUID_LE`; rejects truncated/zero-len/oversized records).
       - `pub fn audit_ad_no_static_pii(ad_payload: &[u8], raw_secret: &[u8; 32], forbidden_markers: &[&str]) -> Result<(), DiscoveryError>` checking `len <= 31`, rejecting AD types `0x08`/`0x09`/`0x0A`/`0xFF`, rejecting any 8-byte slice of `raw_secret`, and rejecting case-insensitive forbidden marker substrings (email, MAC, device name).
       - `PairedBeaconEntry { pub peer_id: String, pub key_fingerprint_hex: String, secret: BleDerivationSecret }` (custom `Debug` omits secret!).
       - `RotatingHashMatcher`: holds `Vec<PairedBeaconEntry>`, implements `match_token(&self, token: &[u8; 8], unix_epoch_secs: u64) -> Option<MatchedBeacon>` scanning ALL entries and ALL valid buckets `[bucket.saturating_sub(1), bucket, bucket.saturating_add(1)]` (skipping underflow cleanly when `bucket == 0`!) using `subtle::ConstantTimeEq` with zero early-return branching!
    4. Create initial `src/lib.rs` declaring `pub mod beacon;` and `pub mod error;` so `cargo check -p modorid-discovery` compiles cleanly right away (Task 2 expands `lib.rs` with the remaining modules and re-exports).

    AVOID: Calling `tokio::time::Instant` directly inside pure matching logic (accept `unix_epoch_secs: u64` explicitly so tests stay 100% deterministic!), adding static MAC/email fields, or storing non-zeroized secret slices.
    USE: Workspace `hkdf::Hkdf::<sha2::Sha256>`, `subtle::ConstantTimeEq`, `zeroize::{Zeroize, ZeroizeOnDrop}`, and strict AD bounds checks.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo check --manifest-path desktop-app/Cargo.toml -p modorid-discovery
  </verify>
  <done>`Cargo.toml`, `error.rs`, `beacon.rs`, and initial `lib.rs` resolve in the workspace and `cargo check -p modorid-discovery` exits 0 with zero errors.</done>
</task>

<task type="auto">
  <name>Implement `scanner.rs`, `ipv6.rs`, `fallback.rs`, optional `btleplug_adapter.rs`, and `lib.rs`</name>
  <files>
    desktop-app/crates/modorid-discovery/src/scanner.rs
    desktop-app/crates/modorid-discovery/src/ipv6.rs
    desktop-app/crates/modorid-discovery/src/fallback.rs
    desktop-app/crates/modorid-discovery/src/btleplug_adapter.rs
    desktop-app/crates/modorid-discovery/src/lib.rs
  </files>
  <action>
    1. `src/scanner.rs`:
       - `pub const DEFAULT_DISCOVERY_SLO: Duration = Duration::from_secs(3);` (`NFR-07`).
       - `BleAdvertisement { pub token: [u8; 8], pub rssi: Option<i16>, pub observed_at: Instant }` — strictly NO MAC address, NO device name, NO email (`CON-02`)!
       - `DiscoveredPeer { pub peer_id: String, pub rotating_hash_hex: String, pub short_token_id: String, pub key_fingerprint_hex: String, pub rssi: Option<i16>, pub observed_at: Instant }`.
       - `pub trait BleScanner: Send`: uses `modorid_transport::BoxFuture` (`start_scan`, `next_advertisement`, `stop_scan` — zero `async-trait` proc-macro dep!).
       - `MockBleScanner`: deterministic queue backed by `tokio::sync::Mutex<VecDeque<(Duration, BleAdvertisement)>>` allowing simulated arrival delays (e.g., 250 ms matching beacon, non-paired noise beacons first, > 3 s timeout case!).
       - `DiscoveryService`: `discover_paired_peer(&self, scanner: &mut dyn BleScanner, matcher: &RotatingHashMatcher, now_epoch_secs: u64, timeout: Duration) -> Result<DiscoveredPeer, DiscoveryError>`:
         - Starts scan, loops with `tokio::time::timeout` deadline ignoring unmatched/unknown beacons, stops scan cleanly on BOTH match and timeout/error, returns `DiscoveryTimeout` if `timeout` elapses before a paired rotating hash matches!
    2. `src/ipv6.rs`:
       - `pub const DEFAULT_MIRROR_PORT: u16 = 27183;`
       - `pub fn is_link_local_ipv6(ip: &Ipv6Addr) -> bool` checking `(ip.segments()[0] & 0xFFC0) == 0xFE80` (`fe80::/10` exact per RFC 4291!).
       - `pub fn parse_link_local_v6_peer(input: &str, default_port: u16, scope_lookup: impl Fn(&str) -> Option<u32>) -> Result<SocketAddrV6, DiscoveryError>`:
         - Supports `[fe80::1%12]:27183`, `[fe80::1%wlan0]:27183`, `fe80::1%12`, `fe80::1%wlan0` (and rejects `port == 0`, non-link-local `2001:db8::1`, `::1`, `ff02::1`, missing/empty/zero scope ID, non-IPv6 inputs!).
         - Resolves numeric scope ID directly (`u32`, must be `> 0`) or delegates interface names (e.g., `wlan0`, `Wi-Fi Direct Virtual Adapter`) to `scope_lookup`.
       - `PeerEndpointResolver` trait + `StaticPeerResolver` returning `PeerEndpoint { addr: SocketAddr, lane: TransportLane, security_mode: TransportSecurityMode }` while validating `CON-04`!
    3. `src/fallback.rs`:
       - `#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] #[serde(rename_all = "snake_case")]`
       - `pub enum TransportLane { WifiDirectP2p, LanFallback, UsbLoopback }`.
       - `pub enum FallbackReason { None, WifiDirectDisabled, WifiDirectUnsupported, HotspotActive, ChannelMatchUnsupported, ProbeTimeout, P2pGroupFailed }`.
       - `pub enum DiscoveryLaneState { Idle, ScanningBle, PeerFound, ProbingWifiDirect, ConnectedWifiDirect, ConnectedLanFallback, Disconnecting }`.
       - `pub struct LaneSecurityPolicy;` with `pub fn validate(lane: TransportLane, mode: TransportSecurityMode) -> Result<(), DiscoveryError>`:
         - `WifiDirectP2p` and `LanFallback` REQUIRE `TransportSecurityMode::Tls13Pinned` (`CON-04` — returns `Err(DiscoveryError::PlaintextFallbackRefused)` for `LoopbackOnly` or `InsecureLanDevOnly`!).
         - `UsbLoopback` permits `LoopbackOnly` or `Tls13Pinned`, refuses `InsecureLanDevOnly`.
       - `pub struct WifiDirectEnvironment { pub supported: bool, pub enabled: bool, pub hotspot_active: bool, pub sta_frequency_mhz: Option<u32>, pub channel_match_supported: bool }`.
       - `pub struct FallbackStateMachine`: deterministic transitions mirroring Android `WifiDirectFallbackPolicy`:
         - `start_ble_scan()`, `on_peer_found()`, `begin_connect(env, security_mode)`, `on_wifi_direct_ready()`, `on_wifi_direct_failed(reason, lan_security_mode)`, `on_lan_fallback_ready()`, `disconnect()`.
         - Exposes `state()`, `active_lane()`, `fallback_reason()`, `target_frequency_mhz()`, `active_security_mode()`.
    4. `src/btleplug_adapter.rs`:
       - Strictly gated behind `#[cfg(feature = "btleplug-scanner")]` (in `lib.rs`, `#[cfg(feature = "btleplug-scanner")] pub mod btleplug_adapter;`).
       - Thin adapter implementing `BleScanner` over `btleplug::api::{Central, Manager, Peripheral, ScanFilter}` filtering for `BLE_SERVICE_UUID_STR`, extracting only the 8-byte service data slice + RSSI (explicitly discarding static MAC/local name before returning `BleAdvertisement` per `CON-02`!).
       - Note: if `btleplug` pulls WinRT crates that fail on `stable-x86_64-pc-windows-gnu`, document the exact compiler diagnostic cleanly inside `btleplug_adapter.rs` / Cargo comment and provide the feature-gated trait contract cleanly WITHOUT breaking default workspace builds!
    5. `src/lib.rs`:
       - Re-exports all public modules/types cleanly with crate-level rustdoc summarizing `CON-02`, `CON-04`, and `NFR-07`.

    AVOID: Returning raw MAC addresses or device names from `BleScanner`, allowing `InsecureLanDevOnly` on `WifiDirectP2p` or `LanFallback`, or breaking default `windows-gnu` builds with unconditional `btleplug` deps.
    USE: Pure-Rust default build, constant-time token matching, `CON-04` fail-closed guards, and clean `BoxFuture` trait pattern matching `modorid-transport`.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo check --manifest-path desktop-app/Cargo.toml -p modorid-discovery
  </verify>
  <done>`modorid-discovery` compiles cleanly with default features on `stable-x86_64-pc-windows-gnu` with zero errors.</done>
</task>

<task type="auto">
  <name>Add comprehensive unit tests across `beacon.rs`, `scanner.rs`, `ipv6.rs`, and `fallback.rs` + Clippy gate</name>
  <files>
    desktop-app/crates/modorid-discovery/src/beacon.rs
    desktop-app/crates/modorid-discovery/src/scanner.rs
    desktop-app/crates/modorid-discovery/src/ipv6.rs
    desktop-app/crates/modorid-discovery/src/fallback.rs
  </files>
  <action>
    Add `#[cfg(test)] mod tests` to each module covering:
    1. `beacon.rs`:
       - Verify `derive_ble_token` for `secret = 0x00..=0x1F`, `bucket = 5_887_194` matches Python's RFC 5869 HKDF-SHA256 output (cross-check printed token!).
       - Verify window boundary rotation (`1_766_158_499` vs `1_766_158_500`), `+-1` bucket skew acceptance, `+-2` bucket rejection, `bucket = 0` underflow safety, and 1-bit secret mismatch rejection.
       - Verify `BleDerivationSecret` `Debug` output is `"[redacted]"` and `wipe()` sets all 32 bytes to `0x00`.
       - Verify `encode_ble_service_data` is 29 bytes (`<= 31`), round-trips `parse_ble_service_data`, rejects bad UUID/truncated/oversized AD, and `audit_ad_no_static_pii` catches `0x09` name, `0x0A` TX power, `0xFF` manufacturer data, email, MAC, and raw secret slices.
    2. `scanner.rs`:
       - Paired beacon arriving after 2 unknown noise beacons within 100 ms matches cleanly (`elapsed <= 3 s`, `NFR-07`) and invokes `stop_scan()`.
       - Only unmatched noise beacons exceeding timeout returns `Err(DiscoveryError::DiscoveryTimeout)` and invokes `stop_scan()`.
       - Verify `DiscoveredPeer` exposes only opaque `peer_id`, `rotating_hash_hex`, `short_token_id`, `key_fingerprint_hex`, `rssi`, `observed_at` (zero MAC/email/name/secret).
    3. `ipv6.rs`:
       - Accepts `[fe80::1%12]:27183`, `[fe80::1%wlan0]:27183`, `fe80::1%12`, preserving exact `scope_id` and port.
       - Rejects `2001:db8::1`, `::1`, `ff02::1`, `[fe80::1]:27183` (missing scope), `[fe80::1%0]:27183`, port `0`, and `192.168.1.5`.
    4. `fallback.rs`:
       - Wi-Fi Direct channel-matched connect when enabled, no hotspot, STA frequency `5180`.
       - Automatic transition to `ConnectedLanFallback` on `WifiDirectDisabled`, `HotspotActive`, `ChannelMatchUnsupported`, and `ProbeTimeout`.
       - `PlaintextFallbackRefused` when `LoopbackOnly` or `InsecureLanDevOnly` is attempted on `WifiDirectP2p` or `LanFallback` (`CON-04`).
       - Invalid state transitions rejected cleanly without mutating state.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-discovery -- --nocapture
    cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-discovery --all-targets -- -D warnings
  </verify>
  <done>All `modorid-discovery` unit tests pass 100%, Rust token matches Python HKDF-SHA256 byte-for-byte, and `cargo clippy -p modorid-discovery --all-targets -- -D warnings` exits 0.</done>
</task>

## Must-Haves
- [ ] `modorid-discovery` builds cleanly inside the `desktop-app/` workspace with default features on `windows-gnu` (zero BT hardware required).
- [ ] HKDF-SHA256 BLE beacon derivation, 300 s rotation, `+-1` skew tolerance, constant-time matching, AD parsing, and privacy audit pass 100%.
- [ ] `BleScanner` + `MockBleScanner` + `DiscoveryService` prove paired discovery `<= 3 s` (`NFR-07`) with optional `btleplug-scanner` feature gate cleanly isolated.
- [ ] Link-local IPv6 `%scope_id` parser and `CON-04`-enforcing Wi-Fi Direct -> LAN fallback state machine pass all unit tests and `clippy -D warnings`.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Zero modifications to Phase 2 `modorid-transport` files
- [ ] Report exact `modorid-discovery` test count, verified golden HKDF vector, and `btleplug-scanner` feature status in execution summary
