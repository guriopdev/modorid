---
phase: 3
plan: 5
wave: 3
depends_on:
  - 1
  - 2
  - 3
  - 4
gap_closure: false
files_modified:
  - desktop-app/crates/modorid-discovery/tests/discovery_flow.rs
  - docs/LEVEL3_CHECKLIST.md
autonomous: true
must_haves:
  truths:
    - "Integration test `discovery_flow.rs` proves end-to-end discovery -> rotating hash match (<= 3 s SLO) -> AD privacy audit -> link-local IPv6 `%scope_id` resolution -> Wi-Fi Direct to LAN fallback with `CON-04` enforcement AND exact byte-for-byte parity with the Java `RotatingBleToken` golden vector from Plan 3.1."
    - "Full workspace `cargo test --workspace` + `cargo clippy --workspace --all-targets -- -D warnings` (plus `desktop-app/src-tauri`) pass with zero regressions across Phases 0, 1, 2, and 3."
    - "`docs/LEVEL3_CHECKLIST.md` clearly separates host-verified automated proofs (with exact measured outputs/commands) from pending real-hardware/external-setup checks (`[ ]` unchecked: BLE <= 3 s radio scan, BLE sniffer audit, Google Sign-In `google-services.json`, Gradle/JDK 17–21 lint, STA+P2P internet concurrency, hotspot fallback, and >= 2 Wi-Fi chipsets logged into `docs/CHIPSET_MATRIX.md`)."
  artifacts:
    - "desktop-app/crates/modorid-discovery/tests/discovery_flow.rs"
    - "docs/LEVEL3_CHECKLIST.md"
  key_links:
    - "`discovery_flow.rs` validates the exact `GOLDEN_BLE_VECTOR` emitted live by Java `CoreAppLogicTest` (Plan 3.1) against Rust `modorid_discovery::beacon::derive_ble_token` (Plan 3.2)."
    - "`docs/LEVEL3_CHECKLIST.md` cross-references `docs/CHIPSET_MATRIX.md` (keeping all hardware rows `Untested` until real handsets run) and `docs/THREAT_MODEL.md` (`T-04`, `CON-01..CON-04`)."
---

# Plan 3.5: Cross-Language BLE Interop Verification, Full Workspace Checks & `docs/LEVEL3_CHECKLIST.md`

## Objective
Verify byte-for-byte BLE rotating-hash interoperability across Java (`android-app/`) and Rust (`modorid-discovery`), exercise the end-to-end discovery + link-local IPv6 + fallback flow in an integration test, confirm zero regressions across the full Rust workspace and `modorid-tauri`, and author `docs/LEVEL3_CHECKLIST.md` honestly separating automated proofs from real hardware/external setup gates.

## Context
Load these files for context:
- `.gsd/ROADMAP.md` (Phase 3 Level Check)
- `.gsd/REQUIREMENTS.md` (`REQ-09`, `REQ-10`, `NFR-07`, `NFR-08`, `CON-01`, `CON-02`, `CON-03`, `CON-04`)
- `docs/LEVEL1_CHECKLIST.md` (exact formatting style to match)
- `docs/CHIPSET_MATRIX.md` (cross-reference only; do NOT modify!)
- `desktop-app/crates/modorid-discovery/src/lib.rs`
- `android-app/src/test/java/dev/modorid/app/CoreAppLogicTest.java`

Toolchain notes:
- Keep EVERY real-hardware and external-setup checkbox `[ ]` unchecked in `docs/LEVEL3_CHECKLIST.md` — never claim hardware verification without real physical device output!
- Do NOT run `git commit` or `git branch`.

## Tasks

<task type="auto">
  <name>Write `discovery_flow.rs` integration test verifying Java<->Rust BLE vector parity & full discovery-to-fallback flow</name>
  <files>
    desktop-app/crates/modorid-discovery/tests/discovery_flow.rs
  </files>
  <action>
    Write `desktop-app/crates/modorid-discovery/tests/discovery_flow.rs`:
    1. `golden_ble_vector_matches_optional_java_env`:
       - Computes `derive_ble_token` for `secret = [0x00, 0x01, ..., 0x1F]`, `unix_epoch_secs = 1_766_158_200` (bucket `5_887_194`), encodes lowercase hex, prints `RUST_GOLDEN_BLE_VECTOR bucket=5887194 token=<hex>`, checks `encode_ble_service_data` (29 bytes), `parse_ble_service_data` round-trip, and `audit_ad_no_static_pii`.
       - If environment variable `EXPECTED_JAVA_BLE_TOKEN` is set (passed live by our `<verify>` script from running `dev.modorid.app.CoreAppLogicTest`!), asserts **exact byte-for-byte equality**!
    2. `end_to_end_ble_discovery_ipv6_and_wifi_direct_to_lan_fallback`:
       - Simulates an Android peer broadcasting rotated AD frames across 2 windows (bucket `5_887_194` and `5_887_195`) alongside 3 unknown noise beacons.
       - Runs `DiscoveryService::discover_paired_peer` with `MockBleScanner` and asserts detection finishes well inside `DEFAULT_DISCOVERY_SLO` (`<= 3 s`, `NFR-07`), matching the exact opaque `peer_id` and `key_fingerprint_hex`.
       - Resolves `[fe80::1%12]:27183` via `parse_link_local_v6_peer`, walks `FallbackStateMachine` through `ConnectedWifiDirect` (`TLS13_PINNED`, channel-matched `5180 MHz`), simulates `HotspotActive` + `P2pGroupFailed` transitioning automatically to `ConnectedLanFallback` (`TLS13_PINNED`, zero plaintext!), confirms `InsecureLanDevOnly` is refused on both lanes (`CON-04`), and confirms `BleDerivationSecret::wipe()` zeros all 32 bytes.
    3. `full_workspace_verify`:
       - Execute live Java `CoreAppLogicTest` -> capture `GOLDEN_BLE_VECTOR` hex -> pass `EXPECTED_JAVA_BLE_TOKEN` into `cargo test -p modorid-discovery --test discovery_flow -- --nocapture` -> run full `cargo test --workspace` + `cargo clippy --workspace --all-targets -- -D warnings` (plus `modorid-tauri` if not already run in the same turn)!
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    $javaOut = (java -cp "android-app/build/classes-core;android-app/build/classes-test" dev.modorid.app.CoreAppLogicTest) -join "`n"
    if ($javaOut -match "GOLDEN_BLE_VECTOR bucket=5887194 token=([0-9a-f]{16})") { $env:EXPECTED_JAVA_BLE_TOKEN = $Matches[1] } else { throw "Failed to parse Java golden BLE token" }
    Write-Host "Comparing Java token $env:EXPECTED_JAVA_BLE_TOKEN against Rust..."
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-discovery --test discovery_flow -- --nocapture
    cargo test --manifest-path desktop-app/Cargo.toml --workspace
    cargo clippy --manifest-path desktop-app/Cargo.toml --workspace --all-targets -- -D warnings
    cargo test --manifest-path desktop-app/src-tauri/Cargo.toml
    cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings
  </verify>
  <done>`discovery_flow.rs` proves live `Java == Rust` 8-byte HKDF-SHA256 BLE token parity, end-to-end discovery/IPv6/fallback passes, full `desktop-app` workspace + `src-tauri` tests pass 100%, and `cargo clippy --all-targets -- -D warnings` exits 0 on both manifests.</done>
</task>

<task type="auto">
  <name>Author `docs/LEVEL3_CHECKLIST.md` separating automated proofs from real hardware & external setup gates</name>
  <files>
    docs/LEVEL3_CHECKLIST.md
  </files>
  <action>
    Create `docs/LEVEL3_CHECKLIST.md` matching `docs/LEVEL1_CHECKLIST.md` structure and honesty rules:
    1. **Section 1 — Automated Host-Verified Checks (`[x]` ONLY with exact verified commands & real measured outputs from this session!):**
       - `android-app/` Gradle Kotlin DSL scaffold + pure-Java core (`javac --release 17 -Xlint:all -Werror`, `CoreAppLogicTest` check count + exact `GOLDEN_BLE_VECTOR` hex).
       - `android-app/` Android platform wrappers (`AndroidKeyStoreWrapper`, `CredentialManagerAuthHelper`, `BleAdvertiserManager`, `WifiDirectManager`, `DiscoveryCoordinator`) + `CoordinatorTest` check count + `d8.bat --min-api 26` `android-app.jar` size & `classes.dex` confirmation.
       - `modorid-discovery` Rust crate unit tests + `discovery_flow` integration test (Java == Rust HKDF-SHA256 parity, AD privacy audit, `<= 3 s` mock BLE discovery, link-local IPv6 `%scope_id`, `CON-04` fallback SM) + `clippy -- -D warnings`.
       - `modorid-tauri` discovery bridge tests + `clippy -- -D warnings` + full `desktop-app/` workspace test summary (zero Phase 0/1/2 regressions).
       - Connect UI (`desktop-app/src-tauri/ui/{index.html,styles.css,app.js}`): `node --check`, strict CSP audit (zero inline JS/CSS/handlers/external URLs), `tauri.conf.json` CSP parity, and labeled Demo/Preview mode.
    2. **Section 2 — Pending Real Hardware & External Setup Checks (ALL `[ ]` unchecked!):**
       - **`NFR-07` — Real BLE radio discovery `<= 3 s` without manual IP entry** (physical Android phone + PC Bluetooth adapter; document enabling/verifying optional `--features btleplug-scanner` on Windows WinRT/MSVC or compatible toolchain).
       - **`T-04` / `CON-02` — Real BLE sniffer privacy audit** (nRF Connect / Wireshark + BLE capture dongle confirming rotating truncated hash only — zero static email, static name, or static MAC; verify OS BLE Resolvable Private Address rotation per `THREAT_MODEL.md` §3.3).
       - **`CON-01` — Google Sign-In OAuth 2.0 real setup** (create Android OAuth 2.0 Client ID + SHA-1 fingerprint, download gitignored `android-app/google-services.json`, verify Credential Manager returns token only and never prompts for password).
       - **Gradle + JDK 17/21 build & `./gradlew test lint`** (note host JDK 26.0.1 incompatibility with AGP 8.13.2; aligns with Phase 4 lint gate).
       - **Live STA+P2P internet concurrency** (simultaneous home Wi-Fi internet + link-local IPv6 Wi-Fi Direct mirroring using `setGroupOperatingFrequency`, verifying TLS 1.3 encryption in Wireshark).
       - **Live automatic LAN fallback** (disable Wi-Fi Direct and separately enable phone hotspot; confirm automatic transition to encrypted LAN `quinn` + `rustls` TLS 1.3 with zero plaintext packets per `CON-04`).
       - **`NFR-08` — >= 2 distinct Wi-Fi chipsets logged in [docs/CHIPSET_MATRIX.md](CHIPSET_MATRIX.md)** (e.g., Qualcomm + MediaTek, exact `ro.soc.model`, `dumpsys wifi` frequency, `setGroupOperatingFrequency` behavior, `Yes` / `No (LAN fallback)` / `Partial`, and `MediaCodec` latency).
       - **Manual browser visual check** of `desktop-app/src-tauri/ui/index.html` verifying Demo/Preview mode rendering, responsive layout, and zero DevTools console/CSP errors.
       - **Live `QuicSession::connect` + Tauri WebView2 runtime wiring** (connecting real `btleplug-scanner` discovery -> link-local IPv6 Wi-Fi Direct / LAN -> mutual pinned-key `quinn` + `rustls` TLS 1.3 session alongside Phase 4 biometric gate).
    3. Verify internal markdown links point to real files (`CHIPSET_MATRIX.md`, `THREAT_MODEL.md`, `LEVEL1_CHECKLIST.md`) and zero unverified claims or fake hardware numbers appear!
  </action>
  <verify>
    Test-Path docs/LEVEL3_CHECKLIST.md
    Select-String -Path docs/LEVEL3_CHECKLIST.md -Pattern "NFR-07","NFR-08","google-services\.json","CHIPSET_MATRIX\.md","\[ \]","\[x\]" | Measure-Object | Select-Object -ExpandProperty Count
  </verify>
  <done>`docs/LEVEL3_CHECKLIST.md` exists, cites exact measured automated outputs from this session under `[x]`, leaves every real-hardware/external-setup gate unchecked `[ ]`, and references `docs/CHIPSET_MATRIX.md` and `docs/THREAT_MODEL.md` cleanly.</done>
</task>

## Must-Haves
- [ ] Live Java `CoreAppLogicTest` token == Rust `modorid_discovery::beacon::derive_ble_token` token verified byte-for-byte in `discovery_flow.rs`.
- [ ] Full `desktop-app/` workspace tests + `clippy --workspace --all-targets -- -D warnings` pass with zero regressions.
- [ ] `docs/LEVEL3_CHECKLIST.md` clearly separates automated host-verified proofs from unchecked real-hardware/external-setup gates (`NFR-07`, `NFR-08`, BLE sniffer, `google-services.json`, `CHIPSET_MATRIX.md`).

## Success Criteria
- [ ] Both tasks verified passing
- [ ] Zero fabricated hardware measurements anywhere in `docs/LEVEL3_CHECKLIST.md` or `docs/CHIPSET_MATRIX.md`
- [ ] Ready for independent Phase 3 verification (`gsd-verifier`) and branch review
