---
phase: 3
plan: 5
completed_at: 2026-12-19T16:00:00Z
branch: feat/level-3-ble-wifidirect
status: complete
---

# Summary: Plan 3.5 — Cross-Language BLE Interop Verification, Full Workspace Checks & `docs/LEVEL3_CHECKLIST.md`

## Results
- 2/2 tasks completed and empirically verified.
- Live cross-language HKDF-SHA256 BLE rotating-token parity verified byte-for-byte between Java `dev.modorid.app.CoreAppLogicTest` and Rust `modorid_discovery::derive_ble_token` (`bucket=5887194`, `token=0f0871d250da260d`).
- End-to-end integration test `discovery_flow.rs` passed **2/2** (`0.18s`), covering 29-byte AD framing/audit, 2-window rotation matching amidst 3 noise beacons (`w1_ms=121`, `w2_ms=61`, well inside `<= 3 s` `NFR-07` SLO), scoped link-local IPv6 `[fe80::1%12]:27183` resolution, channel-matched `5180 MHz` Wi-Fi Direct (`TLS13_PINNED`), `HotspotActive` and `P2pGroupFailed` automatic LAN fallback (`TLS13_PINNED`), `CON-04` refusal of `InsecureLanDevOnly` on both lanes, and `BleDerivationSecret::wipe()`.
- Full `desktop-app/` workspace test suite passed **98/98** (0 failed, 0 ignored) and `cargo clippy --workspace --all-targets -- -D warnings` exited `0` (zero regressions across Phases 0–3).
- `modorid-tauri` passed **13/13** (`0.01s`) and `cargo clippy --all-targets -- -D warnings` exited `0` (`0.47s`).
- `docs/LEVEL3_CHECKLIST.md` created with `8` `[x]` host-verified automated checks citing exact session outputs and `9` `[ ]` unchecked real-hardware/external-setup gates (`NFR-07`, BLE sniffer, `CON-01` `google-services.json`, Gradle/JDK 17–21 lint, STA+P2P concurrency, LAN fallback, `NFR-08` `>= 2` chipsets in `docs/CHIPSET_MATRIX.md`, manual browser UI check, and live `QuicSession::connect` + Tauri WebView2 wiring).
- No `git add` or `git commit` executed (orchestrator commits verified files).

## Tasks Completed
| Task | Description | Commit | Status |
|------|-------------|--------|--------|
| 1 | Write `discovery_flow.rs` integration test verifying Java<->Rust BLE vector parity & full discovery-to-fallback flow; run full workspace + `modorid-tauri` tests and Clippy | Pending (orchestrator) | ✅ |
| 2 | Author `docs/LEVEL3_CHECKLIST.md` separating automated host-verified proofs from unchecked real-hardware & external setup gates | Pending (orchestrator) | ✅ |

## Deviations Applied
- In `end_to_end_ble_discovery_ipv6_and_wifi_direct_to_lan_fallback`, `FallbackStateMachine` transitions across three separate `Idle -> ...` cycles (`ConnectedWifiDirect` @ `5180 MHz`, `HotspotActive` -> `ConnectedLanFallback`, and `P2pGroupFailed` during `ProbingWifiDirect` -> `ConnectedLanFallback`) because the state machine's valid API transitions do not allow jumping directly from `ConnectedWifiDirect` to `ConnectedLanFallback`.
- Re-ran `CoreAppLogicTest` (`checks=169`), `CoordinatorTest` (`checks=87`), `jar tf android-app/build/android-app.jar` (`classes.dex`), `node --check desktop-app/src-tauri/ui/app.js`, and the Python `tauri.conf.json` CSP parity check live in this session so every `[x]` claim in `docs/LEVEL3_CHECKLIST.md` is backed by direct session evidence.

## Files Changed
- `desktop-app/crates/modorid-discovery/tests/discovery_flow.rs` — New integration test suite asserting live `EXPECTED_JAVA_BLE_TOKEN` parity against `derive_ble_token`, 29-byte AD round-trip + `audit_ad_no_static_pii`, 2-window mock BLE discovery amidst 3 noise beacons (`<= 3 s`), scoped link-local IPv6 `[fe80::1%12]:27183`, `StaticPeerResolver` + `FallbackStateMachine` (`ConnectedWifiDirect` `5180 MHz`, `HotspotActive`, `P2pGroupFailed`), `CON-04` refusal of `InsecureLanDevOnly` on both lanes, and `BleDerivationSecret::wipe()`.
- `docs/LEVEL3_CHECKLIST.md` — New Level 3 verification checklist matching `docs/LEVEL1_CHECKLIST.md` formatting, with 8 `[x]` host-verified automated proofs and 9 `[ ]` unchecked real-hardware/external-setup gates; internal links validated against `CHIPSET_MATRIX.md`, `THREAT_MODEL.md`, and `LEVEL1_CHECKLIST.md`.

*(Untouched per scope guard: `.gsd/phases/4/`, `.gsd/STATE.md`, `.gsd/ROADMAP.md`, `docs/CHIPSET_MATRIX.md`, `docs/THREAT_MODEL.md`, and pre-existing `android-mirroring-blueprint.md`.)*

## Verification Outputs
1. **Java core & coordinator tests (re-verified live):**
   - `java -cp "android-app/build/classes-core;android-app/build/classes-test" dev.modorid.app.CoreAppLogicTest` — exit `0`:
     ```text
     GOLDEN_BLE_VECTOR bucket=5887194 token=0f0871d250da260d
     CORE_APP_LOGIC_TEST PASSED checks=169
     ```
   - `java -cp "android-app/build/classes-core;android-app/build/classes-android;android-app/build/classes-test" dev.modorid.app.CoordinatorTest` — exit `0`:
     ```text
     COORDINATOR_TEST PASSED checks=87
     ```
   - `jar tf android-app/build/android-app.jar` — exit `0`: `classes.dex` (`30949` bytes from `Get-ChildItem`).
2. **Live Java <-> Rust `discovery_flow` integration test:**
   - Passed `EXPECTED_JAVA_BLE_TOKEN` captured from `CoreAppLogicTest` into `cargo test --manifest-path desktop-app/Cargo.toml -p modorid-discovery --test discovery_flow -- --nocapture` — exit `0`:
     ```text
     Comparing Java token 0f0871d250da260d against Rust...
     RUST_GOLDEN_BLE_VECTOR bucket=5887194 token=0f0871d250da260d
     CROSS_LANG_BLE_PARITY_VERIFIED java=0f0871d250da260d rust=0f0871d250da260d
     END_TO_END_FLOW_OK w1_ms=121 w2_ms=61 v6=[fe80::1%12]:27183 freq=5180
     test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.18s
     ```
3. **Full `desktop-app/` workspace tests & Clippy:**
   - `cargo test --manifest-path desktop-app/Cargo.toml --workspace` — exit `0`; **98 passed; 0 failed; 0 ignored** (all doc-tests `0 passed; 0 failed`):
     - `modorid-core`: `22 passed` (`0.04s`)
     - `modorid-desktop`: `0` unit + `3` `quic_smoke_e2e` (`0.15s`) + `4` `smoke_e2e` (`0.18s`) = `7 passed`
     - `modorid-discovery`: `17` unit (`0.11s`) + `2` `discovery_flow` (`0.19s`) = `19 passed`
     - `modorid-protocol`: `11 passed` (`0.00s`)
     - `modorid-transport`: `26` unit (`0.03s`) + `4` `loopback` (`0.00s`) + `3` `quic_resilience` (`5.65s`) + `6` `quic_security` (`0.15s`) = `39 passed`
   - `cargo clippy --manifest-path desktop-app/Cargo.toml --workspace --all-targets -- -D warnings` — exit `0` (`Finished 'dev' profile ... in 2.33s`; 2 pre-existing unused workspace dependency warnings for `bytes` and `serde_json`).
4. **`modorid-tauri` tests & Clippy:**
   - `cargo test --manifest-path desktop-app/src-tauri/Cargo.toml` — exit `0`; `13 passed; 0 failed; 0 ignored; finished in 0.01s`.
   - `cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings` — exit `0` (`Finished 'dev' profile ... in 0.47s`).
5. **Connect UI syntax & strict CSP parity audit:**
   - `node --check desktop-app/src-tauri/ui/app.js` — exit `0`.
   - Python CSP parity script — exit `0`: `CSP_PARITY_OK: default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'`.
6. **`docs/LEVEL3_CHECKLIST.md` verification:**
   - `Test-Path docs/LEVEL3_CHECKLIST.md` -> `True`; `Select-String` marker count -> `25`.
   - Python link & checkbox check — exit `0`: `LINKS_OK=['CHIPSET_MATRIX.md', 'THREAT_MODEL.md', 'LEVEL1_CHECKLIST.md', 'THREAT_MODEL.md', 'THREAT_MODEL.md', 'CHIPSET_MATRIX.md', 'CHIPSET_MATRIX.md'] checked=8 unchecked=9`.
7. **`git status --short`:**
   - New files from this plan: `desktop-app/crates/modorid-discovery/tests/discovery_flow.rs`, `docs/LEVEL3_CHECKLIST.md` (plus pre-existing `.gsd/phases/3/` and `android-mirroring-blueprint.md`).

## Deferred / Out-of-Scope Notes
- `docs/THREAT_MODEL.md` §3.3 design baseline text cites `Truncate(HMAC-SHA256(...))`, while Plans 3.1 and 3.2 implement RFC 5869 **HKDF-SHA256** (`salt = "modorid-ble-beacon-v1"`, `ikm = secret`, `info = bucket.to_be_bytes()`, `okm = first 8 bytes`). Reconcile threat-model prose in a dedicated docs update.
- All 9 real-hardware and external-setup Level 3 gates remain intentionally unchecked `[ ]` in `docs/LEVEL3_CHECKLIST.md` (`docs/CHIPSET_MATRIX.md` rows remain `Untested`).
- Pre-existing unused workspace dependency warnings (`bytes`, `serde_json`) in `desktop-app/Cargo.toml` remain untouched.

## Suggested Commit Messages
1. `test(phase-3): add discovery_flow integration test verifying Java-Rust BLE parity`
   - Files: `desktop-app/crates/modorid-discovery/tests/discovery_flow.rs`
2. `docs(phase-3): add LEVEL3_CHECKLIST separating automated proofs from hardware gates`
   - Files: `docs/LEVEL3_CHECKLIST.md`
3. (Or single combined commit if preferred by orchestrator:) `test(phase-3): verify Java-Rust BLE interop, workspace tests, and add LEVEL3_CHECKLIST`
