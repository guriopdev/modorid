---
phase: 3
plan: 4
completed_at: 2026-12-19T15:55:30Z
duration_minutes: 4
---

# Summary: Plan 3.4 — `modorid-tauri` Discovery Bridge & Strict-CSP Connect UI

## Results
- 3/3 tasks completed
- All verifications passed (`cargo test`, `cargo clippy --all-targets -- -D warnings`, `node --check`, strict CSP & security audit, `tauri.conf.json` CSP parity check, Node DOM/IPC interactive harness, and headless Edge visual screenshot inspection)
- 13/13 `modorid-tauri` unit tests passed in `0.01s` (all 8 Phase 1 tests preserved + 5 new Phase 3 discovery/CON-04/PII tests)
- `desktop-app/src-tauri/ui/{index.html,styles.css,app.js}` is 100% CSP-compliant against `tauri.conf.json`, dark-mode polished, and interactively usable in a standalone browser with an explicit `DEMO / PREVIEW MODE` banner when Tauri IPC is absent
- Zero modifications to `android-app/`, `mirror-helper/`, `.gsd/STATE.md`, `.gsd/ROADMAP.md`, or `desktop-app/src-tauri/tauri.conf.json`
- No `git add` or `git commit` executed (orchestrator commits verified files)

## Tasks Completed
| Task | Description | Commit | Status |
|------|-------------|--------|--------|
| 1 | Extend `modorid-tauri` with `modorid-discovery` DTOs, `SessionController` discovery methods, `tauri_bridge` commands, and 5 unit tests | Pending (orchestrator) | ✅ |
| 2 | Build strictly CSP-compliant dark-mode Connect UI (`index.html`, `styles.css`, `app.js`) with standalone Demo/Preview mode and Tauri IPC wiring | Pending (orchestrator) | ✅ |
| 3 | Cross-check `tauri.conf.json` CSP parity & verify clean `frontendDist` assets | Pending (orchestrator) | ✅ |

## Deviations Applied
- [Rule 2 - Visual Polish] After inspecting the initial headless Edge screenshot (`ui-preview.png`, `1280x860`), tightened `.app-shell`/`.card`/`.demo-panel` spacing, set `.card-heading { flex: 1; min-width: 0; }`, removed `flex-wrap` from `.card-header`, and styled `.btn-accent:disabled` so the `TLS 1.3 · Pinned Ed25519` pill sits cleanly on one row opposite the `Encrypted Transport Lane` heading and the disabled `Connect` button stays crisp and readable. Re-verified with `ui-preview-v2.png` (`1280x800`) and post-polish CSP audit.
- Note: `desktop-app/src-tauri/Cargo.lock` was automatically updated by Cargo when resolving the newly added `modorid-discovery` path dependency (54 transitive crates locked cleanly). `desktop-app/src-tauri/tauri.conf.json` already matched `index.html`'s CSP byte-for-byte and required zero edits.
- Added `From<SessionSecurityMode> for TransportSecurityMode` and `From<TransportLaneDto> for TransportLane` in `desktop-app/src-tauri/src/lib.rs` to delegate directly to `modorid_discovery::LaneSecurityPolicy::validate`.

## Files Changed
- `desktop-app/src-tauri/Cargo.toml` — Added `modorid-discovery = { path = "../crates/modorid-discovery" }`; kept `default = []` and optional `tauri-app` unchanged.
- `desktop-app/src-tauri/Cargo.lock` — Updated by Cargo resolution for `modorid-discovery` and its dependencies.
- `desktop-app/src-tauri/src/lib.rs` — Added `DiscoveryScanState`, `TransportLaneDto`, `FallbackReasonDto`, `DiscoveredPeerDto`, `DiscoveryStatusDto`, `CommandError::{PeerNotFound, PlaintextFallbackRefused}`, `SessionController::{start_ble_scan, stop_ble_scan, get_discovery_status, record_discovered_peer (Rust-internal only), connect_discovered_peer}`, `active_lane` clearing in `stop_session`, 4 `#[tauri::command]` registrations in `tauri_bridge`, and 5 new unit tests while preserving all 8 Phase 1 tests unchanged.
- `desktop-app/src-tauri/ui/index.html` — Rebuilt Connect UI markup keeping exact strict CSP meta tag, `DEMO / PREVIEW MODE` banner, connection pipeline stepper, BLE Proximity Discovery card (RSSI bars, opaque peer ref, rotating truncated hash ID), Encrypted Transport Lane card (`TLS 1.3 · Pinned Ed25519`, fallback reason, session/protocol state), Preview Controls panel, `aria-live` status bar, and footer. Zero inline scripts/styles/handlers, zero external URLs, zero password fields.
- `desktop-app/src-tauri/ui/styles.css` — Dark-slate Continuity-style stylesheet using system font stacks, pure CSS geometric brand/card icons, CSS-class-driven state pills and signal bars, `.is-hidden` utility, responsive collapse (`<= 820px`), pulsing scan dot, and `@media (prefers-reduced-motion: reduce)`.
- `desktop-app/src-tauri/ui/app.js` — Strict IIFE wiring `start_ble_scan`, `stop_ble_scan`, `get_discovery_status`, `connect_discovered_peer` (with `peerId` camelCase arg for Tauri v2), `stop_session`, and `get_session_status` when Tauri IPC is present, cleanly hiding preview chrome; otherwise runs local interactive Demo/Preview simulation using `window.crypto.getRandomValues` via `textContent` and `classList` only.

## Verification Outputs
- `cargo test --manifest-path desktop-app/src-tauri/Cargo.toml` — ✅ Passed (exit 0; `13 passed; 0 failed; 0 ignored; finished in 0.01s`; doc-tests `0 passed; 0 failed`; initial crates.io index sync logged transient slow-transfer retry warnings before succeeding cleanly)
  - Phase 1 (8): `initial_status_is_idle_with_protocol_version`, `start_session_loopback_transitions_to_connecting`, `double_start_is_rejected_without_corrupting_state`, `non_loopback_lan_rejected_without_opt_in_con04`, `non_loopback_lan_allowed_only_with_explicit_dev_opt_in`, `invalid_host_and_zero_port_rejected`, `stop_session_resets_idempotently`, `session_status_serializes_cleanly_without_secrets_or_pii`
  - Phase 3 (5): `discovery_start_record_connect_stop_lifecycle`, `connect_discovered_peer_rejects_mismatch_and_invalid_transitions`, `record_and_connect_refuse_plaintext_on_non_loopback_lanes_con04`, `discovery_dto_conversions_cover_all_variants`, `discovery_status_dto_json_omits_pii_and_secrets`
- `cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings` — ✅ Passed (exit 0; `23.07s`; zero warnings)
- `node --check desktop-app/src-tauri/ui/app.js` — ✅ Passed (exit 0)
- Strict CSP & security audit (Python) — ✅ Passed: `UI CSP & SECURITY AUDIT PASSED` and post-polish `POST-POLISH CSS/HTML/JS CSP AUDIT PASSED`
- `tauri.conf.json` CSP parity & `frontendDist` check (Python) — ✅ Passed:
  - `CSP PARITY VERIFIED: default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'`
  - `FRONTEND DIST ASSETS: ['app.js', 'index.html', 'styles.css']`
  - `HTML ASSET REFS: ['styles.css', 'app.js']`
- Node DOM/IPC interactive harness — ✅ Passed (exit 0): `UI INTERACTIVE HARNESS PASSED (demo + Tauri IPC): get_discovery_status, get_session_status, start_ble_scan, connect_discovered_peer, get_discovery_status, stop_session, get_discovery_status, stop_ble_scan`
- Headless Edge visual check — ✅ Captured and inspected (`C:\Users\Acer\.gemini\antigravity\brain\ee375047-09da-49d5-a4be-51c40fad9fc3\scratch\ui-preview-v2.png`, `161535` bytes at `1280x800`); headers aligned on one line, `TLS 1.3 · Pinned Ed25519` badge crisp, `DEMO / PREVIEW MODE` banner unmistakable, Preview Controls legible, footer sits just below the `800px` viewport fold via clean vertical scroll.
- `git status --short` — confirmed only `M desktop-app/src-tauri/Cargo.lock`, `M desktop-app/src-tauri/Cargo.toml`, `M desktop-app/src-tauri/src/lib.rs`, `M desktop-app/src-tauri/ui/index.html`, `?? desktop-app/src-tauri/ui/app.js`, `?? desktop-app/src-tauri/ui/styles.css`, plus pre-existing `?? .gsd/phases/3/` and `?? android-mirroring-blueprint.md`.

## Deferred / Out-of-Scope Notes
- Full Tauri v2 WebView2 native window launch (`--features tauri-app`, `build.rs` + `tauri-build`) remains scheduled separately from `default = []`.
- Live Rust backend wiring of `DiscoveryService` + `FallbackStateMachine` into `SessionController::record_discovered_peer` awaits hardware/OS integration (with `btleplug-scanner` optional feature).
- Minor polish note: at `1280x800` viewport height the footer sits just below the fold; fits cleanly with minimal scrolling.

## Suggested Commit Messages
1. `feat(phase-3): wire modorid-discovery DTOs and CON-04 commands into modorid-tauri`
   - Files: `desktop-app/src-tauri/Cargo.toml`, `desktop-app/src-tauri/Cargo.lock`, `desktop-app/src-tauri/src/lib.rs`
2. `feat(phase-3): build strict-CSP dark-mode Connect UI with demo preview mode`
   - Files: `desktop-app/src-tauri/ui/index.html`, `desktop-app/src-tauri/ui/styles.css`, `desktop-app/src-tauri/ui/app.js`
3. (Or single combined commit if preferred by orchestrator:) `feat(phase-3): integrate modorid-discovery into modorid-tauri and build strict-CSP Connect UI`
