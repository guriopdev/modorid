---
phase: 3
plan: 4
wave: 2
depends_on:
  - 2
gap_closure: false
files_modified:
  - desktop-app/src-tauri/Cargo.toml
  - desktop-app/src-tauri/src/lib.rs
  - desktop-app/src-tauri/ui/index.html
  - desktop-app/src-tauri/ui/styles.css
  - desktop-app/src-tauri/ui/app.js
autonomous: true
must_haves:
  truths:
    - "`modorid-tauri` integrates `modorid-discovery` and exposes minimal non-PII discovery/lane DTOs and commands (`start_ble_scan`, `stop_ble_scan`, `get_discovery_status`, `connect_discovered_peer`) while keeping ALL 8 Phase 1 tests passing and refusing plaintext Wi-Fi Direct / LAN connections (`CON-04`)."
    - "Serialized `DiscoveryStatusDto` JSON strictly omits static MAC addresses, raw emails, static device names, IP addresses, OAuth tokens, and raw BLE derivation secrets (`CON-02`, `T-08`)."
    - "`desktop-app/src-tauri/ui/{index.html,styles.css,app.js}` is 100% CSP-compliant against `tauri.conf.json` (`default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'`): zero inline `<script>`, zero inline `<style>`, zero `style=\"...\"` attributes, zero `on*=` HTML handlers, zero external URLs."
    - "Connect UI displays BLE discovery state, truncated rotating hash ID, transport lane status (`Wi-Fi Direct (STA+P2P)` / `LAN Fallback (Encrypted)` / `USB Loopback`), `TLS 1.3 · Pinned Ed25519` badge, Connect/Disconnect button, and a clearly labeled `DEMO / PREVIEW MODE` banner when opened outside the Tauri backend so browser preview works cleanly with zero errors."
  artifacts:
    - "desktop-app/src-tauri/Cargo.toml"
    - "desktop-app/src-tauri/src/lib.rs"
    - "desktop-app/src-tauri/ui/index.html"
    - "desktop-app/src-tauri/ui/styles.css"
    - "desktop-app/src-tauri/ui/app.js"
  key_links:
    - "`app.js` calls the exact Tauri command names registered in `modorid-tauri::tauri_bridge` (`get_discovery_status`, `start_ble_scan`, `stop_ble_scan`, `connect_discovered_peer`, `stop_session`) when `window.__TAURI__?.core?.invoke` or `window.__TAURI_INTERNALS__?.invoke` exists, and cleanly falls back to labeled Demo/Preview simulation in a standalone browser."
    - "`connect_discovered_peer` validates `LaneSecurityPolicy::validate` from `modorid-discovery` before transitioning `SessionController` to `Connecting` with `SessionSecurityMode::Tls13Pinned`."
---

# Plan 3.4: `modorid-tauri` Discovery Bridge & Strict-CSP Connect UI

## Objective
Wire `modorid-discovery` into `desktop-app/src-tauri/` with zero-PII discovery/lane DTOs and commands, and build the production-clean, strictly CSP-compliant Connect UI (`index.html`, `styles.css`, `app.js`) showing BLE discovery state, truncated rotating hash ID, transport lane status (Wi-Fi Direct / LAN Fallback), Connect/Disconnect controls, and a clearly labeled Demo/Preview mode when opened in a regular browser.

## Context
Load these files for context:
- `desktop-app/src-tauri/tauri.conf.json`
- `desktop-app/src-tauri/Cargo.toml`
- `desktop-app/src-tauri/src/lib.rs`
- `desktop-app/src-tauri/ui/index.html`
- `desktop-app/crates/modorid-discovery/src/lib.rs`
- `desktop-app/crates/modorid-discovery/src/fallback.rs`

Toolchain notes:
- `desktop-app/src-tauri` is excluded from the root Cargo workspace — always pass `--manifest-path desktop-app/src-tauri/Cargo.toml`.
- Keep `default = []` feature (no WebView2/tauri-build requirement on default test runs); update `#[cfg(feature = "tauri-app")]` command registration cleanly.
- `node` is installed (per `.gsd/STATE.md`) for syntax validation (`node --check desktop-app/src-tauri/ui/app.js`).
- Do NOT run `git commit` or `git branch`.

## Tasks

<task type="auto">
  <name>Extend `modorid-tauri` with `modorid-discovery` DTOs, `SessionController` methods, and unit tests</name>
  <files>
    desktop-app/src-tauri/Cargo.toml
    desktop-app/src-tauri/src/lib.rs
  </files>
  <action>
    1. Add `modorid-discovery = { path = "../crates/modorid-discovery" }` to `desktop-app/src-tauri/Cargo.toml` (keep `default = []` and optional `tauri-app` untouched).
    2. In `desktop-app/src-tauri/src/lib.rs`, preserve ALL existing Phase 1 structs, methods, and 8 unit tests unchanged! Add:
       - `DiscoveryScanState` (`Idle`, `Scanning`, `PeerFound`, `Unavailable`), `serde(rename_all = "snake_case")`.
       - `TransportLaneDto` (`WifiDirectP2p`, `LanFallback`, `UsbLoopback`) with `From<modorid_discovery::TransportLane>`.
       - `FallbackReasonDto` (`None`, `WifiDirectDisabled`, `WifiDirectUnsupported`, `HotspotActive`, `ChannelMatchUnsupported`, `ProbeTimeout`, `P2pGroupFailed`) with `From<modorid_discovery::FallbackReason>`.
       - `DiscoveredPeerDto { pub peer_id: String, pub rotating_hash_hex: String, pub short_token_id: String, pub rssi_dbm: Option<i16>, pub lane: TransportLaneDto, pub security_mode: SessionSecurityMode }` — **STRICTLY NO email, NO device name, NO MAC, NO IP address, NO raw BLE secret!**
       - `DiscoveryStatusDto { pub scan_state: DiscoveryScanState, pub peer: Option<DiscoveredPeerDto>, pub fallback_reason: FallbackReasonDto, pub active_lane: Option<TransportLaneDto>, pub protocol_version: u16 }`.
       - Extend `CommandError` with `PeerNotFound` and `PlaintextFallbackRefused`.
       - Add methods on `SessionController`:
         - `start_ble_scan(&self) -> Result<DiscoveryStatusDto, CommandError>` (sets `Scanning` when `Idle`; rejects invalid transitions cleanly!).
         - `stop_ble_scan(&self) -> Result<DiscoveryStatusDto, CommandError>` (resets `Scanning`/`PeerFound` back to `Idle` idempotently).
         - `get_discovery_status(&self) -> DiscoveryStatusDto`.
         - `record_discovered_peer(&self, peer: DiscoveredPeerDto, fallback_reason: FallbackReasonDto) -> Result<DiscoveryStatusDto, CommandError>` (Rust-internal ONLY — NOT exposed as a `#[tauri::command]`, preventing untrusted frontend JS from forging peers! Validates `LaneSecurityPolicy::validate`!).
         - `connect_discovered_peer(&self, peer_id: &str) -> Result<SessionStatus, CommandError>` (checks `state == Idle`, matches `peer_id`, runs `LaneSecurityPolicy::validate`, validates `validate_nv12_shader()`, transitions `Idle -> Connecting` with `target_mode = Some(peer.security_mode)` and `active_lane = Some(peer.lane)`).
         - Ensure `stop_session(&self)` clears `active_lane` cleanly while preserving existing idempotent behavior.
       - In `#[cfg(feature = "tauri-app")] mod tauri_bridge`, register the 4 new `#[tauri::command]` handlers: `start_ble_scan`, `stop_ble_scan`, `get_discovery_status`, `connect_discovered_peer`.
       - Add unit tests verifying:
         - `start_ble_scan` -> `record_discovered_peer` -> `connect_discovered_peer` -> `stop_session` full lifecycle.
         - `connect_discovered_peer` refuses mismatched `peer_id` (`PeerNotFound`) and refuses plaintext `WifiDirectP2p` / `LanFallback` (`PlaintextFallbackRefused`, `CON-04`).
         - `record_discovered_peer` refuses `InsecureLanDevOnly` on `WifiDirectP2p` and `LanFallback`.
         - Serialized `DiscoveryStatusDto` JSON key allowlist contains ONLY approved fields and zero `email`/`mac`/`ip`/`host`/`secret`/`token`/`device_name` keys (`CON-02`, `T-08`).

    AVOID: Exposing `record_discovered_peer` to frontend JS IPC, leaking host IPs/MACs in DTOs, or breaking any of the 8 existing Phase 1 tests.
    USE: `modorid_discovery::LaneSecurityPolicy::validate` directly for `CON-04` enforcement and strict JSON key allowlist assertions in tests.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo test --manifest-path desktop-app/src-tauri/Cargo.toml
    cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings
  </verify>
  <done>All 8 existing Phase 1 tests + all new discovery bridge tests pass 100%, and `cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings` exits 0.</done>
</task>

<task type="auto">
  <name>Build strictly CSP-compliant Connect UI (`index.html`, `styles.css`, `app.js`)</name>
  <files>
    desktop-app/src-tauri/ui/index.html
    desktop-app/src-tauri/ui/styles.css
    desktop-app/src-tauri/ui/app.js
  </files>
  <action>
    Design and build a crisp, refined, dark-mode Continuity-style desktop Connect UI inside `desktop-app/src-tauri/ui/` strictly respecting `tauri.conf.json` CSP (`default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'`):
    1. `index.html`:
       - Keeps exact `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'">`.
       - Links `<link rel="stylesheet" href="styles.css">` and `<script src="app.js" defer></script>`.
       - ZERO inline `<script>`, ZERO inline `<style>`, ZERO `style="..."` attributes, ZERO `on*=` attributes, ZERO external URLs, ZERO password/email inputs (`CON-01`/`CON-02`)!
       - Semantic sections:
         - Header: Modorid title + `v0.3 · Level 3` tag + explicit **Preview/Demo badge** (`#mode-banner`: visible by default only when Tauri backend is absent, labeled `"DEMO / PREVIEW MODE — Not connected to Tauri backend"`).
         - Card 1 — **BLE Proximity Discovery**: status pill (`Idle` / `Scanning` / `Peer Found` / `Unavailable`), signal strength (`RSSI`), **Truncated Rotating Hash ID** (monospace chip + note `"Rotates every 5 min · No email, static MAC, or device name broadcast"`), and `Scan BLE` / `Stop Scan` button.
         - Card 2 — **Encrypted Transport Lane**: active lane badge (`Wi-Fi Direct (STA+P2P)` / `LAN Fallback (Encrypted)` / `USB Loopback` / `Disconnected`), fallback reason indicator (`None` / `Hotspot active` / `Wi-Fi Direct disabled` / `Channel match unsupported`), security posture pill (`TLS 1.3 · Pinned Ed25519` — never plaintext!), and primary `Connect` / `Disconnect` button.
         - Section — **Preview Controls** (`#demo-controls`, hidden automatically when connected to real Tauri backend): buttons letting a human reviewing in a browser test `Simulate Peer Found (Wi-Fi Direct)`, `Simulate Hotspot Fallback (LAN)`, `Simulate Wi-Fi Direct Off (LAN)`, `Rotate Hash Token`, and `Reset` cleanly!
         - Footer: `"Cryptographic keys, TLS 1.3 termination, and BLE matching remain exclusively in the Rust backend."` + subtle error/status aria-live region (`#status-message`).
    2. `styles.css`:
       - System font stack (`"Segoe UI", system-ui, -apple-system, sans-serif`) + monospace stack (`ui-monospace, "Cascadia Code", Consolas, monospace`).
       - Clean dark slate palette with accessible contrast (`>= 4.5:1`), subtle card borders, CSS-class-driven state pills (`.pill-idle`, `.pill-scanning`, `.pill-active`, `.pill-fallback`, `.pill-secure`, `.pill-demo`), responsive grid collapsing gracefully on narrow viewports, subtle animated pulse for active BLE scan (`@media (prefers-reduced-motion: reduce)` respected!).
       - Utility `.is-hidden { display: none; }` so JS never writes inline `element.style.*`!
    3. `app.js`:
       - `'use strict';` IIFE (no global leaks!).
       - Detects Tauri bridge cleanly: `const tauriInvoke = (window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke) || (window.__TAURI_INTERNALS__ && window.__TAURI_INTERNALS__.invoke) || null;`.
       - Uses `textContent` and `classList` ONLY — **ZERO `innerHTML`, ZERO `eval`, ZERO `new Function`, ZERO `element.style.*` assignments!**
       - Real Tauri mode: hides `#mode-banner` and `#demo-controls`, polls/refreshes `get_discovery_status` + `get_session_status` cleanly, wires `Scan`/`Stop Scan` -> `start_ble_scan`/`stop_ble_scan`, `Connect` -> `connect_discovered_peer`, `Disconnect` -> `stop_session`, and renders backend errors safely via `textContent`.
       - Demo / Preview mode (`tauriInvoke === null`): shows `#mode-banner` and `#demo-controls`, clearly marks fake rotating hash IDs (`DEMO` preview label), uses random local hex rotation (`window.crypto.getRandomValues` — zero hardcoded real device data or emails/IPs!), and exercises all UI states interactively with zero network calls or console errors!

    AVOID: Any `innerHTML`, inline script/style/handler, `element.style.*`, external CDN fonts/icons, or misleadingly hiding that browser mode is a demo/preview (also avoid citing literal tokens like `innerHTML`, `.style.`, or `http://` in comments so the static CSP audit stays clean).
    USE: `classList` state toggles, `textContent` updates, exact Tauri command names matching `lib.rs`, and `prefers-reduced-motion` support.
  </action>
  <verify>
    node --check desktop-app/src-tauri/ui/app.js
    @'
import pathlib, re
ui = pathlib.Path("desktop-app/src-tauri/ui")
html = (ui / "index.html").read_text(encoding="utf-8")
css = (ui / "styles.css").read_text(encoding="utf-8")
js = (ui / "app.js").read_text(encoding="utf-8")
assert not re.search(r"<script(?![^>]*\bsrc=)", html, re.I), "inline <script> forbidden"
assert not re.search(r"<style\b", html, re.I), "inline <style> forbidden"
assert not re.search(r"\sstyle\s*=", html, re.I), "inline style= forbidden"
assert not re.search(r"\son[a-z]+\s*=", html, re.I), "inline event handler forbidden"
assert not re.search(r"innerHTML|outerHTML|eval\(|new Function|\.style\.", js), "unsafe DOM/CSP pattern in app.js"
for name, txt in [("html", html), ("css", css), ("js", js)]:
    assert not re.search(r"https?://", txt, re.I), f"external URL forbidden in {name}"
assert "DEMO / PREVIEW" in html.upper(), "demo banner missing"
assert "password" not in html.lower(), "password input forbidden (CON-01)"
for cmd in ["start_ble_scan", "stop_ble_scan", "get_discovery_status", "connect_discovered_peer", "stop_session"]:
    assert cmd in js, f"missing Tauri command {cmd} in app.js"
print("UI CSP & SECURITY AUDIT PASSED")
'@ | & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" -
  </verify>
  <done>`node --check` exits 0 and the strict CSP & security audit script prints `UI CSP & SECURITY AUDIT PASSED` with zero inline JS/CSS/handlers, zero external URLs, zero `innerHTML`/`eval`/`.style.`, zero password fields, and all 5 Tauri commands wired cleanly.</done>
</task>

<task type="auto">
  <name>Cross-check `tauri.conf.json` CSP parity & verify clean frontendDist assets</name>
  <files>
    desktop-app/src-tauri/tauri.conf.json
  </files>
  <action>
    Read `desktop-app/src-tauri/tauri.conf.json` and confirm `build.frontendDist == "ui"` and `app.security.csp` matches `index.html`'s `<meta http-equiv="Content-Security-Policy">` string **byte-for-byte**. Only modify `tauri.conf.json` if there is a mismatch (do NOT weaken CSP!). Confirm `index.html`, `styles.css`, and `app.js` are the only files referenced from `index.html` and all resolve relative to `desktop-app/src-tauri/ui/`.
  </action>
  <verify>
    @'
import json, pathlib, re
cfg = json.loads(pathlib.Path("desktop-app/src-tauri/tauri.conf.json").read_text(encoding="utf-8"))
csp_cfg = cfg["app"]["security"]["csp"]
assert cfg["build"]["frontendDist"] == "ui"
html = pathlib.Path("desktop-app/src-tauri/ui/index.html").read_text(encoding="utf-8")
m = re.search(r'http-equiv="Content-Security-Policy"\s+content="([^"]+)"', html)
assert m and m.group(1) == csp_cfg, f"CSP mismatch: {m.group(1) if m else None} != {csp_cfg}"
assert "'unsafe-inline'" not in csp_cfg and "'unsafe-eval'" not in csp_cfg
print(f"CSP PARITY VERIFIED: {csp_cfg}")
'@ | & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" -
  </verify>
  <done>`tauri.conf.json` and `index.html` share the exact same strict CSP with zero `'unsafe-inline'` or `'unsafe-eval'`, and `frontendDist` points to `ui`.</done>
</task>

## Must-Haves
- [ ] `modorid-tauri` compiles, passes all Phase 1 + Phase 3 tests, passes `clippy -- -D warnings`, and refuses plaintext Wi-Fi Direct / LAN peers (`CON-04`).
- [ ] `DiscoveryStatusDto` serialized JSON contains zero email, MAC, device name, IP, secret, or OAuth token (`CON-02`, `T-08`).
- [ ] Connect UI (`index.html`, `styles.css`, `app.js`) passes `node --check`, strict CSP audit (zero inline JS/CSS/handlers/external URLs), CSP parity with `tauri.conf.json`, and clearly labels Demo/Preview mode when opened directly in a browser.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Record `modorid-tauri` test count and CSP audit output in execution summary
