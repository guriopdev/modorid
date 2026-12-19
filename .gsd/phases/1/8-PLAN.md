---
phase: 1
plan: 8
wave: 3
depends_on:
  - 1
  - 3
  - 4
gap_closure: false
files_modified:
  - desktop-app/src-tauri/Cargo.toml
  - desktop-app/src-tauri/tauri.conf.json
  - desktop-app/src-tauri/capabilities/default.json
  - desktop-app/src-tauri/src/lib.rs
  - desktop-app/src-tauri/src/main.rs
  - desktop-app/src-tauri/ui/index.html
autonomous: true
must_haves:
  truths:
    - "`desktop-app/src-tauri/` exists with valid Tauri v2 configuration (`tauri.conf.json`, `capabilities/default.json`, `ui/index.html`) keeping IPC privileges minimal (`core:default` only)."
    - "`src-tauri` Cargo crate genuinely compiles, tests, and passes `clippy -D warnings` on Windows GNU today by gating heavyweight `tauri`/`tauri-build` WebView2 dependencies behind optional feature `tauri-app`."
    - "`SessionController` inside `src-tauri/src/lib.rs` reuses `modorid-protocol`, `modorid-transport`, and `modorid-core` directly and enforces `CON-04` loopback-only defaults plus clean `stop_session` disconnect state transitions."
  artifacts:
    - "desktop-app/src-tauri/Cargo.toml"
    - "desktop-app/src-tauri/tauri.conf.json"
    - "desktop-app/src-tauri/capabilities/default.json"
    - "desktop-app/src-tauri/src/lib.rs"
    - "desktop-app/src-tauri/src/main.rs"
    - "desktop-app/src-tauri/ui/index.html"
  key_links:
    - "`src-tauri/src/lib.rs` links directly against `../crates/{modorid-protocol,modorid-transport,modorid-core}` so Phases 3 and 4 enable full Tauri UI simply by toggling `tauri-app`."
    - "`tauri.conf.json` points `frontendDist` to `ui` and keeps CSP strict (no remote scripts, no arbitrary eval)."
---

# Plan 1.8: `desktop-app/src-tauri/` Clean Tauri v2 Scaffold & Command Bridge

## Objective
Scaffold `desktop-app/src-tauri/` at the exact Blueprint-prescribed path with valid Tauri v2 configuration, minimal capabilities, a strict-CSP status UI shell, and a reusable `SessionController` command bridge wired into `modorid-protocol`, `modorid-transport`, and `modorid-core` — keeping heavy WebView2/`tauri` bundling behind optional feature `tauri-app` so default compilation and tests run fast and cleanly on Windows GNU today.

## Context
Load these files for context:
- `.gsd/SPEC.md` (`CON-04`; keep keys/TLS/protocol decoding in Rust, never JS frontend!)
- `docs/BLUEPRINT.md` (sections 3 & 7 — `desktop-app/src-tauri/`)
- `docs/THREAT_MODEL.md` (section 1.2 item 6 — Desktop Renderer/UI trust boundary)
- `desktop-app/crates/modorid-transport/src/tcp.rs`

Toolchain notes:
- `desktop-app/Cargo.toml` excludes `src-tauri`, so invoke Cargo with `--manifest-path desktop-app/src-tauri/Cargo.toml`.
- Heavy Tauri/WebView2/`rc.exe` build scripts may fail or stall on Windows GNU without MSVC build tools; gate `tauri` behind optional feature `tauri-app` (default OFF) so the command bridge itself is 100% compiled and unit-tested today!
- Do NOT run `git commit` or `git branch`.

## Tasks

<task type="auto">
  <name>Create `src-tauri/` Tauri v2 config, minimal capabilities, and strict-CSP `ui/index.html`</name>
  <files>
    desktop-app/src-tauri/tauri.conf.json
    desktop-app/src-tauri/capabilities/default.json
    desktop-app/src-tauri/ui/index.html
  </files>
  <action>
    1. Create `desktop-app/src-tauri/tauri.conf.json` (valid Tauri v2 JSON schema fields):
       - `productName`: `"Modorid"`, `version`: `"0.1.0"`, `identifier`: `"dev.modorid.desktop"`.
       - `build.frontendDist`: `"ui"`.
       - `app.windows`: single main window (`title: "Modorid"`, `width: 1280`, `height: 720`, `resizable: true`).
       - `app.security.csp`: `"default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'"` (strict — no remote scripts, no inline eval!).
    2. Create `desktop-app/src-tauri/capabilities/default.json` granting only `"core:default"` permission to `"main"` window (least privilege per `THREAT_MODEL.md` §1.2!).
    3. Create `desktop-app/src-tauri/ui/index.html` — minimal, clean static status shell (no inline `<script>` violating CSP, no secrets/tokens, displays app name + Level 1 status note instructing CLI `--smoke-loopback` / USB mode pending Phase 3/4 Connect UI).

    AVOID: Broad Tauri permissions (`fs:allow-read`, `shell:allow-execute`, `*`) or relaxed CSP (`unsafe-inline`, `unsafe-eval`).
    USE: Least-privilege `core:default` capability and strict `'self'` CSP.
  </action>
  <verify>
    $py = "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe"
    & $py -c "import json; c=json.load(open('desktop-app/src-tauri/tauri.conf.json', encoding='utf-8')); cap=json.load(open('desktop-app/src-tauri/capabilities/default.json', encoding='utf-8')); assert c['identifier']=='dev.modorid.desktop'; assert c['app']['security']['csp']; assert cap['permissions']==['core:default']; print('OK: Tauri configs valid JSON')"
    Test-Path desktop-app/src-tauri/ui/index.html
  </verify>
  <done>`tauri.conf.json` and `capabilities/default.json` parse cleanly with least-privilege permissions and strict CSP, and `ui/index.html` exists.</done>
</task>

<task type="auto">
  <name>Implement feature-gated `src-tauri/` Cargo crate with tested `SessionController` command bridge</name>
  <files>
    desktop-app/src-tauri/Cargo.toml
    desktop-app/src-tauri/src/lib.rs
    desktop-app/src-tauri/src/main.rs
  </files>
  <action>
    1. Create `desktop-app/src-tauri/Cargo.toml` (standalone crate with `name = "modorid-tauri"`):
       - Core deps: `modorid-protocol = { path = "../crates/modorid-protocol" }`, `modorid-transport = { path = "../crates/modorid-transport" }`, `modorid-core = { path = "../crates/modorid-core" }`, `serde` (derive), `serde_json`, `thiserror`.
       - Optional features: `default = []`, `tauri-app = ["dep:tauri"]` (referencing `tauri = { version = "2", optional = true }` — note: keep `tauri` optional and verify Cargo resolves/checks default features cleanly with zero WebView2 compilation!).
    2. Create `desktop-app/src-tauri/src/lib.rs`:
       - Serializable DTOs (`StartSessionRequest { host, port, allow_insecure_lan_dev }`, `SessionStatus { state, protocol_version, target_mode }`, `SessionLifecycleState { Idle, Connecting, Streaming, Stopping }`).
       - `SessionController` (`Mutex`-guarded state machine) exposing clean command methods:
         - `start_session(&self, req: StartSessionRequest) -> Result<SessionStatus, CommandError>`: parses host/port, validates via `modorid_transport::tcp::validate_security(...)` (rejects non-loopback LAN without opt-in!), validates `modorid_core::renderer::validate_nv12_shader()`, transitions `Idle -> Connecting` (rejects double-start cleanly!).
         - `stop_session(&self) -> Result<SessionStatus, CommandError>`: transitions idempotently back to `Idle` (ready to invoke `session.disconnect(DisconnectReason::USER_CLOSED)` when wired to live socket in Phase 3!).
         - `get_session_status(&self) -> SessionStatus`.
       - Behind `#[cfg(feature = "tauri-app")]`: thin `#[tauri::command]` wrappers + `run()` registering `start_session`, `stop_session`, `get_session_status` with `tauri::Builder::default()`.
       - Unit tests verifying: initial `Idle` state, valid `127.0.0.1:27183` transitions to `Connecting`, double-start rejected, non-loopback `192.168.1.5` rejected without opt-in (`CON-04`), `stop_session` resets idempotently, and `SessionStatus` serializes cleanly via `serde_json` without any secret/PII fields.
    3. Create `desktop-app/src-tauri/src/main.rs`: calls `modorid_tauri::run()` under `#[cfg(feature = "tauri-app")]`, otherwise prints clear message pointing to `modorid-desktop --smoke-loopback` and `--features tauri-app` for full WebView2 GUI bundling.

    AVOID: Storing cryptographic keys, raw frames, or OAuth tokens in frontend-returned DTOs or breaking default builds with mandatory WebView2/`rc.exe` deps.
    USE: Pure Rust `SessionController` reusing `modorid-protocol`, `modorid-transport`, and `modorid-core`, with `tauri` cleanly gated under `tauri-app`.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo test --manifest-path desktop-app/src-tauri/Cargo.toml
    cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings
  </verify>
  <done>`cargo test` and `cargo clippy --all-targets -- -D warnings` pass cleanly on `desktop-app/src-tauri/Cargo.toml` with zero warnings and zero WebView2 build errors.</done>
</task>

## Must-Haves
- [ ] `desktop-app/src-tauri/{Cargo.toml,tauri.conf.json,capabilities/default.json,src/lib.rs,src/main.rs,ui/index.html}` exist and validate cleanly.
- [ ] `tauri.conf.json` enforces strict CSP and `capabilities/default.json` grants only `core:default`.
- [ ] `SessionController` reuses `modorid-protocol`, `modorid-transport`, and `modorid-core`, enforcing `CON-04` and passing unit tests + Clippy `-D warnings`.

## Success Criteria
- [ ] Both tasks verified passing
- [ ] Note clearly in summary that full WebView2 GUI bundling (`--features tauri-app`) is pending Windows WebView2/resource-compiler provisioning in Phase 3/4
