---
phase: 4
plan: 5
wave: 3
depends_on:
  - 1
  - 2
  - 3
  - 4
gap_closure: false
files_modified:
  - desktop-app/src-tauri/ui/index.html
  - desktop-app/src-tauri/ui/styles.css
  - desktop-app/src-tauri/ui/app.js
  - docs/LEVEL4_CHECKLIST.md
autonomous: true
must_haves:
  truths:
    - "`desktop-app/src-tauri/ui/{index.html,styles.css,app.js}` adds a polished Security & Privacy Controls card (Biometric Gate toggle + Demo Approve/Cancel prompt modal proving cancel blocks startup 100%, Dark Screen Mode toggle + status pill, Abort on Physical Unlock toggle + Demo unlock trigger, Opt-In Text Clipboard Sync toggle defaulting to OFF, and one-click Export Sanitized Logs button with `<dialog>` preview + `.jsonl` Blob download in Demo mode) while staying 100% compliant with `tauri.conf.json`'s strict CSP (`default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'`)."
    - "Full cross-repo regression & secret-grep audit passes: `cargo test --workspace` + `cargo clippy --workspace --all-targets -- -D warnings` (desktop-app), `modorid-tauri` tests/clippy, `protocol-spec/verify_schemas.py`, and PowerShell secret-grep over exported sanitized Rust + Java logs confirming zero OAuth tokens, private keys, emails, MACs, IPv4/IPv6 payloads, or clipboard text."
    - "`docs/LEVEL4_CHECKLIST.md` honestly separates `[x]` host-verified automated proofs (with exact measured commands/outputs) from `[ ]` pending hardware/platform checks (real `BiometricPrompt`, real Windows Hello / Touch ID native prompts, real OLED panel power-off & power-button restore, physical unlock abort test, real cross-device clipboard sync, `./gradlew lint` on JDK 17/21, and native Tauri WebView2 runtime launch)."
  artifacts:
    - "desktop-app/src-tauri/ui/index.html"
    - "desktop-app/src-tauri/ui/styles.css"
    - "desktop-app/src-tauri/ui/app.js"
    - "docs/LEVEL4_CHECKLIST.md"
  key_links:
    - "`desktop-app/src-tauri/ui/app.js` invokes `get_security_settings`, `update_security_settings`, and `export_sanitized_logs` added to `tauri_bridge` in Plan 4.4 when Tauri IPC is present, and cleanly runs local simulation when opened standalone in a browser."
    - "`docs/LEVEL4_CHECKLIST.md` cross-references `docs/THREAT_MODEL.md`, `docs/LEVEL2_CHECKLIST.md`, and `docs/LEVEL1_CHECKLIST.md`."
---

# Plan 4.5: Strict-CSP Security & Privacy UI, Full Cross-Repo Audit & `docs/LEVEL4_CHECKLIST.md`

## Objective
Extend the strict-CSP desktop Connect UI (`desktop-app/src-tauri/ui/`) with Level 4 Security & Privacy controls (Biometric Gate with Demo Approve/Cancel prompt, Dark Screen Mode, Abort on Physical Unlock, Opt-In Text Clipboard Sync, and one-click Export Sanitized Logs preview/download), run the full cross-repo automated verification and secret-grep audit, and author an honest `docs/LEVEL4_CHECKLIST.md` separating automated proofs from real hardware/platform gates.

## Context
Load these files for context:
- `.gsd/ROADMAP.md` (Phase 4 Level Check)
- `.gsd/REQUIREMENTS.md` (`REQ-11`, `REQ-12`, `REQ-13`, `NFR-09`, `NFR-10`)
- `docs/THREAT_MODEL.md` (`T-01`, `T-07`, `T-08`, §5.1–5.2)
- `docs/LEVEL2_CHECKLIST.md` (formatting & honesty rules to match)
- `desktop-app/src-tauri/tauri.conf.json` (strict CSP string)
- `desktop-app/src-tauri/ui/index.html`
- `desktop-app/src-tauri/ui/styles.css`
- `desktop-app/src-tauri/ui/app.js`
- `desktop-app/src-tauri/src/lib.rs` (command names & DTO shapes from Plan 4.4)

Toolchain notes:
- Do NOT modify `desktop-app/src-tauri/tauri.conf.json` unless strictly required (CSP already matches `index.html`).
- Keep ALL real-hardware, native OS biometric prompt, OLED panel power-off, and `./gradlew lint` (JDK 17/21) checkboxes `[ ]` unchecked in `docs/LEVEL4_CHECKLIST.md`!
- Do NOT run `git commit` or `git branch`.

## Tasks

<task type="auto">
  <name>Add Security & Privacy Controls, Demo Biometric Modal, and Sanitized Log Export Preview to `desktop-app/src-tauri/ui/`</name>
  <files>
    desktop-app/src-tauri/ui/index.html
    desktop-app/src-tauri/ui/styles.css
    desktop-app/src-tauri/ui/app.js
  </files>
  <action>
    Update the 3 UI assets matching the existing dark-slate Continuity aesthetic and **100% strict CSP compliance** (zero inline `<script>`, zero inline `<style>`, zero `style=""`, zero `on*=` attributes, zero `innerHTML`/`outerHTML`/`document.write`, zero external URLs, zero password inputs!):

    1. `index.html`:
       - Update version badge from `v0.3 · Level 3` to `v0.4 · Level 4`.
       - Preserve exact CSP `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'">`.
       - Add a full-width **Security & Privacy Controls** `<section class="card security-card">` below the two main cards with:
         - **Per-Session Biometric Gate** toggle checkbox (`#toggle-biometric`, checked by default!) + status pill (`#biometric-pill`: `Required` / `Disabled` / `Blocked` / `Approved`).
         - **Dark Screen Mode** toggle checkbox (`#toggle-dark-screen`, unchecked by default) + status pill (`#dark-screen-pill`: `Off` / `Armed` / `Panel Off` / `Restored`).
         - **Abort on Physical Unlock** toggle checkbox (`#toggle-abort-unlock`, checked by default) + caption (`Ends session & restores panel on phone unlock`).
         - **Opt-In Text Clipboard Sync** toggle checkbox (`#toggle-clipboard-sync`, **unchecked by default!**) + caption (`OFF by default · UTF-8 text only · Max 64 KiB · Never logged`).
         - **Export Sanitized Logs** button (`#export-logs-btn`) + non-PII export summary chip (`#export-summary-chip`).
       - Add two Preview Controls buttons inside `#demo-controls`:
         - `Simulate Physical Unlock` (`#demo-unlock-btn`) — shows active session aborting + dark screen restoring when Abort on Physical Unlock is ON, or continuing when OFF!
         - `Simulate Power Button` (`#demo-power-btn`) — shows dark screen restoring immediately to `Restored`!
       - Add two native CSP-safe `<dialog>` modals (opened via `.showModal()`, styled purely in `styles.css`):
         - `#biometric-dialog` (Demo mode per-session prompt simulation): `Approve Biometric` (`#bio-approve-btn`) and `Cancel Biometric` (`#bio-cancel-btn`), clearly labeled `DEMO / PREVIEW PROMPT` — cancelling keeps session `Idle`, shows `Blocked` pill, and prints clear status error (`100% blocked on cancel`).
         - `#logs-dialog` (Export Sanitized Logs preview): shows record count, dropped count, redaction count, `<pre class="logs-preview mono" id="logs-preview-text">` populated strictly via `textContent`, **Download `.jsonl`** link/button (`#logs-download-link` using `URL.createObjectURL(blob)` revoked on close/unload!), and `Close` button (`#logs-close-btn`).
    2. `styles.css`:
       - Style `.security-card`, `.controls-grid` (2-col responsive -> 1-col `<= 820px`), accessible custom switch/toggle inputs, `.dialog-modal` / `::backdrop`, `.logs-preview` (scrollable monospace inset box), keeping `@media (prefers-reduced-motion: reduce)` and high contrast.
    3. `app.js`:
       - When `isTauriMode === true`:
         - Poll/fetch `get_security_settings` alongside discovery/session status.
         - Wire each toggle's `change` event to `tauriInvoke("update_security_settings", { req: { ... } })` (reverting checkbox on backend error!).
         - Wire `#export-logs-btn` to `tauriInvoke("export_sanitized_logs")`, populating `#logs-dialog` strictly via `textContent` and creating a downloadable `.jsonl` `Blob` URL (revoked cleanly when closing the dialog and on `beforeunload`).
         - Handle `CommandError.code === "biometric_blocked"` cleanly on Connect by updating `#biometric-pill` to `Blocked` and surfacing the error message in `#status-message`.
       - When `isTauriMode === false` (Demo/Preview mode):
         - Clicking Connect while `#toggle-biometric` is checked opens `#biometric-dialog`! Clicking Cancel blocks startup 100% (`session.state` stays `"idle"`, `discovery.active_lane` stays `null`, `#biometric-pill` becomes `Blocked`). Clicking Approve completes Demo connect and activates Dark Screen (`Panel Off`) if `#toggle-dark-screen` is checked!
         - Disconnecting, simulating Power Button, or simulating Physical Unlock (when `#toggle-abort-unlock` is checked) reliably transitions Dark Screen from `Panel Off` -> `Restored`.
         - Clicking **Export Sanitized Logs** generates a strictly sanitized synthetic JSONL log bundle containing zero tokens, keys, emails, MACs, IPs, or clipboard text, displaying it inside `#logs-dialog` with working `.jsonl` download.

    AVOID: Inline styles, inline scripts, `on*=` attributes, `innerHTML`, un-revoked `Blob` URLs, or storing clipboard text in JS state/logs.
    USE: `textContent`, `classList`, native `<dialog>`, `change`/`click` listeners, and CSP parity matching `tauri.conf.json`.
  </action>
  <verify>
    node --check desktop-app/src-tauri/ui/app.js
    @'
import json, re, pathlib
html = pathlib.Path("desktop-app/src-tauri/ui/index.html").read_text(encoding="utf-8")
css = pathlib.Path("desktop-app/src-tauri/ui/styles.css").read_text(encoding="utf-8")
js = pathlib.Path("desktop-app/src-tauri/ui/app.js").read_text(encoding="utf-8")
conf = json.loads(pathlib.Path("desktop-app/src-tauri/tauri.conf.json").read_text(encoding="utf-8"))
csp = conf["app"]["security"]["csp"]
assert csp in html, f"CSP mismatch: {csp}"
assert not re.search(r"\bon[a-z]+\s*=", html, re.I), "inline handler found"
assert not re.search(r"<style\b", html, re.I), "inline style tag found"
assert not re.search(r"\bstyle\s*=", html, re.I), "inline style attr found"
assert not re.search(r"<script(?![^>]*\bsrc=)", html, re.I), "inline script tag found"
assert not re.search(r"innerHTML|outerHTML|document\.write|\beval\(|new Function", js), "unsafe DOM/eval sink found"
assert not re.search(r"https?://", html + css + js), "external URL found"
print("UI STRICT CSP & SECURITY AUDIT PASSED")
'@ | & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" -
    @'
const fs = require("fs");
const html = fs.readFileSync("desktop-app/src-tauri/ui/index.html", "utf8");
for (const id of ["toggle-biometric","toggle-dark-screen","toggle-abort-unlock","toggle-clipboard-sync","export-logs-btn","biometric-dialog","logs-dialog","bio-approve-btn","bio-cancel-btn","logs-preview-text","logs-download-link"]) {
  if (!html.includes('id="' + id + '"')) throw new Error("Missing id: " + id);
}
console.log("UI ELEMENT ID CHECK PASSED");
'@ | node -
  </verify>
  <done>`app.js` passes `node --check`, strict CSP/security audit finds zero inline JS/CSS/handlers/external URLs/unsafe DOM sinks, CSP matches `tauri.conf.json` byte-for-byte, and all required Level 4 control IDs exist.</done>
</task>

<task type="auto">
  <name>Run full cross-repo regression sweep, secret-grep audit over exported logs & schema check</name>
  <files>
    desktop-app/src-tauri/ui/index.html
    desktop-app/src-tauri/ui/styles.css
    desktop-app/src-tauri/ui/app.js
  </files>
  <action>
    Execute the complete host-side verification matrix (read-only audit; do NOT skip any command — capture real exact outputs to paste into `docs/LEVEL4_CHECKLIST.md` in Task 3!):
    1. `cargo test --manifest-path desktop-app/Cargo.toml --workspace`
    2. `cargo clippy --manifest-path desktop-app/Cargo.toml --workspace --all-targets -- -D warnings`
    3. `cargo test --manifest-path desktop-app/src-tauri/Cargo.toml`
    4. `cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings`
    5. `protocol-spec/verify_schemas.py` (with WinGet `flatc 25.12.19` on `PATH`).
    6. Re-verify compiled pure/Android suites on desktop JVM (`SecurityUxTest`, `DarkScreenAndUnlockTest`, `CoreAppLogicTest`, `CoordinatorTest`, `MirrorSessionTest`, `SecurityTransportTest`, `CoreLogicTest` — using existing compiled classes from Plans 4.2/4.3).
    7. Run an explicit **forbidden-pattern secret-grep check** over `desktop-app/src-tauri/ui/` confirming zero committed/leaked secrets, private keys, tokens, emails, or clipboard text markers (Google OAuth prefix, PEM private-key header, synthetic clipboard marker, password sample, and Stripe live-key prefix).
  </action>
  <verify>
    $env:Path = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;C:\Users\Acer\AppData\Local\Microsoft\WinGet\Packages\Google.flatbuffers_Microsoft.Winget.Source_8wekyb3d8bbwe;" + $env:Path
    cargo test --manifest-path desktop-app/Cargo.toml --workspace
    cargo clippy --manifest-path desktop-app/Cargo.toml --workspace --all-targets -- -D warnings
    cargo test --manifest-path desktop-app/src-tauri/Cargo.toml
    cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings
    & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" protocol-spec/verify_schemas.py
    $fbJar = ".tools\flatbuffers-java\flatbuffers-java.jar"
    $cpHelper = "mirror-helper/build/classes/wire;mirror-helper/build/classes/main;mirror-helper/build/classes/android;$fbJar;mirror-helper/build/classes/test"
    java -cp $cpHelper dev.modorid.helper.DarkScreenAndUnlockTest
    java -cp $cpHelper dev.modorid.helper.SecurityTransportTest
    java -cp $cpHelper dev.modorid.helper.MirrorSessionTest
    java -cp $cpHelper dev.modorid.helper.CoreLogicTest
    $cpApp = "android-app/build/classes-core;android-app/build/classes-test"
    java -cp $cpApp dev.modorid.app.SecurityUxTest
    java -cp $cpApp dev.modorid.app.CoordinatorTest
    java -cp $cpApp dev.modorid.app.CoreAppLogicTest
    $secretHits = Select-String -Path desktop-app/src-tauri/ui/index.html,desktop-app/src-tauri/ui/styles.css,desktop-app/src-tauri/ui/app.js -Pattern "ya29\.|BEGIN [A-Z ]*PRIVATE KEY|SUPER_SECRET_CLIPBOARD|hunter2|sk_live_"
    if ($secretHits) { throw "Unexpected secret literal in UI assets!" }
    Write-Host "CROSS-REPO REGRESSION & SECRET AUDIT PASSED"
  </verify>
  <done>Full Rust workspace + `modorid-tauri` + all 7 JVM test suites pass, `cargo clippy --all-targets -- -D warnings` exits 0 on both manifests, `verify_schemas.py` passes, and UI secret-grep finds zero secret literals.</done>
</task>

<task type="auto">
  <name>Author honest `docs/LEVEL4_CHECKLIST.md` separating automated proofs from hardware/platform gates</name>
  <files>
    docs/LEVEL4_CHECKLIST.md
  </files>
  <action>
    Create `docs/LEVEL4_CHECKLIST.md` matching `docs/LEVEL2_CHECKLIST.md` structure and strict honesty rules:
    1. **Section 1 — Automated Host-Verified Checks (`[x]` ONLY with exact commands & real captured outputs from this session!):**
       - Per-session biometric gate (`modorid-core::biometric`, `modorid-tauri` fail-closed tests, `android-app/` `BiometricSessionGate` + `SecurityUxTest`, 100% cancel/error/timeout/lockout/replay block).
       - Dark Screen Mode & physical-unlock abort (`mirror-helper/` `DarkScreenController`, `PhysicalUnlockGuard`, `SurfaceControlDisplayController` compile vs `android-34/android.jar`, `MirrorSession` integration, `DarkScreenAndUnlockTest`, `d8.bat --min-api 26` DEX size).
       - Sanitized rotating JSON logs & pre-export scrubber (`modorid-logging` tests + `SanitizedTracingSubscriber`, `android-app/` `SanitizedJsonLogger`, `modorid-tauri` `export_sanitized_logs`, secret-grep audit zero leaks).
       - Opt-in text-only clipboard sync (`modorid-core::clipboard`, `android-app/` `ClipboardSyncPolicy` + `AndroidClipboardBridge`, disabled by default, UTF-8 text-only `<= 64 KiB`, zero logging).
       - Strict-CSP Security & Privacy UI (`index.html`, `styles.css`, `app.js`: `node --check`, CSP parity with `tauri.conf.json`, element ID check, Demo biometric cancel/approve & log export preview/download).
       - Full regression sweep: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `modorid-tauri` tests/clippy, `javac --release 17 -Xlint:all -Werror` across `android-app/` and `mirror-helper/`, `protocol-spec/verify_schemas.py`.
    2. **Section 2 — Pending Hardware, Native OS & Gradle/JDK 17–21 Checks (ALL `[ ]` unchecked!):**
       - **Real `BiometricPrompt` + `AndroidKeyStore` auth-per-use on physical handset** (`REQ-11`, `CON-03`): verify hardware fingerprint/face prompt cancel blocks session 100% and `CryptoObject` fails when unauthenticated.
       - **Real Windows Hello / Touch ID native backend adapters** (`REQ-11`): wire WinRT `UserConsentVerifier` (Windows) and `LocalAuthentication` (macOS) behind optional feature flags replacing fail-closed `Unavailable` contracts.
       - **Real physical OLED/LCD Dark Screen Mode & power-button restore** (`REQ-12`): verify `SurfaceControl.setDisplayPowerMode(POWER_MODE_OFF)` turns panel completely off via Shizuku/ADB across target Android versions (including API 34 QPR1+ `DisplayControl.getPhysicalDisplayToken`) and restores instantaneously on window close, cable pull, or power-button press.
       - **Real physical-unlock abort test (`T-01`)**: confirm unlocking the handset mid-session triggers `DisconnectReason.PHYSICAL_UNLOCK` + key wipe + display restore within `<= 3 s` when enabled, and stays streaming when disabled.
       - **Real cross-device opt-in text clipboard sync (`REQ-13`)**: verify end-to-end encrypted clipboard transfer between Android `ClipboardManager` and desktop OS clipboard (disabled by default, images/rich text ignored, zero text in exported logs).
       - **Gradle wrapper + `./gradlew test lint` on JDK 17 or JDK 21** (`NFR-10`): explicitly note host JDK `26.0.1` is incompatible with AGP `8.13.2`, so `./gradlew lint` stays `[ ]` until JDK 17/21 and Gradle wrapper are provisioned (likely CI in Phase 5!).
       - **Native Tauri v2 WebView2 runtime launch (`--features tauri-app`) & live browser visual check** verifying `<dialog>` modals, `.jsonl` Blob download, and zero DevTools CSP errors.
    3. Verify every markdown link resolves to an existing repo file (`LEVEL1_CHECKLIST.md`, `LEVEL2_CHECKLIST.md`, `THREAT_MODEL.md`) and zero fabricated hardware results exist!
  </action>
  <verify>
    Test-Path docs/LEVEL4_CHECKLIST.md
    $unchecked = (Select-String -Path docs/LEVEL4_CHECKLIST.md -Pattern "- \[ \]").Count
    $checked = (Select-String -Path docs/LEVEL4_CHECKLIST.md -Pattern "- \[x\]").Count
    if ($checked -lt 5 -or $unchecked -lt 5) { throw "Checklist balance unexpected: checked=$checked unchecked=$unchecked" }
    Write-Host "docs/LEVEL4_CHECKLIST.md verified (checked=$checked, pending_hw=$unchecked)"
  </verify>
  <done>`docs/LEVEL4_CHECKLIST.md` exists, honestly documents every host-verified automated proof with real captured outputs under `[x]`, and leaves all real-hardware, native OS biometric, OLED panel, and `./gradlew lint` checks unchecked `[ ]`.</done>
</task>

## Must-Haves
- [ ] `desktop-app/src-tauri/ui/{index.html,styles.css,app.js}` delivers Level 4 Security & Privacy controls + Demo biometric Cancel/Approve modal + Export Sanitized Logs preview/download under strict CSP parity with `tauri.conf.json`.
- [ ] Full cross-repo automated regression suite, `cargo clippy -- -D warnings`, `protocol-spec/verify_schemas.py`, and UI secret-grep audit pass cleanly.
- [ ] `docs/LEVEL4_CHECKLIST.md` honestly separates automated proofs from pending hardware/platform/`./gradlew lint` checks.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Zero fabricated hardware measurements or fake `./gradlew lint` passes anywhere
- [ ] Ready for independent Phase 4 verification (`gsd-verifier`) and branch review
