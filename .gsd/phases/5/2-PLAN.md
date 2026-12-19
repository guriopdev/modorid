---
phase: 5
plan: 2
wave: 1
depends_on: []
gap_closure: false
files_modified:
  - docs/RELEASE_SIGNING.md
  - README.md
autonomous: true
must_haves:
  truths:
    - "`docs/RELEASE_SIGNING.md` documents every GitHub Secret name (`ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`, `TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`, `WINDOWS_CERTIFICATE`, `WINDOWS_CERTIFICATE_PASSWORD`, `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID`), exact base64 encoding & upload commands, zero-commitment rules, key rotation/compromise recovery, Gradle/Tauri signing prerequisite notes, and cross-platform `SHA-256` verification commands (`Get-FileHash`, `sha256sum -c`, `shasum -a 256 -c`, `scripts/verify-release.py`)."
    - "`README.md` replaces the 2-line stub with a complete, accurate, end-to-end first-run onboarding guide enabling a fresh PC + factory-reset Android phone to install, configure Shizuku / Wireless Debugging, pair via Google OAuth 2.0 (token-only) + pinned Ed25519/X25519 keys, connect over BLE / channel-matched Wi-Fi Direct / LAN / USB fallback, operate Level 4 security UX (Biometric Gate, Dark Screen Mode, Abort on Physical Unlock, Opt-In Text Clipboard Sync, Export Sanitized Logs), verify `SHA-256` release checksums, and run every local build/verify command (`REQ-15`, `NFR-11`)."
    - "Zero literal secrets, fake private keys, or misleading claims appear in either document (clearly states current status: direct GitHub Releases / F-Droid distribution, no Google Play Store v1, no password/PIN prompts ever, and honest links to `docs/LEVEL*_CHECKLIST.md` + `docs/RELEASE_SIGNING.md`)."
  artifacts:
    - "docs/RELEASE_SIGNING.md"
    - "README.md"
  key_links:
    - "`README.md` links accurately to `docs/BLUEPRINT.md`, `docs/THREAT_MODEL.md`, `docs/CHIPSET_MATRIX.md`, `docs/RELEASE_SIGNING.md`, `docs/LEVEL1_CHECKLIST.md`..`docs/LEVEL4_CHECKLIST.md`, `docs/LEVEL5_CHECKLIST.md`, `.github/workflows/ci.yml`, and `scripts/verify-release.py`."
    - "`docs/RELEASE_SIGNING.md` secret names match `.github/workflows/ci.yml` (Plan 5.3) character-for-character."
---

# Plan 5.2: Release Signing Guide (`docs/RELEASE_SIGNING.md`) & End-to-End Onboarding `README.md`

## Objective
Author `docs/RELEASE_SIGNING.md` defining the complete GitHub Secrets signing, key rotation, and `SHA-256` artifact verification runbook, and replace the 2-line `README.md` stub with a thorough, accurate end-to-end first-run onboarding guide covering Shizuku / Wireless Debugging setup, pairing, BLE/Wi-Fi Direct/LAN/USB fallback, security/privacy guarantees, local build/test commands, and release checksum verification (`REQ-15`, `NFR-11`).

## Context
Load these files for context:
- `.gsd/SPEC.md` (Vision, Goals, Non-Goals, Security Constraints)
- `.gsd/REQUIREMENTS.md` (`REQ-14`, `REQ-15`, `NFR-11`, `CON-01..CON-04`)
- `docs/BLUEPRINT.md` (§1, §2, §5 Level 5, §6 Distribution Channels)
- `docs/THREAT_MODEL.md` (§2, §4 Key Storage & Rotation, §5 Log Sanitization)
- `docs/CHIPSET_MATRIX.md`
- `android-app/build.gradle.kts` (`dev.modorid.app`, `minSdk = 26`, `compileSdk = 34`, `google-services.json` optional/gitignored, JDK 17/21 note)
- `mirror-helper/build.gradle.kts` (`dev.modorid.helper`, Shizuku `13.1.5`, ADB `app_process` fallback)
- `desktop-app/src-tauri/tauri.conf.json` (`Modorid`, `dev.modorid.desktop`, strict CSP)
- `README.md`

Toolchain / repo facts:
- Remote repo URL is `https://github.com/guriopdev/modorid.git` (product name **Modorid**; note local checkout folder may differ).
- Keep documentation honest: reference `google-services.json` as user-provisioned/gitignored, note current Gradle wrapper / `tauri-app` bundler prerequisites clearly where applicable, and never claim Google Play availability or root requirements.
- Use clear angle-bracket placeholders (`<KEYSTORE_PASSWORD>`, `<64-hex-char Ed25519 public key>`, `<DEVICE_SERIAL>`) — zero secret-like literals!
- Do NOT run `git commit` or `git branch`.

## Tasks

<task type="auto">
  <name>Author `docs/RELEASE_SIGNING.md` covering GitHub Secrets, key rotation & `SHA-256` verification</name>
  <files>
    docs/RELEASE_SIGNING.md
  </files>
  <action>
    Create `docs/RELEASE_SIGNING.md` with clear, actionable sections:

    1. **Core Principles (Zero Secrets in Git):**
       - Never commit `.jks`, `.keystore`, `.pem`, `.key`, `.pfx`, `.p12`, `.env`, `local.properties`, or `google-services.json` (already excluded by `.gitignore` and enforced by `scripts/verify-release.py scan-secrets --include-history`).
       - All CI signing keys live exclusively in **GitHub Repository/Environment Secrets** (recommend a protected `release` environment with required reviewers for `v*` tag deploys).
       - GitHub Actions workflow `.github/workflows/ci.yml` decodes secrets strictly into `$RUNNER_TEMP` (never the repo workspace) and deletes them in an `if: always()` cleanup step.
       - Never fall back to debug keystores or hardcoded passwords on tagged releases.

    2. **Complete GitHub Secrets Inventory Table** (exact names matching Plan 5.3 `.github/workflows/ci.yml`!):
       - **Android APK Release Signing:**
         - `ANDROID_KEYSTORE_BASE64` (base64-encoded PKCS#12 `.jks`/`.keystore` generated via `keytool -genkeypair -storetype PKCS12 -keyalg RSA -keysize 4096 -validity 9125`)
         - `ANDROID_KEYSTORE_PASSWORD`
         - `ANDROID_KEY_ALIAS`
         - `ANDROID_KEY_PASSWORD`
       - **Tauri Updater / Bundle Signing:**
         - `TAURI_SIGNING_PRIVATE_KEY`
         - `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`
       - **Windows Authenticode (SmartScreen, when ready for public launch):**
         - `WINDOWS_CERTIFICATE` (base64 `.pfx` or EV cloud signing reference)
         - `WINDOWS_CERTIFICATE_PASSWORD`
       - **macOS Developer ID + Notarization (Gatekeeper compliance):**
         - `APPLE_CERTIFICATE` (base64 `.p12`)
         - `APPLE_CERTIFICATE_PASSWORD`
         - `APPLE_SIGNING_IDENTITY`
         - `APPLE_ID`
         - `APPLE_PASSWORD` (app-specific password)
         - `APPLE_TEAM_ID`
       - Note clearly which secrets are required before cutting a signed public APK vs. optional platform launch certs.

    3. **Step-by-Step Key Generation & Base64 Encoding Commands** (PowerShell + Bash, no secret echo to shell history/logs!):
       - Generating the Android release keystore (`keytool`) + storing offline backup in a password manager / hardware vault.
       - Base64 encoding without newlines (PowerShell `[Convert]::ToBase64String([IO.File]::ReadAllBytes(...))` piping to `Set-Clipboard`, Bash `base64 -w 0` / macOS `base64`).
       - Generating Tauri signing keys (`cargo tauri signer generate` note).
       - Setting secrets via GitHub UI (`Settings -> Secrets and variables -> Actions`) or optional `gh secret set`.

    4. **Key Rotation, Backup & Compromise Recovery Playbook:**
       - Scheduled rotation policy (Android APK signing note: changing APK signing cert breaks in-place upgrades unless using APK Signature Scheme v3 key rotation — explain `apksigner rotate` lineage + backup discipline!).
       - Desktop Authenticode / Apple Developer ID cert renewal steps.
       - Suspected compromise protocol: immediately revoke affected secret in GitHub Secrets, remove/yank compromised release tag, rotate cert/keystore, re-verify `git log` with `scripts/verify-release.py scan-secrets --include-history`, publish security advisory + fresh `SHA256SUMS.txt`.

    5. **Current Build Tooling Prerequisites (Honest Status):**
       - Clearly document Gradle wrapper (`android-app/gradlew` + JDK 17/21 + release `signingConfigs` reading `ANDROID_KEYSTORE_*` env vars) and `modorid-tauri` (`--features tauri-app`, `build.rs`, `tauri-build`, app icons) required before `release-android` / `release-desktop` produce final signed `.apk`/`.msi`/`.exe`/`.dmg`/`.AppImage` binaries on a `v*` tag.
       - Note `mirror-helper.jar` and `android-app.jar` DEX bundles are built and verified directly on CI via `javac --release 17` + `d8 --min-api 26`.

    6. **Verifying Published Release Artifacts (`SHA-256` + `apksigner`):**
       - PowerShell (`Get-FileHash -Algorithm SHA256`), Linux (`sha256sum -c SHA256SUMS.txt`), macOS (`shasum -a 256 -c SHA256SUMS.txt`), and cross-platform `python3 scripts/verify-release.py verify-checksums <dir> --manifest <dir>/SHA256SUMS.txt --strict`.
       - Android signature verification (`apksigner verify --verbose --print-certs <app.apk>`).
       - Reminder to match published checksums directly against the official GitHub Release page for `https://github.com/guriopdev/modorid/releases`.

    AVOID: Including any literal base64 key blob, example password string that looks real, or pretending unsigned binaries are signed.
    USE: Angle-bracket placeholders (`<KEYSTORE_PASSWORD>`), exact secret names matching Plan 5.3, and copy-pasteable PowerShell + Bash commands.
  </action>
  <verify>
    Test-Path docs/RELEASE_SIGNING.md
    $text = Get-Content docs/RELEASE_SIGNING.md -Raw
    foreach ($secret in @(
      "ANDROID_KEYSTORE_BASE64","ANDROID_KEYSTORE_PASSWORD","ANDROID_KEY_ALIAS","ANDROID_KEY_PASSWORD",
      "TAURI_SIGNING_PRIVATE_KEY","TAURI_SIGNING_PRIVATE_KEY_PASSWORD",
      "WINDOWS_CERTIFICATE","WINDOWS_CERTIFICATE_PASSWORD",
      "APPLE_CERTIFICATE","APPLE_CERTIFICATE_PASSWORD","APPLE_SIGNING_IDENTITY","APPLE_ID","APPLE_PASSWORD","APPLE_TEAM_ID",
      "SHA256SUMS.txt","apksigner verify","verify-checksums"
    )) {
      if (-not $text.Contains($secret)) { throw "Missing required token in RELEASE_SIGNING.md: $secret" }
    }
    Write-Host "docs/RELEASE_SIGNING.md completeness check PASSED"
  </verify>
  <done>`docs/RELEASE_SIGNING.md` exists and contains every required GitHub Secret name, rotation/compromise playbook, tooling prerequisite note, and cross-platform `SHA-256` + `apksigner` verification command.</done>
</task>

<task type="auto">
  <name>Rewrite `README.md` with complete end-to-end onboarding, Shizuku / Wireless Debugging, security model & verification guide</name>
  <files>
    README.md
  </files>
  <action>
    Replace the 2-line `README.md` with a polished, accurate, user-friendly end-to-end onboarding guide structured cleanly so a brand-new user with a clean PC and factory-reset Android phone can follow it from zero to paired mirroring without needing any other doc (`REQ-15`):

    1. **Header & Overview:**
       - **Modorid** — Zero-root, low-latency, Continuity-style Android-to-desktop screen mirroring and control (Windows primary target; portable Rust/Tauri core for macOS/Linux).
       - Feature summary table mapped honestly to Blueprint Levels 0–5 (Protocol, Hardware `MediaCodec` + GPU `wgpu` 1-frame decode, Split-Lane QUIC/TLS 1.3 with pinned keys, BLE rotating-hash discovery + channel-matched Wi-Fi Direct STA+P2P + LAN/USB fallback, Biometric Gate + Dark Screen Mode + Sanitized JSON Logs + Opt-In Text Clipboard Sync, CI/CD & `SHA-256` Checksums).
       - Distribution channels table (`GitHub Releases` + `F-Droid` for Android; `.msi`/`.exe` + `Winget` planned for Windows; `.dmg` + `Homebrew Cask` planned for macOS; `.AppImage`/`.deb` + Linux `udev`/BlueZ permissions note) — explicitly stating **no Google Play Store for v1** due to Shizuku/ADB restrictions.

    2. **System Requirements:**
       - Android 8.0+ (`minSdk = 26`; Android 11+ recommended for on-device Wireless Debugging; Android 13+ for `NEARBY_WIFI_DEVICES` without location permission and native JCA Ed25519; API 26–32 JCA provider note in docs).
       - Desktop: Windows 10/11 (primary), macOS 12+, Linux (BlueZ for BLE + `udev` rules for USB fallback).
       - Radio notes (BLE + Wi-Fi Direct STA+P2P; automatic encrypted LAN/USB fallback if P2P/hotspot unavailable; link to `docs/CHIPSET_MATRIX.md`).

    3. **Install & Verify Downloaded Release (`SHA-256`):**
       - Download latest release from GitHub Releases (`SHA256SUMS.txt` alongside APK + desktop installer).
       - Exact copy-pasteable verification commands for PowerShell (`Get-FileHash`), Linux (`sha256sum -c`), macOS (`shasum -a 256 -c`), and `scripts/verify-release.py verify-checksums`.
       - Short warning: **Do not install if checksum does not match.**

    4. **First-Run Android Setup — Shizuku & Wireless Debugging (Step-by-Step, Zero Root):**
       - Enable **Developer Options** (Settings → About phone → tap *Build number* 7 times).
       - **Option A (Recommended — Shizuku + Wireless Debugging, no PC cable needed after setup):**
         1. Install **Shizuku** from its official GitHub Releases / F-Droid / Play Store.
         2. Enable **Wireless Debugging** in Developer Options (must be on trusted Wi-Fi).
         3. Inside Shizuku → *Pairing* → enter the 6-digit Wireless Debugging pairing code (notification prompt) → return and tap *Start*.
         4. Launch **Modorid** and grant Shizuku permission when prompted (note: Shizuku stops on phone reboot — restart via Wireless Debugging in one tap).
       - **Option B (USB ADB Developer Fallback — `mirror-helper.jar`):**
         - Enable **USB debugging**, authorize host PC, push `mirror-helper.jar` to `/data/local/tmp/`, run `adb forward tcp:27183 tcp:27183`, launch `app_process / dev.modorid.helper.AdbShellMain --host 127.0.0.1 --port 27183`, and connect desktop `modorid-desktop --mode usb --host 127.0.0.1 --port 27183`.
         - Note cleanup command: `adb forward --remove tcp:27183` and `Ctrl-C`.
       - Battery optimization exemption tip (prevents OEM killers from suspending BLE/Wi-Fi Direct while idle).
       - Note on Linux `udev` rules & BlueZ permissions for USB/BLE.

    5. **Initial Pairing & Connection Flow (BLE → Wi-Fi Direct → Fallback):**
       - One-time Google Sign-In via Android Credential Manager (**OAuth 2.0 token only — Modorid NEVER asks for your Google password or phone PIN!**).
       - Out-of-band pairing confirmation pinning long-term Ed25519/X25519 public keys inside `AndroidKeyStore` (StrongBox/TEE) and OS Credential Vault.
       - Proximity discovery: BLE advertises only a rotating truncated HKDF-SHA256 hash (rotates every 5 min; zero email, static name, or static MAC).
       - Connection hierarchy (ALL lanes strictly encrypted with QUIC/TLS 1.3 + pinned keys — **zero plaintext fallback**):
         1. Channel-matched Wi-Fi Direct (STA+P2P — keeps home Wi-Fi internet active!) over scoped link-local IPv6.
         2. Automatic encrypted local LAN fallback (triggered automatically when Wi-Fi Direct is disabled, unsupported, or phone hotspot is active).
         3. USB (`adb forward` + encrypted session).
       - Troubleshooting quick table (BLE not detected, hotspot active, Shizuku stopped after reboot, untrusted-key rejection, `google-services.json` developer setup, dark screen stuck check / power button restore).

    6. **Security & Privacy Guarantees (Non-Negotiable):**
       - Concise bullets mapping `CON-01..CON-04`, per-session `BiometricPrompt` / Windows Hello / Touch ID gate (cancelling blocks startup 100%), Dark Screen Mode with guaranteed restore (disconnect, heartbeat timeout, power button), configurable Abort on Physical Unlock (default ON), opt-in text-only Clipboard Sync (default OFF, max 64 KiB, never logged), rotating sanitized JSON logs + one-click **Export Logs** (allowlist-only, zero tokens/keys/IPs/emails/MACs/clipboard text), and link to `docs/THREAT_MODEL.md`.

    7. **Build From Source & Local Verification Commands:**
       - Exact runnable commands for:
         - FlatBuffers schema check: `python protocol-spec/verify_schemas.py`
         - Rust workspace (`test`, `clippy -- -D warnings`, `fmt --check`)
         - Tauri bridge (`desktop-app/src-tauri/` `test`, `clippy -- -D warnings`, `node --check ui/app.js`)
         - `android-app/` and `mirror-helper/` (noting JDK 17/21 Gradle wrapper requirement vs. current `javac --release 17 -Xlint:all -Werror` + `d8 --min-api 26` verification)
         - Release verification & secret scan (`scripts/test_verify_release.py`, `scripts/verify-release.py scan-secrets --include-history`, `scripts/verify-release.py lint-workflow .github/workflows/ci.yml`)
       - Quick pre-push checklist + Conventional Commits & branch-per-feature note.

    8. **Documentation Index:**
       - Clean table linking to `docs/BLUEPRINT.md`, `docs/THREAT_MODEL.md`, `docs/CHIPSET_MATRIX.md`, `docs/RELEASE_SIGNING.md`, `docs/LEVEL1_CHECKLIST.md` through `docs/LEVEL5_CHECKLIST.md`, `protocol-spec/FRAMING.md`, `.github/workflows/ci.yml`, and `scripts/verify-release.py`.

    AVOID: Overclaiming features that require hardware verification as "certified on all phones", including hardcoded secrets, or omitting the exact `adb forward --remove` / Shizuku reboot note.
    USE: Clear headings, copy-pasteable PowerShell + Bash snippets, exact crate/file names, and honest note of `docs/LEVEL*_CHECKLIST.md` status.
  </action>
  <verify>
    $readme = Get-Content README.md -Raw
    foreach ($phrase in @(
      "Shizuku","Wireless Debugging","Developer Options","adb forward",
      "OAuth 2.0","BiometricPrompt","Dark Screen","Clipboard","Export",
      "Wi-Fi Direct","STA+P2P","LAN fallback","SHA256SUMS.txt","verify-release.py",
      "docs/RELEASE_SIGNING.md","docs/THREAT_MODEL.md","docs/CHIPSET_MATRIX.md","docs/LEVEL5_CHECKLIST.md",
      "Google Play","udev","BlueZ","cargo clippy"
    )) {
      if (-not $readme.Contains($phrase)) { throw "Missing required section/phrase in README.md: $phrase" }
    }
    $lines = (Get-Content README.md).Count
    if ($lines -lt 180) { throw "README.md unexpectedly short: $lines lines" }
    Write-Host "README.md completeness check PASSED ($lines lines)"
  </verify>
  <done>`README.md` covers end-to-end Shizuku / Wireless Debugging setup, USB ADB fallback, pairing, BLE/Wi-Fi Direct/LAN fallback, security & privacy guarantees, `SHA-256` verification, local build/test commands, and links to all project docs with zero secrets.</done>
</task>

## Must-Haves
- [ ] `docs/RELEASE_SIGNING.md` documents every GitHub Secret name, key generation, rotation/compromise recovery, tooling prerequisites, and `SHA-256` / `apksigner` verification commands.
- [ ] `README.md` enables complete first-run setup (Shizuku / Wireless Debugging, ADB fallback, pairing, BLE/Wi-Fi Direct/LAN fallback, security UX, build/verify commands, checksum verification) without relying on undocumented steps (`REQ-15`).
- [ ] Zero secret literals or dishonest claims in either file.

## Success Criteria
- [ ] All 2 tasks verified passing
- [ ] Record line counts and verified required sections in execution summary
