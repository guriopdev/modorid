# Modorid Release Signing & Artifact Verification Guide

This runbook defines how **Modorid** manages release signing credentials, executes key rotation and compromise recovery, and enables users to verify published release artifacts via `SHA-256` checksums and Android APK signatures.

> **Product & Repo:** **Modorid** — [`https://github.com/guriopdev/modorid`](https://github.com/guriopdev/modorid) (local checkout folder names may differ).
> **CI Workflow:** [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)
> **Release Verifier:** [`scripts/verify-release.py`](../scripts/verify-release.py)

---

## 1. Core Principles (Zero Secrets in Git)

1. **Never commit signing material or credentials to Git.**
   - Forbidden files: `.jks`, `.keystore`, `.pem`, `.key`, `.pfx`, `.p12`, `.env`, `.env.*`, `local.properties`, and `google-services.json`.
   - Core secret extensions (`.jks`, `.keystore`, `.pem`, `.key`, `.env`, `.env.*`, `local.properties`, `google-services.json`) are excluded by [`.gitignore`](../.gitignore). Do **not** store `.pfx` or `.p12` certificates inside the repository working tree either (keep them strictly outside the repo and confirm `.gitignore` coverage before saving any cert locally).
   - Enforcement: run `python3 scripts/verify-release.py scan-secrets --include-history` (or `python` on Windows when it resolves to Python 3.x) before pushing or cutting any release tag.
2. **Store CI signing keys exclusively in GitHub Secrets.**
   - Use a protected GitHub Environment named `release` with **required reviewers** enabled for `v*` tag deployments so release secrets are never exposed to pull requests or untrusted forks.
3. **Decode secrets only into `$RUNNER_TEMP` and always clean up.**
   - `.github/workflows/ci.yml` decodes base64 keystores/certificates strictly into `$RUNNER_TEMP` (never inside `$GITHUB_WORKSPACE`), passes file paths via environment variables, and removes decoded key files in an `if: always()` cleanup step.
4. **Never fall back to debug keystores or hardcoded passwords on tagged releases.**
   - If required release secrets are absent on a `v*` tag, the release signing step must fail closed (or remain clearly marked as unsigned/prerelease) rather than silently substituting a debug key or embedded password literal.
5. **Hardware-backed & zero-secret parity.**
   - Release supply-chain hygiene complements runtime security invariants (`CON-01`..`CON-04`) documented in [`docs/THREAT_MODEL.md`](THREAT_MODEL.md).

---

## 2. GitHub Secrets Inventory

Every secret name below must match [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) character-for-character. All values use placeholder descriptions only — never paste real secrets into docs, issues, or commit messages.

### Android APK Release Signing (Required for Signed Public APKs)

| Secret Name | Format / Value | Purpose | Required When |
| :--- | :--- | :--- | :--- |
| `ANDROID_KEYSTORE_BASE64` | Single-line Base64 encoding of PKCS#12 `.jks` / `.keystore` | Release signing keystore decoded to `$RUNNER_TEMP` | Cutting a signed Android `.apk` release |
| `ANDROID_KEYSTORE_PASSWORD` | Strong random passphrase (`<KEYSTORE_PASSWORD>`) | Unlocks the PKCS#12 keystore | Cutting a signed Android `.apk` release |
| `ANDROID_KEY_ALIAS` | Key alias string (`<KEY_ALIAS>`) | Selects the signing key entry inside the keystore | Cutting a signed Android `.apk` release |
| `ANDROID_KEY_PASSWORD` | Strong random passphrase (`<KEY_PASSWORD>`) | Unlocks the key entry (on PKCS#12, typically matches keystore password) | Cutting a signed Android `.apk` release |

### Tauri Updater & Bundle Signing (Optional Until Auto-Updater Ships)

| Secret Name | Format / Value | Purpose | Required When |
| :--- | :--- | :--- | :--- |
| `TAURI_SIGNING_PRIVATE_KEY` | Contents of Tauri signer private key (`<TAURI_PRIVATE_KEY>`) | Signs Tauri updater artifacts and release manifests | Enabling signed Tauri updater bundles |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | Passphrase protecting the signer key (`<TAURI_PRIVATE_KEY_PASSWORD>`) | Unlocks `TAURI_SIGNING_PRIVATE_KEY` during CI build | Enabling signed Tauri updater bundles |

### Windows Authenticode Signing (Optional Until Public Windows Launch)

| Secret Name | Format / Value | Purpose | Required When |
| :--- | :--- | :--- | :--- |
| `WINDOWS_CERTIFICATE` | Single-line Base64 `.pfx` (or EV cloud-signing credential reference) | Code-signs `.msi` / `.exe` installers to prevent SmartScreen warnings | Public signed Windows releases |
| `WINDOWS_CERTIFICATE_PASSWORD` | Passphrase protecting the `.pfx` (`<WINDOWS_CERT_PASSWORD>`) | Unlocks `WINDOWS_CERTIFICATE` during Authenticode signing | Public signed Windows releases |

### macOS Developer ID & Notarization (Optional Until Public macOS Launch)

| Secret Name | Format / Value | Purpose | Required When |
| :--- | :--- | :--- | :--- |
| `APPLE_CERTIFICATE` | Single-line Base64 Developer ID Application `.p12` | Code-signs `.app` / `.dmg` binaries | Public signed/notarized macOS releases |
| `APPLE_CERTIFICATE_PASSWORD` | Passphrase protecting the `.p12` (`<APPLE_CERT_PASSWORD>`) | Imports `APPLE_CERTIFICATE` into temporary CI keychain | Public signed/notarized macOS releases |
| `APPLE_SIGNING_IDENTITY` | Common name string (e.g., `Developer ID Application: <NAME> (<TEAM_ID>)`) | Selects exact signing identity for `codesign` | Public signed/notarized macOS releases |
| `APPLE_ID` | Apple Developer account email (`<APPLE_ID_EMAIL>`) | Authenticates `notarytool` submission | Public notarized macOS releases |
| `APPLE_PASSWORD` | App-specific password (`<APPLE_APP_SPECIFIC_PASSWORD>`) | Authenticates `notarytool` (never your primary Apple password) | Public notarized macOS releases |
| `APPLE_TEAM_ID` | 10-character Apple Team ID (`<APPLE_TEAM_ID>`) | Identifies developer team during signing and notarization | Public notarized macOS releases |

> **Note on user-provisioned `google-services.json`:** `google-services.json` is intentionally gitignored and **not** required for Gradle compilation (`com.google.gms.google-services` is not applied unconditionally in `android-app/build.gradle.kts`). If you add OAuth client config in a fork or private release build, supply it via a secure CI step into `$RUNNER_TEMP` or keep it strictly local.

---

## 3. Generating, Encoding & Uploading Signing Keys

Keep all generated key files in an encrypted directory **outside** the Modorid repository (for example, `~/modorid-secrets/` or `$env:USERPROFILE\modorid-secrets\`). Passwords are entered interactively so they never enter shell history or CI logs.

### 3.1 Generate the Android Release Keystore (PKCS#12, RSA 4096)

**PowerShell:**

```powershell
$SecretsDir = Join-Path $env:USERPROFILE "modorid-secrets"
New-Item -ItemType Directory -Path $SecretsDir -Force | Out-Null

keytool -genkeypair `
  -v `
  -storetype PKCS12 `
  -keystore (Join-Path $SecretsDir "modorid-release.keystore") `
  -alias modorid-release `
  -keyalg RSA `
  -keysize 4096 `
  -validity 9125
```

**Bash (Linux / macOS):**

```bash
mkdir -p "$HOME/modorid-secrets"
chmod 700 "$HOME/modorid-secrets"

keytool -genkeypair \
  -v \
  -storetype PKCS12 \
  -keystore "$HOME/modorid-secrets/modorid-release.keystore" \
  -alias modorid-release \
  -keyalg RSA \
  -keysize 4096 \
  -validity 9125
```

Immediately store **two** offline encrypted backups of the keystore file and its password/alias (for example, in a password manager vault and an encrypted offline hardware drive). Losing the Android release keystore prevents issuing in-place upgrades to existing installs unless APK Signature Scheme v3 rotation lineage was prepared in advance.

### 3.2 Base64-Encode Without Newlines (Clipboard Only — Do Not Print to Terminal)

**PowerShell (copies single-line Base64 directly to clipboard):**

```powershell
$KeystorePath = Join-Path $env:USERPROFILE "modorid-secrets\modorid-release.keystore"
[Convert]::ToBase64String([IO.File]::ReadAllBytes($KeystorePath)) | Set-Clipboard
Write-Host "Base64 copied to clipboard (not printed). Clear clipboard after pasting into GitHub Secrets."
```

To encode a Windows `.pfx` or macOS `.p12`, replace `$KeystorePath` with the path to `<WINDOWS_CERT_FILE>.pfx` or `<APPLE_CERT_FILE>.p12`.

**Bash (Linux — GNU coreutils `base64`):**

```bash
base64 -w 0 "$HOME/modorid-secrets/modorid-release.keystore" > "$HOME/modorid-secrets/keystore.b64"
chmod 600 "$HOME/modorid-secrets/keystore.b64"
# Copy keystore.b64 into GitHub Secrets, then securely delete the temp text file:
rm -f "$HOME/modorid-secrets/keystore.b64"
```

**macOS (BSD `base64` outputs a single line by default):**

```bash
base64 -i "$HOME/modorid-secrets/modorid-release.keystore" | tr -d '\n' | pbcopy
```

Clear your clipboard after pasting into GitHub Secrets.

### 3.3 Generate Tauri Signer Keys (When Enabling Auto-Updater)

When Tauri CLI tooling and the `tauri-app` feature are enabled, generate an Ed25519 updater signing keypair outside the repository:

```bash
cargo tauri signer generate -w "$HOME/modorid-secrets/modorid-tauri.key"
```

Put the **public key** (`modorid-tauri.key.pub`) in Tauri updater configuration, and store the **private key** contents plus passphrase in `TAURI_SIGNING_PRIVATE_KEY` and `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`. Never commit `modorid-tauri.key`.

### 3.4 Upload Secrets to GitHub

**Option A — GitHub Web UI (recommended, no CLI required):**

1. Open `https://github.com/guriopdev/modorid/settings/environments` and create or select the `release` environment (enable **Required reviewers**).
2. Under **Environment secrets** (or **Settings -> Secrets and variables -> Actions -> Repository secrets**), add each secret name from Section 2 with its exact spelling.
3. Never echo secret values in workflow logs or debug scripts.

**Option B — GitHub CLI (`gh`, optional):**

If `gh` is installed and authenticated (`gh auth status`), pipe values from stdin rather than passing them on the command line:

```bash
# Android signing secrets (reads value securely from stdin/file)
gh secret set ANDROID_KEYSTORE_BASE64 --env release < "$HOME/modorid-secrets/keystore.b64"
gh secret set ANDROID_KEYSTORE_PASSWORD --env release
gh secret set ANDROID_KEY_ALIAS --env release
gh secret set ANDROID_KEY_PASSWORD --env release

# Optional desktop signing secrets (set only when launching signed platform installers)
gh secret set TAURI_SIGNING_PRIVATE_KEY --env release < "$HOME/modorid-secrets/modorid-tauri.key"
gh secret set TAURI_SIGNING_PRIVATE_KEY_PASSWORD --env release
```

For `WINDOWS_CERTIFICATE`, `WINDOWS_CERTIFICATE_PASSWORD`, and `APPLE_*`, follow the same stdin pattern with the exact secret names listed in Section 2.

---

## 4. Key Rotation, Backup & Compromise Recovery Playbook

### 4.1 Scheduled Rotation Policy

| Credential | Recommended Cycle | Notes |
| :--- | :--- | :--- |
| Android release keystore | Yearly review; rotate only with APK Signature Scheme v3 lineage | **Important:** Changing an APK's signing certificate without v3 rotation lineage breaks in-place upgrades on Android (users must uninstall and reinstall, losing paired keys). |
| Tauri signer key | 12–24 months | Ship a transitional release trusting both old and new public keys before retiring the old key. |
| Windows Authenticode cert | Per CA certificate validity (1–3 years) | Renew before expiry; timestamp every signed binary (RFC 3161) so existing releases stay trusted after cert expiration. |
| macOS Developer ID / app-specific password | Per Apple certificate validity (5 years for Developer ID; yearly review for app-specific password) | Revoke old app-specific passwords at `appleid.apple.com` after rotating `APPLE_PASSWORD`. |

#### Android APK Signature Scheme v3 Rotation Lineage

When intentionally rotating the Android signing key while preserving in-place upgrades on Android 9+ (API 28+):

1. Generate a new keystore (`<NEW_KEYSTORE>`) using Section 3.1.
2. Produce a signed lineage file linking the old key to the new key using Android Build Tools `apksigner rotate`:

   ```bash
   apksigner rotate \
     --out "$HOME/modorid-secrets/modorid-lineage" \
     --old-signer --ks "$HOME/modorid-secrets/old-release.keystore" --ks-key-alias <OLD_KEY_ALIAS> \
     --new-signer --ks "$HOME/modorid-secrets/new-release.keystore" --ks-key-alias <NEW_KEY_ALIAS>
   ```

3. Keep signing with both v2 (for API 26–27 compatibility, since `minSdk = 26`) and v3 + `--lineage` as appropriate until old clients transition. Test in-place upgrade over an older signed APK before publishing.

### 4.2 Renewal of Desktop Code-Signing Certificates

- **Windows Authenticode:** Obtain the renewed `.pfx` (or update cloud HSM/EV signing credentials), Base64-encode outside the repo, replace `WINDOWS_CERTIFICATE` and `WINDOWS_CERTIFICATE_PASSWORD` in GitHub Secrets, and verify a signed test installer with `signtool verify /pa /v <installer>`.
- **macOS Developer ID:** Export the renewed `.p12` from Keychain Access, replace `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, and (if changed) `APPLE_SIGNING_IDENTITY`, regenerate `APPLE_PASSWORD` if needed, and verify notarization via `xcrun stapler validate <app.dmg>` and `spctl --assess -vv --type install <app.dmg>`.

### 4.3 Suspected Key Compromise Protocol

Execute these steps immediately if **any** signing key, password, or secret may have been exposed (for example, committed to a branch, printed in a CI log, or stolen from a laptop):

1. **Freeze & Revoke Immediately:**
   - Remove or overwrite the compromised secret(s) in GitHub Secrets (`release` environment and repository scope).
   - Cancel any in-flight release workflows.
   - Revoke exposed Windows Authenticode / Apple Developer ID certificates with the issuing CA / Apple Developer Portal, and revoke compromised Apple app-specific passwords.
2. **Yank / Mark Compromised Releases:**
   - Delete or mark affected GitHub Release assets and tag as compromised/deprecated so users do not install them.
3. **Rotate Credentials & Establish Clean Trust:**
   - Generate fresh Android keystore, Tauri keypair, or platform certificates offline.
   - For Android, treat compromised keys as untrusted: rotate lineage (if applicable) or publish a clean re-signed APK with explicit reinstall notice explaining why the signing certificate SHA-256 fingerprint changed.
4. **Audit Git History & CI Logs:**
   - Run `python3 scripts/verify-release.py scan-secrets --include-history`.
   - If a secret entered Git history, purge it using `git filter-repo` (coordinate force-push with all contributors) and inspect prior CI workflow logs; delete leaked log runs.
5. **Publish Security Advisory & Fresh Checksums:**
   - Publish a clear advisory listing affected versions, compromised certificate fingerprints, clean replacement release versions, and a freshly generated `SHA256SUMS.txt`.

---

## 5. Current Build Tooling Prerequisites (Honest Status)

Modorid documents its exact current CI/build capabilities transparently rather than overstating unprovisioned tooling:

| Artifact / Target | Current Status in Repository | Prerequisites Before Final Signed Release Binary |
| :--- | :--- | :--- |
| `mirror-helper.jar` & `android-app.jar` (DEX bundles) | Verified directly via `javac --release 17 -Xlint:all -Werror` + Android Build Tools `d8 --min-api 26` | Already runnable in CI and locally with JDK 17+ and Android SDK (`platforms/android-34`, `build-tools/36.0.0`). |
| Signed Android APK (`dev.modorid.app`) | `android-app/build.gradle.kts` declared (`minSdk = 26`, `compileSdk = 34`, AGP `8.13.2`), **no Gradle wrapper committed yet** | Commit `android-app/gradlew` + `gradle/wrapper/*`, use AGP-compatible **JDK 17 or 21** (host JDK `26.0.1` does not target AGP 8.x), configure `signingConfigs.release` reading `ANDROID_KEYSTORE_*` environment variables (never hardcoded), and provision the 4 `ANDROID_KEYSTORE_*` GitHub Secrets. |
| Desktop CLI & Rust crates (`desktop-app/`) | Builds, tests, and passes `clippy -- -D warnings` on Rust toolchain (Windows GNU / cross-platform) | Optional `ffmpeg-hw` feature requires FFmpeg development libraries for hardware GPU decode binaries. |
| Bundled Tauri desktop installers (`.msi`, `.exe`, `.dmg`, `.AppImage`) | `desktop-app/src-tauri/` runs with optional `--features tauri-app` off by default | Enable `--features tauri-app` after adding `build.rs` (`tauri-build`), app icons, WebView2/GTK/Cocoa system deps, and (for signed public launch) `TAURI_SIGNING_*`, `WINDOWS_*`, or `APPLE_*` secrets. |

Until those prerequisites and hardware checks in [`docs/LEVEL1_CHECKLIST.md`](LEVEL1_CHECKLIST.md)–[`docs/LEVEL5_CHECKLIST.md`](LEVEL5_CHECKLIST.md) are complete, CI verifies all compile/test/lint/DEX gates cleanly without faking signed store binaries.

---

## 6. Verifying Published Release Artifacts (`SHA-256` & `apksigner`)

Always download release artifacts and `SHA256SUMS.txt` directly from the official GitHub Releases page:

`https://github.com/guriopdev/modorid/releases`

**Do not install any binary if its computed `SHA-256` hash does not match `SHA256SUMS.txt`.**

### 6.1 Cross-Platform Script Verification (Recommended)

From the repository root (with downloaded artifacts and `SHA256SUMS.txt` placed in `<RELEASE_DIR>`):

```bash
python3 scripts/verify-release.py verify-checksums <RELEASE_DIR> --manifest <RELEASE_DIR>/SHA256SUMS.txt --strict
```

On Windows PowerShell (use your Python 3 executable path if bare `python` hits the Microsoft Store WindowsApps alias):

```powershell
python scripts/verify-release.py verify-checksums <RELEASE_DIR> --manifest <RELEASE_DIR>\SHA256SUMS.txt --strict
```

### 6.2 Native OS `SHA-256` Verification

**Windows (PowerShell):**

```powershell
Get-FileHash -Algorithm SHA256 .\<ARTIFACT_FILE>
Get-Content .\SHA256SUMS.txt
```

Compare the uppercase/lowercase hex `Hash` value from `Get-FileHash` character-for-character against the matching line in `SHA256SUMS.txt`.

**Linux (`sha256sum`):**

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

**macOS (`shasum`):**

```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

*(When checking the full downloaded directory containing every artifact in the manifest, omit `--ignore-missing`.)*

### 6.3 Android APK Signature Verification (`apksigner`)

Verify the APK signature integrity and compare its signing certificate `SHA-256` digest against the official fingerprint published on the GitHub Release notes (available in Android SDK `build-tools/<VER>/apksigner`):

```bash
apksigner verify --verbose --print-certs <MODORID_APP.apk>
```

Confirm:

- `Verifies` succeeds with no error.
- `Verified using v2 scheme (APK Signature Scheme v2): true` (and `v3` when enabled).
- `Signer #1 certificate SHA-256 digest` matches the official release fingerprint across upgrades.

### 6.4 Desktop Installer Signature Verification (Once Code-Signed)

- **Windows:** `signtool verify /pa /v <MODORID_INSTALLER.exe>` (or `.msi` Properties → Digital Signatures).
- **macOS:** `spctl --assess -vv --type install <MODORID.dmg>` and `codesign --verify --deep --strict --verbose=2 <Modorid.app>`.
