# Modorid

**Modorid** is a zero-root, low-latency, Continuity-style Android-to-desktop screen mirroring and control app. It combines **BLE rotating-hash discovery**, **channel-matched Wi-Fi Direct (STA+P2P)**, **encrypted split-lane QUIC (TLS 1.3)**, and **hardware `MediaCodec` + GPU decoding** — with Windows as the primary desktop target and a portable Rust/Tauri architecture for macOS and Linux.

> **Repository:** [`https://github.com/guriopdev/modorid`](https://github.com/guriopdev/modorid) (local checkout folder names may differ).
> **Current Status:** Phases 0–4 code and automated checks are complete (unit/integration tests, `clippy -- -D warnings`, FlatBuffers checks, Java/DEX builds, strict-CSP UI). Physical Android hardware checks remain open in [`docs/LEVEL1_CHECKLIST.md`](docs/LEVEL1_CHECKLIST.md)–[`docs/LEVEL4_CHECKLIST.md`](docs/LEVEL4_CHECKLIST.md), and tagged release/signing status is tracked in [`docs/LEVEL5_CHECKLIST.md`](docs/LEVEL5_CHECKLIST.md).

---

## Feature Roadmap & Current Status (Levels 0–5)

| Level | Focus | Key Components | Status |
| :--- | :--- | :--- | :--- |
| **Level 0** | Wire protocol & design | FlatBuffers schemas (`protocol-spec/{video,input,control}.fbs`), `InputEvent` `< 64` B, [`THREAT_MODEL.md`](docs/THREAT_MODEL.md), [`CHIPSET_MATRIX.md`](docs/CHIPSET_MATRIX.md) | Complete |
| **Level 1** | Core mirroring MVP | `mirror-helper/` (Shizuku `13.1.5` / ADB `app_process`, `SurfaceControl`, `MediaCodec` H.264 CBR zero-B-frames, `InputManager`), `desktop-app/` (Rust + `wgpu` 1-frame decode queue) | Code verified (⏳ HW soak/latency + optional `ffmpeg-hw`) |
| **Level 2** | Encrypted split-lane QUIC | `quinn` + `rustls` (`ring`, TLS 1.3 only): Lane A unreliable datagrams (video + IDR request), Lane B reliable stream (input + 2 s heartbeat), pinned Ed25519/X25519 keys, ephemeral `zeroize` | Code verified (⏳ external Wireshark / cable-pull HW checks) |
| **Level 3** | Zero-config discovery & STA+P2P | `android-app/` (Credential Manager OAuth 2.0 token-only, BLE rotating HKDF-SHA256 hash every 5 min, `WifiP2pManager` + `setGroupOperatingFrequency`, LAN fallback), `modorid-discovery` (`btleplug` design) | Code verified (⏳ RF/OAuth/2-chipset HW checks) |
| **Level 4** | Security UX & diagnostic logs | Per-session `BiometricPrompt` / Windows Hello gate, Dark Screen Mode with guaranteed restore, Abort on Physical Unlock (default ON), opt-in text-only Clipboard Sync (default OFF, max 64 KiB), `modorid-logging` sanitized JSON logs + Export Logs | Code verified (⏳ HW biometric/dark-screen + Gradle lint) |
| **Level 5** | CI/CD, signing & onboarding | [`.github/workflows/ci.yml`](.github/workflows/ci.yml), [`scripts/verify-release.py`](scripts/verify-release.py), [`docs/RELEASE_SIGNING.md`](docs/RELEASE_SIGNING.md), this onboarding guide, `SHA256SUMS.txt` | Pipeline & docs (see [`LEVEL5_CHECKLIST.md`](docs/LEVEL5_CHECKLIST.md)) |

---

## Distribution Channels

| Platform | Channel | Notes |
| :--- | :--- | :--- |
| **Android** | **GitHub Releases** + **F-Droid** | Direct APK / F-Droid only — **no Google Play Store for v1**, because Google Play restricts apps relying on Shizuku / ADB shell injection and background screen capture. |
| **Windows** | `.msi` / `.exe` via **GitHub Releases** (+ **Winget** planned) | Primary desktop target; Authenticode signing required for public SmartScreen-clean launches (see [`docs/RELEASE_SIGNING.md`](docs/RELEASE_SIGNING.md)). |
| **macOS** | `.dmg` via **GitHub Releases** (+ **Homebrew Cask** planned) | Portable Rust/Tauri target; Apple Developer ID + notarization documented in [`docs/RELEASE_SIGNING.md`](docs/RELEASE_SIGNING.md). |
| **Linux** | `.AppImage` / `.deb` via **GitHub Releases** | Requires `udev` rules for USB ADB fallback and BlueZ permissions for BLE discovery (see Section 4). |

---

## System Requirements

### Android Phone

- **Android 8.0+ (`minSdk = 26`, `compileSdk = 34`, `targetSdk = 34`)** — **no root required**.
- **Android 11+ recommended** for on-device **Wireless Debugging** (pairs Shizuku without a PC cable).
- **Android 13+ recommended** for `NEARBY_WIFI_DEVICES` without requiring location permission and native JCA Ed25519 support (see API 26–32 JCA provider notes in `android-app/`).
- Hardware **H.264** (`video/avc`) `MediaCodec` encoder supporting CBR, zero B-frames, and low-latency mode.

### Desktop PC

- **Windows 10 / 11** (primary target; DXVA2/D3D12-friendly `wgpu` architecture).
- **macOS 12+** or **Linux** (portable Rust/Tauri architecture; BlueZ required for BLE, `udev` rules for USB fallback).
- Bluetooth Low Energy (BLE) adapter recommended for zero-config proximity discovery; Wi-Fi adapter supporting Wi-Fi Direct / link-local IPv6 for direct P2P (otherwise automatic encrypted LAN or USB fallback is used).

### Radio & Chipset Compatibility

- STA+P2P (keeping home Wi-Fi internet active while running Wi-Fi Direct) depends on handset Wi-Fi firmware and router channel matching. Track empirical results in [`docs/CHIPSET_MATRIX.md`](docs/CHIPSET_MATRIX.md).

---

## Install & Verify a Downloaded Release (`SHA-256`)

Always download binaries and `SHA256SUMS.txt` from the official releases page:

`https://github.com/guriopdev/modorid/releases`

> **Warning:** **Do not install any APK or desktop installer if its `SHA-256` hash does not match `SHA256SUMS.txt`.**

**Windows (PowerShell):**

```powershell
Get-FileHash -Algorithm SHA256 .\<ARTIFACT_FILE>
Get-Content .\SHA256SUMS.txt
```

**Linux (`sha256sum`):**

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

**macOS (`shasum`):**

```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

**Cross-platform release verifier (from repository root):**

```bash
python3 scripts/verify-release.py verify-checksums <RELEASE_DIR> --manifest <RELEASE_DIR>/SHA256SUMS.txt --strict
```

For Android APK certificate verification (`apksigner verify --verbose --print-certs`) and full signing key procedures, see [`docs/RELEASE_SIGNING.md`](docs/RELEASE_SIGNING.md).

---

## First-Run Android Setup — Shizuku & Wireless Debugging (Zero Root)

Modorid uses privileged shell capture (`SurfaceControl` + `MediaCodec`) and input injection (`InputManager`) inside `mirror-helper/` without rooting your phone or modifying system partitions.

### Step 1: Enable Developer Options

1. Open **Settings → About phone**.
2. Tap **Build number** **7 times** until Android confirms Developer Options are enabled (you may be asked for your lock-screen credential by Android itself — Modorid never sees it).
3. Go back to **Settings → System → Developer options** (exact menu path varies by OEM).

### Step 2: Choose Option A (Recommended) or Option B (USB ADB Fallback)

#### Option A — Shizuku + Wireless Debugging (No PC Cable After Setup)

1. Install **Shizuku** from its official GitHub Releases, F-Droid, or Play Store.
2. Connect your phone to a trusted Wi-Fi network.
3. Open **Developer options** and enable **Wireless Debugging**.
4. Open **Shizuku → Pairing**, then tap **Developer options → Wireless Debugging → Pair device with pairing code**.
5. Enter the 6-digit pairing code into the Shizuku notification prompt.
6. Return to **Shizuku** and tap **Start** (confirm Shizuku shows **Running**).
7. Launch **Modorid** (`dev.modorid.app`) and grant Shizuku permission when prompted.

> **Important reboot note:** Android stops Shizuku (and Wireless Debugging) whenever the phone reboots. After a reboot, re-enable **Wireless Debugging** and tap **Start** in Shizuku (no re-pairing needed on the same device unless revoked).

#### Option B — USB ADB Developer Fallback (`mirror-helper.jar`)

Use this developer workflow when running `mirror-helper/` directly over USB with `adb` (Android SDK Platform-Tools):

1. Enable **USB debugging** in **Developer options**, plug the phone into your PC, and tap **Allow** on the host-PC authorization prompt.
2. Verify the phone appears (replace `<DEVICE_SERIAL>` with the printed serial if multiple devices are attached):

   ```bash
   adb devices
   ```

3. Push `mirror-helper.jar` (built via `d8 --min-api 26`, see Build From Source below) and establish loopback forwarding:

   ```bash
   adb -s <DEVICE_SERIAL> push mirror-helper/build/mirror-helper.jar /data/local/tmp/mirror-helper.jar
   adb -s <DEVICE_SERIAL> forward tcp:27183 tcp:27183
   ```

4. Launch `AdbShellMain` on the phone (loopback-only by default, matching `CON-04`):

   ```bash
   adb -s <DEVICE_SERIAL> shell "CLASSPATH=/data/local/tmp/mirror-helper.jar app_process / dev.modorid.helper.AdbShellMain --host 127.0.0.1 --port 27183"
   ```

5. In a second terminal on your PC, connect the desktop client:

   ```bash
   modorid-desktop --mode usb --host 127.0.0.1 --port 27183
   ```

   *(Alternatively, omit step 3's manual `adb forward` and pass `--adb-serial <DEVICE_SERIAL>` to `modorid-desktop` so it establishes and removes the port forward automatically.)*

6. **Cleanup when finished:** Press `Ctrl-C` in both terminals and remove the USB port forward:

   ```bash
   adb -s <DEVICE_SERIAL> forward --remove tcp:27183
   ```

> **Transport note (`CON-04`):** Loopback USB dev mode binds strictly to `127.0.0.1` over the local ADB cable. Wireless sessions (`--mode quic --pinned-key-hex <64-hex-char Ed25519 public key>`) **always** use encrypted QUIC/TLS 1.3 with pinned peer keys — there is no plaintext fallback on Wi-Fi Direct or LAN.

### Step 3: Battery Optimization & Linux Host Permissions

- **Battery optimization (Android):** Set **Modorid** and **Shizuku** to **Unrestricted** battery usage so OEM background killers do not suspend BLE advertising or Wi-Fi Direct setup while the screen is idle.
- **Linux `udev` rules (USB fallback):** Add a non-root `udev` rule matching your phone's USB vendor ID (in `/etc/udev/rules.d/51-android.rules`, mode `0660`, group `plugdev` or `adbusers`), then reload with `sudo udevadm control --reload-rules && sudo udevadm trigger` so `adb` works without `sudo`.
- **Linux BlueZ permissions (BLE discovery):** Ensure the `bluetooth` service is active (`sudo systemctl status bluetooth`), your adapter is powered on, and your user has permission to access BlueZ over D-Bus (no root required on standard desktop sessions with PolicyKit/BlueZ).

---

## Initial Pairing & Connection Flow (BLE → Wi-Fi Direct → Fallback)

### 1. One-Time Pairing & Identity Pinning

1. Launch **Modorid** on Android and desktop.
2. Complete one-time **Google Sign-In** on Android via **Android Credential Manager** (**OAuth 2.0 token only** — Modorid **never** asks for your Google password or phone PIN).
3. Perform out-of-band pairing confirmation on both screens to pin each device's long-term **Ed25519 / X25519 public keys**:
   - Android stores keys inside **`AndroidKeyStore`** (**StrongBox** preferred, **TEE** fallback).
   - Desktop stores keys inside the **OS Credential Vault** (Windows DPAPI-backed Credential Vault primary; macOS Keychain / Linux Secret Service portable adapters).
4. Once paired, unknown or untrusted peer keys are rejected immediately during TLS 1.3 handshake verification.

### 2. Proximity Discovery (BLE Rotating Hash)

- Android broadcasts only a **truncated 8-byte (64-bit) RFC 5869 HKDF-SHA256 rotating hash** that changes every **5 minutes** (`BLE_ROTATION_WINDOW_SECS = 300`).
- **Zero raw email addresses, static device names, or static MAC addresses** are ever broadcast over BLE (relies on OS BLE Resolvable Private Address randomization).
- Desktop detects the matching rotating tag (with clock-skew tolerance), displays a **Connect** button without manual IP entry, and initiates an encrypted session.

### 3. Connection Hierarchy (100% Encrypted QUIC / TLS 1.3)

Every wireless and fallback path uses the exact same `quinn` + `rustls` TLS 1.3 tunnel with pinned keys (**zero plaintext fallback**):

1. **Channel-matched Wi-Fi Direct (STA+P2P, primary):** Reads the phone's current router operating frequency and requests `WifiP2pManager` + `setGroupOperatingFrequency` so single-radio devices keep home Wi-Fi internet active while mirroring over link-local IPv6.
2. **Automatic encrypted local LAN fallback:** Triggered automatically if Wi-Fi Direct is disabled, unsupported by the chipset, or the phone's mobile hotspot is active.
3. **USB fallback (`adb forward`):** Connects over the local USB bridge (manual or `--adb-serial`).

### Troubleshooting Quick Reference

| Symptom | Likely Cause | Fix |
| :--- | :--- | :--- |
| Phone not detected over BLE | Bluetooth off, BlueZ stopped, or battery killer suspended app | Enable Bluetooth on both devices, set Modorid to **Unrestricted** battery, and verify BlueZ is running on Linux. |
| Wi-Fi Direct fails or hotspot is active | Phone hotspot active or chipset lacks STA+P2P concurrency | Turn off mobile hotspot to use Wi-Fi Direct, or let Modorid stay on **automatic encrypted LAN fallback**. Log chipset notes in [`docs/CHIPSET_MATRIX.md`](docs/CHIPSET_MATRIX.md). |
| Shizuku stopped / capture denied | Phone rebooted or Shizuku permission revoked | Re-enable **Wireless Debugging**, tap **Start** in Shizuku, and confirm Modorid has Shizuku permission. |
| `untrusted peer` / handshake rejected | Device unpaired, reinstalled, or wrong `--pinned-key-hex` | Re-run pairing from both devices (or confirm the exact 64-hex-char Ed25519 public key) — Modorid fails closed on key mismatch. |
| Building Android Sign-In from source without OAuth config | `google-services.json` is intentionally gitignored | Compilation works without it (`com.google.gms.google-services` is optional). For live OAuth Sign-In testing, place your own user-provisioned `google-services.json` in `android-app/` (never commit it). |
| Physical phone screen stays dark after unusual exit | Display power state interrupted | Press the physical **power button** to wake/restore the display, or close the desktop window / wait for the 2-second heartbeat timeout — Dark Screen Mode always restores on disconnect, heartbeat timeout, or power press. |

---

## Security & Privacy Guarantees (Non-Negotiable)

Full threat analysis, invariants (`CON-01`..`CON-04`), and key-rotation lifecycles live in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

- **No passwords or PINs ever (`CON-01`):** OAuth 2.0 token only via Credential Manager; local biometrics only for session gating.
- **No PII in BLE or wire schemas (`CON-02`):** Rotating truncated HKDF-SHA256 hash only; zero email, static name, or static MAC fields.
- **Hardware-backed key storage & pinning (`CON-03`):** `AndroidKeyStore` (StrongBox/TEE) and OS Credential Vault; unknown peers rejected immediately; ephemeral session keys wiped (`zeroize`) on teardown.
- **Zero plaintext fallback (`CON-04`):** Wi-Fi Direct, LAN fallback, and QUIC modes all require TLS 1.3 (`ring`, TLS 1.2 disabled) with pinned Ed25519/X25519 keys.
- **Per-session Biometric Gate:** Requires Android `BiometricPrompt` and/or desktop Windows Hello / Touch ID before starting a stream. Cancelling blocks startup **100%**.
- **Dark Screen Mode & Physical Unlock Abort:** Optional physical OLED/LCD screen-off while streaming with guaranteed restoration (disconnect, 2-second heartbeat timeout, or physical power button press). **Abort on Physical Unlock** defaults **ON** to tear down mirroring if someone unlocks the phone in person.
- **Opt-in text-only Clipboard Sync:** Defaults **OFF**, enforces UTF-8 `text/plain` only, capped at **64 KiB** (`65,536` bytes), never supports images/rich media in v1, and is **never logged**.
- **Sanitized rotating JSON logs + Export Logs:** Local allowlist-only JSON logs (`modorid-logging` / Android rotating file logger) strip tokens, keys, IP-sensitive payloads, emails, MACs, and clipboard text. Click **Export Logs** in the desktop UI to save a redacted diagnostic bundle — zero silent telemetry leaves your device.

---

## Build From Source & Local Verification Commands

> **Windows Python note:** On Windows, bare `python` may invoke the Microsoft Store alias stub if Python 3 is not first on `PATH`. Substitute your full Python 3 interpreter path if needed.

### 1. FlatBuffers Wire Schema Check

```bash
python3 protocol-spec/verify_schemas.py
```

### 2. Rust Workspace (`desktop-app/`)

```bash
cargo test --manifest-path desktop-app/Cargo.toml
cargo clippy --manifest-path desktop-app/Cargo.toml --all-targets -- -D warnings
cargo fmt --manifest-path desktop-app/Cargo.toml --check
```

Optional QUIC/TLS 1.3 loopback self-test:

```bash
cargo run --manifest-path desktop-app/Cargo.toml -p modorid-desktop -- --smoke-quic-loopback
```

### 3. Tauri Bridge & Strict-CSP UI (`desktop-app/src-tauri/`)

`desktop-app/src-tauri` is excluded from the root Cargo workspace and checked independently:

```bash
cargo test --manifest-path desktop-app/src-tauri/Cargo.toml
cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings
node --check desktop-app/src-tauri/ui/app.js
```

*(Note: full WebView2/GTK/Cocoa installer bundling uses the optional `--features tauri-app` feature once `build.rs`, icons, and system deps are provisioned.)*

### 4. Android (`android-app/` & `mirror-helper/`)

Neither Gradle wrapper is committed yet (AGP `8.13.2` targets **JDK 17 or 21**, not JDK `26.0.1`). Current local/CI verification compiles bytecode and builds Android DEX directly:

```bash
# Example bytecode + DEX check (adjust ANDROID_JAR and D8 paths for your SDK)
javac --release 17 -Xlint:all -Werror -cp "$ANDROID_JAR" -d <OUT_DIR> <SOURCE_FILES>
d8 --min-api 26 --lib "$ANDROID_JAR" --output <DEX_JAR> <CLASS_FILES>
```

Once a Gradle wrapper and JDK 17/21 are provisioned (see [`docs/RELEASE_SIGNING.md`](docs/RELEASE_SIGNING.md) §5), run:

```bash
./gradlew test lint
```

### 5. Release Verification & Secret Scanning

```bash
python3 scripts/test_verify_release.py
python3 scripts/verify-release.py scan-secrets --include-history
python3 scripts/verify-release.py lint-workflow .github/workflows/ci.yml
```

### Quick Pre-Push Checklist

1. Work on a dedicated branch off `main` (e.g., `feat/level-X-short-name` or `chore/short-name`).
2. Use Conventional Commits: `<type>(<scope>): <short description>`.
3. Run schema, Rust, Tauri, JS syntax, secret-scan, and workflow checks above before pushing.
4. Confirm zero `.jks`, `.keystore`, `.pem`, `.key`, `.pfx`, `.p12`, `.env`, `local.properties`, or `google-services.json` files appear in `git status`.
5. Merge back into `main` only after verification passes.

---

## Documentation Index

| Document | Purpose |
| :--- | :--- |
| [`docs/BLUEPRINT.md`](docs/BLUEPRINT.md) | Engineering architecture, Levels 0–5 roadmap, and distribution design |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | Assets, trust boundaries, `CON-01`..`CON-04`, threat matrix, key rotation, and log sanitization |
| [`docs/CHIPSET_MATRIX.md`](docs/CHIPSET_MATRIX.md) | STA+P2P concurrency and `MediaCodec` latency test log across Wi-Fi chipsets |
| [`docs/RELEASE_SIGNING.md`](docs/RELEASE_SIGNING.md) | GitHub Secrets inventory, key generation/rotation/compromise recovery, and `SHA-256` + `apksigner` checks |
| [`docs/LEVEL1_CHECKLIST.md`](docs/LEVEL1_CHECKLIST.md) | Level 1 core mirroring MVP hardware checks |
| [`docs/LEVEL2_CHECKLIST.md`](docs/LEVEL2_CHECKLIST.md) | Level 2 encrypted split-lane QUIC hardware checks |
| [`docs/LEVEL3_CHECKLIST.md`](docs/LEVEL3_CHECKLIST.md) | Level 3 BLE rotating-hash & Wi-Fi Direct STA+P2P hardware checks |
| [`docs/LEVEL4_CHECKLIST.md`](docs/LEVEL4_CHECKLIST.md) | Level 4 biometric gate, dark screen, log audit & Gradle lint checks |
| [`docs/LEVEL5_CHECKLIST.md`](docs/LEVEL5_CHECKLIST.md) | Level 5 CI/CD, signing, checksum & clean-install onboarding checklist |
| [`protocol-spec/FRAMING.md`](protocol-spec/FRAMING.md) | Wire framing specification for FlatBuffers packets |
| [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Automated CI/CD workflow for checks, builds, and tagged releases |
| [`scripts/verify-release.py`](scripts/verify-release.py) | Secret scanning, workflow linting, and strict `SHA-256` checksum verifier |
