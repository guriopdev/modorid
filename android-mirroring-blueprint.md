# Android Mirroring — Engineering Blueprint, Build Levels & Git Guide

A complete, zero-root blueprint for building a low-latency, Continuity-style Android-to-desktop mirroring app using **BLE discovery**, **channel-matched Wi-Fi Direct (STA+P2P)**, **split-lane QUIC (TLS 1.3 / Noise)**, and **hardware `MediaCodec` + GPU decoding**.

---

## 1. Project Vision & Core Architecture

| Layer | Responsibility | Technology |
| :--- | :--- | :--- |
| **Android App (`android-app/`)** | Pairing UI, Google OAuth 2.0, BLE beacon, Wi-Fi Direct orchestration, `BiometricPrompt` gate | Kotlin, Jetpack Compose, `WifiP2pManager`, `BluetoothLeAdvertiser`, Android Keystore |
| **Privileged Helper (`mirror-helper/`)** | Low-latency screen capture (`MediaCodec`), dark-screen control, virtual input injection (`InputManager`) | Java/Kotlin via **Shizuku API** or Wireless ADB shell (modeled on `scrcpy-server`) |
| **Transport Core (`protocol-spec/` + Rust)** | Discovery hash matching, Noise/TLS 1.3 handshake, link-local IPv6 QUIC tunnel, Video & Input lanes | Rust (`quinn`, `rustls` or `snow`), FlatBuffers / Protobuf schemas |
| **Desktop Client (`desktop-app/`)** | BLE scan, GPU video decoding, window rendering, mouse/keyboard/gesture capture, diagnostic logs | Rust + Tauri, `btleplug`, `ffmpeg-next` (DXVA2/VAAPI/VideoToolbox), `wgpu`/SDL2 |

### 7-Stage Runtime Workflow

1. **Discovery (BLE):** Both devices advertise a rotating truncated hash derived from their paired identity token. Never broadcast raw email addresses over BLE.
2. **Pre-check:** Android verifies Wi-Fi Direct availability, battery optimization exemptions, hotspot state, and the current router operating frequency (to match the channel on single-radio phones).
3. **Authentication:** One-time Google Sign-In (**OAuth 2.0 token only**) + long-term Ed25519/X25519 public-key pairing. Every new session requires **Android `BiometricPrompt`** or desktop **Windows Hello / Touch ID**.
4. **Direct Link Setup:** Open a channel-matched **Wi-Fi Direct (`WifiP2pManager`)** group with STA+P2P concurrency and establish an encrypted **QUIC (TLS 1.3 / Noise)** tunnel over link-local IPv6. Auto-fallback to local LAN or USB if P2P fails.
5. **Screen Rendering:** Encode with hardware `MediaCodec` (H.264/HEVC, CBR, zero B-frames, low-latency flag) and stream frames over the **unreliable QUIC datagram lane**. Decode on the desktop GPU with a 1-frame queue. Optional dark physical screen mode.
6. **Control Loop:** Send mouse clicks, trackpad scrolls, two-finger gestures, and keyboard events as compact binary packets (< 64 bytes) on a **separate reliable QUIC stream** to prevent video packet loss from freezing input.
7. **Disconnect & Logging:** Trigger clean teardown on window close, 2-second heartbeat timeout, Wi-Fi disruption, or physical phone unlock. Restore screen state, zero ephemeral keys in RAM, and write structured JSON logs (no secrets or screen frames).

---

## 2. Non-Negotiable Security Rules

* **Never prompt for or store** a user's Google account password or phone PIN/passcode.
* **Pin device public keys** during initial pairing; reject unknown peers immediately.
* **Use hardware-backed key storage** (`AndroidKeyStore` TEE/StrongBox on Android; OS Credential Vault on desktop).
* **Zero plaintext fallback** on LAN or Wi-Fi Direct—every packet travels inside the encrypted QUIC/TLS 1.3/Noise tunnel.
* **Sanitize all logs:** never log OAuth tokens, private keys, session secrets, or raw clipboard/frame contents.

---

## 3. Monorepo Layout

```text
android-mirror/
├── .github/
│   └── workflows/
│       └── ci.yml                 # Automated build, tests & release artifacts
├── docs/
│   ├── BLUEPRINT.md               # This file
│   ├── THREAT_MODEL.md            # Security assumptions & mitigations
│   └── CHIPSET_MATRIX.md          # STA+P2P test results (Qualcomm/MediaTek/Broadcom)
├── protocol-spec/                 # Shared FlatBuffers/Protobuf packet definitions
│   ├── video.fbs
│   ├── input.fbs
│   └── control.fbs
├── android-app/                   # Kotlin Jetpack Compose client
├── mirror-helper/                 # Shizuku/ADB shell service (MediaCodec + Input)
├── desktop-app/                   # Tauri + Rust desktop receiver
├── .gitignore
└── README.md
```

---

## 4. Git Workflow & Branching Rules

* **Main branch:** `main` — always green, tagged per completed level (`v0.1.0-level1`, etc.).
* **Development branch:** `develop` — integration branch for completed features.
* **Feature branches:** `feat/level-X-<short-name>` (e.g., `feat/level-1-repo-setup`).
* **Commit format (Conventional Commits):** `<type>(<scope>): <short description>`
  * Types: `feat`, `fix`, `docs`, `chore`, `test`, `refactor`, `perf`.

### Initial Repository Setup (Run Once)

```bash
mkdir android-mirror && cd android-mirror
git init -b main
mkdir -p .github/workflows docs protocol-spec android-app mirror-helper desktop-app

cat << 'EOF' > .gitignore
# OS & Editors
.DS_Store
Thumbs.db
.idea/
.vscode/

# Secrets & Keys (NEVER commit)
*.jks
*.keystore
*.pem
*.key
.env
local.properties
google-services.json

# Android / Gradle
android-app/build/
android-app/.gradle/
mirror-helper/build/
*.apk
*.aab

# Rust / Tauri
desktop-app/src-tauri/target/
desktop-app/node_modules/
desktop-app/dist/
EOF

git add .
git commit -m "chore(repo): initialize monorepo structure and gitignore"
git branch -M main
git remote add origin <YOUR_GITHUB_REPO_URL>
git push -u origin main
git checkout -b develop
git push -u origin develop
```

---

## 5. Level-by-Level Build Instructions, Checks & Git Pushes

Complete each level **in order**. Do **not** start the next level until every checkbox in the **Level Check** passes.

---

### Level 0 — Protocol Spec & Design Docs

**Goal:** Lock down the binary wire format before writing networking or UI code.

**Tasks:**

1. Define FlatBuffers or Protobuf schemas in `protocol-spec/`:
   * `Handshake`: version, rotating BLE hash, ephemeral public key, device capabilities.
   * `VideoFrame`: frame ID, timestamp (µs), keyframe flag (`IDR`), codec ID (`H264`/`HEVC`), payload bytes.
   * `InputEvent`: type (`TOUCH_DOWN`, `TOUCH_MOVE`, `TOUCH_UP`, `SCROLL`, `KEY`), normalized X/Y (0.0–1.0), keycode, modifiers.
   * `Heartbeat`: sequence number, timestamp, battery/screen state.
2. Document assumptions and key rotation in `docs/THREAT_MODEL.md`.
3. Create `docs/CHIPSET_MATRIX.md` with columns: `Device`, `SoC / Wi-Fi Chip`, `Android Ver`, `STA+P2P Works?`, `MediaCodec Latency`.

**Level 0 Check:**

* \[ \] All `.fbs`/`.proto` schemas compile cleanly with zero warnings.
* \[ \] `InputEvent` serializes to under 64 bytes per event.
* \[ \] No raw password/email fields exist anywhere in the schemas.
* \[ \] `docs/THREAT_MODEL.md` covers stolen-device, MITM, and BLE tracking threats.

**Git Commit & Push:**

```bash
git checkout -b feat/level-0-protocol-spec develop
git add protocol-spec/ docs/
git commit -m "feat(protocol): define wire schemas, threat model, and chipset matrix"
git push -u origin feat/level-0-protocol-spec

# After reviewing / merging to develop & main:
git checkout develop && git merge --no-ff feat/level-0-protocol-spec
git push origin develop
git checkout main && git merge --no-ff develop
git tag -a v0.0.1-level0 -m "Level 0 complete: protocol spec locked"
git push origin main --tags
```

---

### Level 1 — Core Mirroring MVP (USB / Local LAN)

**Goal:** Stream hardware-encoded H.264 video from Android to desktop with low-latency mouse & keyboard control over USB or LAN.

**Tasks:**

1. **Android (`mirror-helper/`):**
   * Integrate Shizuku API (with ADB fallback for dev testing).
   * Capture screen via `SurfaceControl` virtual display into `MediaCodec` (`video/avc`, CBR, low-latency, zero B-frames).
   * Inject touch/key events via `InputManager`.
2. **Desktop (`desktop-app/`):**
   * Scaffold Tauri + Rust app (`btleplug`, `ffmpeg-next`, `wgpu`/SDL2).
   * Decode incoming H.264 stream on the GPU with a 1-frame queue.
   * Capture mouse clicks, drag, scroll, and keyboard input and send back over the socket.

**Level 1 Check:**

* \[ \] Sustained 1080p @ 60 fps stream runs for 10+ minutes without crashing or memory leaks.
* \[ \] Glass-to-glass latency measures under 50 ms over USB (and under 80 ms over 5 GHz LAN).
* \[ \] Clicks, scrolling, typing, and drag gestures register accurately at every screen edge.
* \[ \] Phone disconnects cleanly when the desktop window closes.

**Git Commit & Push:**

```bash
git checkout -b feat/level-1-core-mvp develop
git add mirror-helper/ desktop-app/
git commit -m "feat(mvp): add MediaCodec H264 stream, GPU decode, and input injection"
git push -u origin feat/level-1-core-mvp

git checkout develop && git merge --no-ff feat/level-1-core-mvp
git push origin develop
git checkout main && git merge --no-ff develop
git tag -a v0.1.0-level1 -m "Level 1 complete: working USB/LAN mirroring MVP"
git push origin main --tags
```

---

### Level 2 — Encrypted Split-Lane Transport (QUIC / TLS 1.3)

**Goal:** Replace raw TCP with an encrypted split-lane QUIC transport so dropped video packets never freeze mouse clicks.

**Tasks:**

1. Integrate `quinn` + `rustls` (or `snow` Noise XX) in the shared transport core.
2. **Lane A (Video):** Unreliable QUIC datagrams. Drop stale frames; send an IDR keyframe request on packet loss.
3. **Lane B (Input + Heartbeat):** Separate reliable, low-latency QUIC stream.
4. Implement pinned public-key verification and 2-second heartbeat timeout.
5. Wipe ephemeral session keys from memory on teardown.

**Level 2 Check:**

* \[ \] Packet capture (Wireshark) shows 100% encrypted traffic—no readable headers or video frames.
* \[ \] Simulating 5% packet loss degrades video briefly without freezing mouse/keyboard input.
* \[ \] Connecting an untrusted device/key is immediately rejected.
* \[ \] Pulling the network cable triggers clean disconnect + key wipe within 3 seconds.

**Git Commit & Push:**

```bash
git checkout -b feat/level-2-quic-transport develop
git add desktop-app/ protocol-spec/ android-app/
git commit -m "feat(transport): add encrypted split-lane QUIC tunnel and heartbeat"
git push -u origin feat/level-2-quic-transport

git checkout develop && git merge --no-ff feat/level-2-quic-transport
git push origin develop
git checkout main && git merge --no-ff develop
git tag -a v0.2.0-level2 -m "Level 2 complete: encrypted split-lane QUIC transport"
git push origin main --tags
```

---

### Level 3 — BLE Discovery & Channel-Matched Wi-Fi Direct

**Goal:** Remove manual IP entry and router dependency with zero-config proximity pairing and STA+P2P concurrency.

**Tasks:**

1. **Android (`android-app/`):**
   * Implement Google Sign-In via Credential Manager (OAuth 2.0 token only).
   * Broadcast BLE beacon with rotating truncated hash via `BluetoothLeAdvertiser`.
   * Read current router Wi-Fi frequency and create a channel-matched Wi-Fi Direct group (`WifiP2pManager` + `setGroupOperatingFrequency`).
   * Add automatic fallback to local LAN if STA+P2P fails or hotspot is active.
2. **Desktop (`desktop-app/`):**
   * Scan BLE with `btleplug`, match paired hash, show **Connect** button automatically.
   * Connect directly to the Android Wi-Fi Direct peer over link-local IPv6.

**Level 3 Check:**

* \[ \] Desktop detects paired phone over BLE within 3 seconds without typing any IP address.
* \[ \] BLE sniffer shows rotating hash—no static email, MAC, or name leaked.
* \[ \] Both devices keep internet access via home Wi-Fi while mirroring over Wi-Fi Direct.
* \[ \] Disabling Wi-Fi Direct or turning on hotspot triggers automatic LAN fallback cleanly.
* \[ \] Verified on at least 2 different Wi-Fi chipsets (e.g., Qualcomm + MediaTek) and logged in `docs/CHIPSET_MATRIX.md`.

**Git Commit & Push:**

```bash
git checkout -b feat/level-3-ble-wifidirect develop
git add android-app/ desktop-app/ docs/CHIPSET_MATRIX.md
git commit -m "feat(network): add BLE rotating-hash discovery and channel-matched Wi-Fi Direct"
git push -u origin feat/level-3-ble-wifidirect

git checkout develop && git merge --no-ff feat/level-3-ble-wifidirect
git push origin develop
git checkout main && git merge --no-ff develop
git tag -a v0.3.0-level3 -m "Level 3 complete: zero-config BLE + Wi-Fi Direct"
git push origin main --tags
```

---

### Level 4 — Biometric Gate, Dark Screen Mode & Diagnostic Logs

**Goal:** Achieve the polished, secure "iPhone Mirroring" UX.

**Tasks:**

1. Gate every new session with **Android `BiometricPrompt`** (Keystore-backed) and/or desktop **Windows Hello / Touch ID**.
2. Add **Dark Screen Mode** (`--turn-screen-off` style display power control) while streaming, restoring screen state immediately on disconnect.
3. Abort mirroring immediately if someone unlocks the physical phone (configurable toggle).
4. Add rotating local structured JSON logs (`tracing` on Rust, file logger on Android) + one-click **Export Logs** button.
5. Add clipboard sync (text-only for v1, opt-in toggle).

**Level 4 Check:**

* \[ \] Cancelling biometric prompt blocks session startup 100% of the time.
* \[ \] Dark screen mode turns the physical OLED/LCD panel off and reliably turns it back on when closing the window or pressing the power button.
* \[ \] Exported diagnostic logs contain zero OAuth tokens, keys, IP-sensitive payloads, or clipboard text.
* \[ \] App passes full lint checks (`./gradlew lint` and `cargo clippy -- -D warnings`).

**Git Commit & Push:**

```bash
git checkout -b feat/level-4-security-ux develop
git add android-app/ mirror-helper/ desktop-app/
git commit -m "feat(ux): add biometric session gate, dark screen mode, and structured logs"
git push -u origin feat/level-4-security-ux

git checkout develop && git merge --no-ff feat/level-4-security-ux
git push origin develop
git checkout main && git merge --no-ff develop
git tag -a v0.4.0-level4 -m "Level 4 complete: biometrics, dark screen, and logging"
git push origin main --tags
```

---

### Level 5 — CI/CD, Signing & Public Beta Deployment

**Goal:** Automate builds, sign binaries, and publish repeatable releases.

**Tasks:**

1. Add `.github/workflows/ci.yml` to run tests, lint, build Android APK, and build Tauri desktop installers on every tag (`v*`).
2. Generate `SHA-256` checksums for every release binary.
3. Configure signing keys securely in **GitHub Secrets** (never in Git):
   * Android keystore (`KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`).
   * Windows Authenticode certificate (when ready for public launch).
   * Apple Developer ID + notarization (for macOS `.dmg`).
4. Write a clear first-run onboarding guide in `README.md` covering Shizuku / Wireless Debugging setup.

**Level 5 Check:**

* \[ \] Tagging a release triggers GitHub Actions and outputs APK + `.msi`/`.exe`/`.dmg`/`.AppImage` automatically.
* \[ \] Fresh install on a clean PC + factory-reset phone completes pairing end-to-end using only `README.md`.
* \[ \] `git status` and secret-scanning check confirm zero keys/tokens committed in Git history.
* \[ \] Every release artifact matches its published `SHA-256` checksum.

**Git Commit & Push:**

```bash
git checkout -b chore/level-5-release-pipeline develop
git add .github/workflows/ci.yml README.md
git commit -m "chore(ci): add automated build, test, and release pipeline"
git push -u origin chore/level-5-release-pipeline

git checkout develop && git merge --no-ff chore/level-5-release-pipeline
git push origin develop
git checkout main && git merge --no-ff develop
git tag -a v1.0.0-beta.1 -m "Public Beta 1: zero-root Android Mirroring"
git push origin main --tags
```

---

## 6. Distribution Channels

| Platform | Best Channel | Notes |
| :--- | :--- | :--- |
| **Android** | **GitHub Releases** + **F-Droid** | Prefer direct APK / F-Droid first—Google Play restricts apps relying on ADB/Shizuku shell injection and background capture. |
| **Windows** | `.msi`/`.exe` via **GitHub Releases** + **Winget** | Sign with Authenticode to prevent SmartScreen warnings. |
| **macOS** | `.dmg` via **GitHub Releases** + **Homebrew Cask** | Notarize with Apple Developer ID for Gatekeeper compliance. |
| **Linux** | `.AppImage` / `.deb` via **GitHub Releases** | Document `udev` rules for USB fallback and BlueZ permissions for BLE. |

---

## 7. Quick Pre-Push Safety Command

Run this before every `git push` to verify you never accidentally commit secrets or broken code:

```bash
# 1. Check staged files for accidental keys/secrets
git diff --cached --name-only | grep -E '\.(jks|keystore|pem|key|env)$|google-services\.json' && echo "STOP: secret file staged!" || echo "Clean"

# 2. Run checks
cd desktop-app/src-tauri && cargo test && cargo clippy -- -D warnings
cd ../../android-app && ./gradlew test lint
```