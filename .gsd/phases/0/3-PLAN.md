---
phase: 0
plan: 3
wave: 2
depends_on: ["1"]
files_modified:
  - docs/THREAT_MODEL.md
  - docs/CHIPSET_MATRIX.md
autonomous: true
gap_closure: false
must_haves:
  truths:
    - "docs/THREAT_MODEL.md documents security assumptions, key rotation, hardware-backed storage, log sanitization, and concrete mitigations for stolen-device, MITM, and BLE tracking threats (REQ-03, CON-01, CON-02)"
    - "docs/CHIPSET_MATRIX.md contains the exact required columns (Device, SoC / Wi-Fi Chip, Android Ver, STA+P2P Works?, MediaCodec Latency) with clearly marked Untested placeholder rows and zero fabricated results (REQ-04)"
  artifacts:
    - "docs/THREAT_MODEL.md"
    - "docs/CHIPSET_MATRIX.md"
---

# Plan 0.3: Security Threat Model and Hardware Chipset Matrix

## Objective
Author `docs/THREAT_MODEL.md` and `docs/CHIPSET_MATRIX.md` in parallel with Plan 0.2 so Phase 0 locks down Modorid's security guarantees, key lifecycle, privacy boundaries, and hardware compatibility tracking table before any networking, capture, or UI code is written in Phases 1–4.

## Context
Load these files for context:
- `.gsd/SPEC.md` (Goals, Non-Goals, Constraints, Architecture Defaults: FlatBuffers, `quinn`+`rustls` TLS 1.3, `wgpu`, Windows primary target)
- `.gsd/REQUIREMENTS.md` (`REQ-03`, `REQ-04`, `CON-01`, `CON-02`, `CON-03`, `CON-04`)
- `docs/BLUEPRINT.md` (§1 7-Stage Runtime Workflow, §2 Non-Negotiable Security Rules, §5 Levels 0–4)

## Tasks

<task type="auto">
  <name>Author `docs/THREAT_MODEL.md` covering core threats, key rotation, and privacy controls</name>
  <files>
    docs/THREAT_MODEL.md
  </files>
  <action>
    Write a concrete, engineering-grade security threat model in `docs/THREAT_MODEL.md` tailored specifically to Modorid's architecture (`android-app/`, `mirror-helper/`, `desktop-app/`, `protocol-spec/{video,input,control}.fbs`, `quinn` + `rustls` TLS 1.3, BLE rotating-hash discovery, Wi-Fi Direct STA+P2P).

    Required sections:
    1. **Scope, Assets & Trust Boundaries**
       - Assets: live screen frames, user input events (keystrokes/taps), clipboard text (opt-in v1), long-term Ed25519/X25519 pairing keys, ephemeral session keys, OAuth 2.0 tokens, rotating BLE identity derivation secret, diagnostic logs.
       - Trust boundaries: untrusted RF/BLE environment, untrusted local Wi-Fi/LAN, Wi-Fi Direct peer link, Shizuku/ADB privileged shell (`mirror-helper/`), OS keystore boundary, desktop renderer/UI.
    2. **Security Assumptions & Non-Negotiable Invariants**
       - Map directly to `CON-01` (never prompt for/store Google password or phone PIN/passcode), `CON-02` (no raw email, static device name, or static MAC in BLE or wire schemas), `CON-03` (hardware-backed storage: `AndroidKeyStore` TEE/StrongBox + OS Credential Vault), `CON-04` (zero plaintext fallback on LAN or Wi-Fi Direct).
       - Explicit assumptions & out-of-scope threats (e.g., already-rooted/compromised OS kernel or physical hardware bus probing, malicious user holding already-unlocked authorized devices).
    3. **Threat Matrix (Attack Vector, Impact, Likelihood, Mitigation, Verification Level)**
       Must thoroughly cover:
       - **Stolen or Lost Device (Android or Desktop):** per-session `BiometricPrompt` (Keystore-backed auth-per-use) and Windows Hello / Touch ID gate; cancelling blocks startup 100%; non-exportable hardware-backed keys; unpair/revoke workflow; optional abort-on-physical-unlock toggle; dark screen restoration safety; zero stored passwords/PINs.
       - **Man-in-the-Middle (MITM) & Peer Impersonation:** one-time Google OAuth 2.0 (Credential Manager, token only) + out-of-band long-term Ed25519/X25519 public-key pinning; mutual pinned-key verification in `quinn` + `rustls` TLS 1.3 rejecting unknown peers immediately; zero plaintext fallback; `protocol_version` downgrade rejection; `nonce` freshness and ephemeral key exchange in `Handshake` (`protocol-spec/control.fbs`) for forward secrecy and replay resistance.
       - **BLE Passive Tracking & Metadata Leakage:** `BluetoothLeAdvertiser` advertises only a rotating truncated hash (`rotating_ble_hash`) derived from the paired identity token + time window; rotation interval & truncation collision/privacy trade-off; explicit ban on raw email, static device name, static MAC, or persistent identifier payload; Android/Windows BLE address randomization note and OS caveat.
       - **Wire / Protocol Abuse & Availability:** split-lane isolation (`VideoFrame` unreliable datagrams vs `InputPacket`/`Heartbeat` reliable stream so video loss/flood never stalls control), strict FlatBuffers bounds checking & `< 64`-byte `InputPacket` check, 2-second heartbeat timeout + <= 3 s teardown, opt-in text-only clipboard sync bounds/sanitization, Shizuku/ADB helper least-privilege surface.
    4. **Hardware-Backed Key Storage & Key Rotation Lifecycle**
       - Android: `AndroidKeyStore` (StrongBox preferred, TEE fallback); Windows primary target: OS Credential Vault / DPAPI-backed store (portable notes for macOS Keychain / Linux Secret Service).
       - Ephemeral per-session keys: generated fresh per connection, never persisted to disk, zeroized from RAM on teardown (window close, 2 s heartbeat timeout, physical unlock, auth failure).
       - Long-term identity key rotation: triggers (scheduled rotation policy, suspected compromise, device reset/unpair, explicit user re-pair), atomic dual-verification or clean unpair + re-pair flow, revocation list handling.
       - OAuth 2.0 token handling: short-lived, token-only (never password), held in vault/memory only, zero wire broadcast.
    5. **Log Sanitization & Diagnostic Privacy Policy**
       - Structured JSON logs (`tracing` on Rust, file logger on Android) using an **allowlist** schema for fields.
       - Explicit denylist (NEVER log): OAuth tokens, private keys, session secrets, pairing derivations, raw clipboard text, screen frames/thumbnails, raw emails, static device names/MACs, IP-sensitive payloads.
       - Rotating size/age cap and pre-export sanitization filter for one-click Export Logs.
    6. **Verification Mapping to Roadmap Levels (0–4)**
       - Short table mapping each threat category to its empirical check in `docs/BLUEPRINT.md` (Level 0 schema audit, Level 2 Wireshark + untrusted key + cable-pull timer, Level 3 BLE sniffer, Level 4 biometric cancel + dark screen + log sanitization grep).

    AVOID: Generic textbook filler — tie every mitigation directly to Modorid's actual components (`quinn`, `rustls`, `AndroidKeyStore`, `BiometricPrompt`, `BluetoothLeAdvertiser`, `btleplug`, `mirror-helper`, `protocol-spec/{video,input,control}.fbs`).
    AVOID: Claiming threats are already "verified" or leaving `TODO`/`TBD` placeholders inside threat mitigations (only reference future roadmap verification levels accurately as planned gates).
    USE: Exact repo references (`docs/BLUEPRINT.md`, `protocol-spec/control.fbs`, `protocol-spec/input.fbs`, `protocol-spec/video.fbs`).
  </action>
  <verify>
    if (-not (Test-Path "docs/THREAT_MODEL.md" -PathType Leaf)) { throw "Missing docs/THREAT_MODEL.md" }
    $content = Get-Content "docs/THREAT_MODEL.md" -Raw
    if ($content.Length -lt 2500) { throw "docs/THREAT_MODEL.md looks too short ($($content.Length) chars)" }
    $requiredTerms = @(
      "Stolen", "MITM", "BLE", "Key Rotation", "AndroidKeyStore",
      "Credential Vault", "Sanitization", "BiometricPrompt", "quinn",
      "rustls", "zeroize", "plaintext", "rotating_ble_hash",
      "ephemeral_public_key", "docs/BLUEPRINT.md", "protocol-spec/control.fbs"
    )
    foreach ($term in $requiredTerms) {
      if ($content -notmatch [regex]::Escape($term)) { throw "Missing required term in THREAT_MODEL.md: $term" }
    }
    if ($content -match "\b(TODO|FIXME|TBD)\b") { throw "Unexpected TODO/FIXME/TBD marker in docs/THREAT_MODEL.md" }
    Write-Output "OK: docs/THREAT_MODEL.md present ($($content.Length) chars) with all required sections and references"
  </verify>
  <done>
    `docs/THREAT_MODEL.md` exists, is substantive (> 2500 chars), contains zero `TODO`/`FIXME`/`TBD` markers, and thoroughly documents assumptions, key rotation, hardware-backed storage, log sanitization, and stolen-device, MITM, and BLE tracking mitigations mapped to Modorid's actual components and Level 0–4 checks.
  </done>
</task>

<task type="auto">
  <name>Author `docs/CHIPSET_MATRIX.md` hardware STA+P2P and latency matrix template</name>
  <files>
    docs/CHIPSET_MATRIX.md
  </files>
  <action>
    Create `docs/CHIPSET_MATRIX.md` to track STA+P2P concurrency and `MediaCodec` hardware encoding latency across Android Wi-Fi chipsets, using the exact five columns required by Blueprint §5 Level 0 and `REQ-04`.

    Steps:
    1. Title and concise purpose statement linking to `docs/BLUEPRINT.md` and Phase 3 exit requirement (`NFR-08`: verified on >= 2 different Wi-Fi chipsets, e.g., Qualcomm + MediaTek).
    2. Primary compatibility table with this **exact** header row:
       `| Device | SoC / Wi-Fi Chip | Android Ver | STA+P2P Works? | MediaCodec Latency |`
       Add clearly labeled **Untested** placeholder rows (never fake results or invented latency numbers):
       - Qualcomm reference target (`TBD — Qualcomm device`, `Qualcomm Snapdragon / WCN (TBD)`, `Android 12+ (TBD)`, `Untested (Pending Phase 3)`, `Untested (Pending Phase 1/3)`)
       - MediaTek reference target (`TBD — MediaTek device`, `MediaTek Dimensity/Helio (TBD)`, `Android 12+ (TBD)`, `Untested (Pending Phase 3)`, `Untested (Pending Phase 1/3)`)
       - Broadcom / Exynos / Tensor target (`TBD — Broadcom or Exynos device`, `Broadcom / Samsung Exynos (TBD)`, `Android 12+ (TBD)`, `Untested (Pending Phase 3)`, `Untested (Pending Phase 1/3)`)
    3. Add a separate **Test Notes & Run Metadata** table below (so the primary 5-column header stays exact) with columns: `Device`, `Router Band / Ch`, `setGroupOperatingFrequency?`, `Hotspot Fallback OK?`, `Codec / Res / FPS`, `Tested Date`, `Notes`.
    4. Add a concise **How to Measure & Record a Result** section covering:
       - Recording exact device model, SoC, Wi-Fi chipset (`adb shell getprop ro.soc.model` / `ro.hardware` / Wi-Fi driver info), and Android version.
       - Verifying STA+P2P concurrency (`WifiP2pManager` + `setGroupOperatingFrequency` keeping home Wi-Fi internet active while mirroring over link-local IPv6).
       - Verifying automatic LAN fallback when Wi-Fi Direct is disabled or hotspot is enabled.
       - Measuring `MediaCodec` encode latency (ms) at 1080p @ 60 fps, H.264 CBR, zero B-frames, low-latency flag (distinct from end-to-end glass-to-glass latency targets `< 50 ms` USB / `< 80 ms` 5 GHz LAN).
       - Marking allowed values for `STA+P2P Works?`: `Yes`, `No (LAN fallback)`, `Partial`, or `Untested`.

    AVOID: Fabricating real device test results, claiming `Yes` or inventing millisecond latency figures before physical device testing in Phases 1 and 3.
    AVOID: Adding extra columns to the primary table header — keep the 5 column names identical to `REQ-04` and `ROADMAP.md`.
    USE: Clear `Untested` markers on every row until Phase 1/3 hardware runs populate empirical measurements.
  </action>
  <verify>
    if (-not (Test-Path "docs/CHIPSET_MATRIX.md" -PathType Leaf)) { throw "Missing docs/CHIPSET_MATRIX.md" }
    $lines = Get-Content "docs/CHIPSET_MATRIX.md"
    $header = "| Device | SoC / Wi-Fi Chip | Android Ver | STA+P2P Works? | MediaCodec Latency |"
    if (-not ($lines | Select-String -SimpleMatch $header)) { throw "Missing exact required header row: $header" }
    $raw = Get-Content "docs/CHIPSET_MATRIX.md" -Raw
    foreach ($term in @("Qualcomm", "MediaTek", "Untested", "WifiP2pManager", "setGroupOperatingFrequency", "MediaCodec")) {
      if ($raw -notmatch [regex]::Escape($term)) { throw "Missing required content in CHIPSET_MATRIX.md: $term" }
    }
    $headerIdx = [Array]::IndexOf($lines, $header)
    if ($headerIdx -lt 0) { throw "Header index lookup failed" }
    for ($i = $headerIdx + 2; $i -lt $lines.Count; $i++) {
      $row = $lines[$i]
      if ([string]::IsNullOrWhiteSpace($row) -or -not $row.TrimStart().StartsWith("|")) { break }
      if ($row -match "\|\s*(Yes|No|Partial)\b|\d+\s*ms") { throw "Found unexpected fabricated Pass/latency value in primary table row: $row" }
    }
    Write-Output "OK: docs/CHIPSET_MATRIX.md has exact 5 columns, target chipset placeholders, and zero fabricated results"
  </verify>
  <done>
    `docs/CHIPSET_MATRIX.md` exists with the exact header `| Device | SoC / Wi-Fi Chip | Android Ver | STA+P2P Works? | MediaCodec Latency |`, includes Qualcomm, MediaTek, and Broadcom/Exynos placeholder rows marked `Untested`, documents the STA+P2P and `MediaCodec` measurement procedure, and contains zero fabricated metrics.
  </done>
</task>

## Must-Haves
After all tasks complete, verify:
- [ ] `docs/THREAT_MODEL.md` covers assumptions, key rotation, hardware-backed storage, log sanitization, stolen-device, MITM, and BLE tracking threats (`REQ-03`, `CON-01`, `CON-02`)
- [ ] `docs/CHIPSET_MATRIX.md` uses the exact 5 required columns (`Device`, `SoC / Wi-Fi Chip`, `Android Ver`, `STA+P2P Works?`, `MediaCodec Latency`) with zero fabricated metrics (`REQ-04`)

## Success Criteria
- [ ] All tasks verified passing
- [ ] Must-haves confirmed
- [ ] Zero conflict with Plan 0.2 files (`protocol-spec/*`)
