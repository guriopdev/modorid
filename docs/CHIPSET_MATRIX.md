# Modorid Hardware Chipset Matrix (STA+P2P & MediaCodec Latency)

Tracks empirical **STA+P2P concurrency** and hardware **`MediaCodec` encoding latency** across Android Wi-Fi chipsets for Modorid. See [docs/BLUEPRINT.md](BLUEPRINT.md) §5 (Level 0, Level 1, and Level 3) for the architectural context and verification gates.

> **Exit Requirement (`NFR-08`, Phase 3 / Level 3):** STA+P2P concurrency and automatic LAN fallback must be empirically verified on **at least 2 different Wi-Fi chipsets** (e.g., Qualcomm + MediaTek) and recorded below with real hardware measurements. All rows remain **Untested** until physical device runs complete in Phases 1 and 3.

---

## Primary Compatibility Matrix

| Device | SoC / Wi-Fi Chip | Android Ver | STA+P2P Works? | MediaCodec Latency |
| --- | --- | --- | --- | --- |
| TBD — Qualcomm device | Qualcomm Snapdragon / WCN (TBD) | Android 12+ (TBD) | Untested (Pending Phase 3) | Untested (Pending Phase 1/3) |
| TBD — MediaTek device | MediaTek Dimensity/Helio (TBD) | Android 12+ (TBD) | Untested (Pending Phase 3) | Untested (Pending Phase 1/3) |
| TBD — Broadcom or Exynos device | Broadcom / Samsung Exynos (TBD) | Android 12+ (TBD) | Untested (Pending Phase 3) | Untested (Pending Phase 1/3) |

---

## Test Notes & Run Metadata

| Device | Router Band / Ch | setGroupOperatingFrequency? | Hotspot Fallback OK? | Codec / Res / FPS | Tested Date | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| TBD — Qualcomm device | Untested | Untested | Untested | H.264 / 1080p / 60 fps (target) | Untested | Pending Phase 1 (encode latency) and Phase 3 (STA+P2P + fallback) |
| TBD — MediaTek device | Untested | Untested | Untested | H.264 / 1080p / 60 fps (target) | Untested | Pending Phase 1 (encode latency) and Phase 3 (STA+P2P + fallback) |
| TBD — Broadcom or Exynos device | Untested | Untested | Untested | H.264 / 1080p / 60 fps (target) | Untested | Optional third chipset vendor coverage (Broadcom / Exynos / Tensor) |

---

## How to Measure & Record a Result

### 1. Identify Exact Hardware & OS

Collect non-identifying hardware details over ADB before recording a row:

```powershell
# PowerShell
adb shell getprop ro.product.model
adb shell getprop ro.soc.model
adb shell getprop ro.hardware
adb shell getprop ro.build.version.release
adb shell dumpsys wifi | Select-String -Pattern "chip|driver|firmware|mCurrentFrequency"
```

```bash
# Bash
adb shell getprop ro.product.model
adb shell getprop ro.soc.model
adb shell getprop ro.hardware
adb shell getprop ro.build.version.release
adb shell dumpsys wifi | grep -iE "chip|driver|firmware|mCurrentFrequency"
```

Record the exact commercial device name, SoC plus Wi-Fi chip family (e.g., WCN / MT79xx / BCM), and Android OS version (and API level in `Notes` if relevant).

### 2. Verify STA+P2P Concurrency

1. Connect the phone to a 2.4 GHz or 5 GHz home Wi-Fi router with internet access.
2. Start a mirroring session using `WifiP2pManager` with `setGroupOperatingFrequency` matched to the router's operating channel (critical on single-radio devices).
3. Confirm the desktop connects over link-local IPv6 on the Wi-Fi Direct group while **both** the phone and desktop retain active internet access via home Wi-Fi.
4. Record the router band/channel and whether `setGroupOperatingFrequency` was honored or ignored in **Test Notes & Run Metadata**.

### 3. Verify Automatic LAN Fallback

1. Disable Wi-Fi Direct (or enable the phone's Wi-Fi hotspot).
2. Confirm Modorid detects the unavailable P2P path and falls back cleanly to encrypted `quinn` + `rustls` TLS 1.3 over local LAN (zero plaintext fallback).
3. Record pass/fail under **Hotspot Fallback OK?**.

### 4. Measure Hardware `MediaCodec` Encode Latency

1. Stream at **1080p @ 60 fps**, **H.264 (`video/avc`)**, **CBR**, **zero B-frames**, and the **low-latency encoder flag** enabled via `mirror-helper/`.
2. Measure per-frame `MediaCodec` encode latency in milliseconds (input buffer queue / virtual display render timestamp to encoded output buffer timestamp) across a sustained run (recommended: 10+ minutes matching Level 1 soak testing); record median and p95 in `Notes`.
3. Keep `MediaCodec` **encode latency** strictly distinct from **end-to-end glass-to-glass latency** (which additionally includes transport, desktop GPU decode, 1-frame queue, and display scanout; target thresholds are `< 50 ms` over USB and `< 80 ms` over 5 GHz LAN per `NFR-03`).

### 5. Allowed Values for `STA+P2P Works?`

| Value | Meaning |
| --- | --- |
| `Yes` | Simultaneous home Wi-Fi internet and Wi-Fi Direct link-local IPv6 mirroring run stably without drops or forced router disconnect. |
| `No (LAN fallback)` | Hardware/driver cannot maintain STA+P2P concurrently (or drops STA internet); Modorid automatically falls back to encrypted local LAN. |
| `Partial` | Works only under specific constraints (e.g., 5 GHz channel match only, specific band, or intermittent P2P drops); document constraints in `Notes`. |
| `Untested` | Physical device test has not yet been executed. |

> Never populate `Yes`, `No (LAN fallback)`, `Partial`, or numeric latency figures without empirical test output from a physical handset.
