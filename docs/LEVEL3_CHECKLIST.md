# Level 3 Verification Checklist — BLE Discovery & Channel-Matched Wi-Fi Direct

> **Status:** Host-side automated checks and cross-language BLE interop passed; **real-hardware, radio/sniffer, Google OAuth setup, and multi-chipset Level 3 gates remain pending**.
> **Rule:** Never mark a `[ ]` checkbox `[x]` without captured empirical evidence from the target PC Bluetooth/Wi-Fi hardware or physical Android handsets.
> **Related Docs:** [docs/CHIPSET_MATRIX.md](CHIPSET_MATRIX.md) · [docs/THREAT_MODEL.md](THREAT_MODEL.md) · [docs/LEVEL1_CHECKLIST.md](LEVEL1_CHECKLIST.md)

---

## 1. Automated Host-Verified Checks

Host toolchain recorded on this machine:
- `rustc` / `cargo` `1.100.1` (`stable-x86_64-pc-windows-gnu`, `clippy` + `rustfmt`) at `$env:USERPROFILE\.cargo\bin`
- JDK `26.0.1` (`javac --release 17 -Xlint:all -Werror`), Android SDK `platforms/android-34/android.jar`, `build-tools/36.0.0/d8.bat`
- Python `3.14.2` at `C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe`
- Physical Android handsets / BLE capture dongle / `google-services.json`: **not present** (see §2)

### Android Discovery Project (`android-app/`, Plans 3.1 & 3.3)
- [x] **Gradle Kotlin DSL scaffold & pure-Java core logic (`8003d9a`)** — `RotatingBleToken` (RFC 5869 HKDF-SHA256: `salt="modorid-ble-beacon-v1"`, `ikm=secret`, `info=bucket.to_be_bytes()`, `okm=first 8 bytes`), `BleAdvertisementBuilder` (29-byte legacy AD + `auditNoStaticPii`), `GoogleAuthSession` (token-only OAuth 2.0), `WifiDirectFallbackPolicy` (`CON-04`), and `KeyStoreBackend` compiled with `javac --release 17 -Xlint:all -Werror` in Plan 3.1.
  - Command (re-verified live in this session):
    ```powershell
    java -cp "android-app/build/classes-core;android-app/build/classes-test" dev.modorid.app.CoreAppLogicTest
    ```
  - Result: exit `0`; `GOLDEN_BLE_VECTOR bucket=5887194 token=0f0871d250da260d` and `CORE_APP_LOGIC_TEST PASSED checks=169`.
  - Design-doc drift note: [docs/THREAT_MODEL.md](THREAT_MODEL.md) §3.3 baseline cites `Truncate(HMAC-SHA256(...))`; both `android-app/` and `modorid-discovery` implement RFC 5869 HKDF-SHA256 with domain separation salt `modorid-ble-beacon-v1` (reconcile threat-model prose separately).
- [x] **Android platform wrappers, least-privilege manifest, coordinator & DEX packaging (`9fd9116`)** — `AndroidManifest.xml`, `AndroidKeyStoreWrapper`, `CredentialManagerAuthHelper`, `BleAdvertiserManager`, `WifiDirectManager`, and pure-Java `DiscoveryCoordinator` (zero `android.*` imports, verified with `-Xlint:all -Werror` against `platforms/android-34/android.jar` and packaged via `d8.bat --min-api 26` in Plan 3.3).
  - Commands (re-verified live in this session):
    ```powershell
    java -cp "android-app/build/classes-core;android-app/build/classes-android;android-app/build/classes-test" dev.modorid.app.CoordinatorTest
    Get-Item android-app/build/android-app.jar | Select-Object Name, Length
    jar tf android-app/build/android-app.jar
    ```
  - Result: exit `0`; `COORDINATOR_TEST PASSED checks=87`; `android-app/build/android-app.jar` (`30949` bytes) contains `classes.dex`.

### Rust Discovery & Cross-Language Interop (`modorid-discovery`, Plans 3.2 & 3.5)
- [x] **`modorid-discovery` unit tests (`cae82f6`)** — HKDF-SHA256 beacon derivation, skew tolerance (`+-1` bucket), AD bounds/privacy audit, constant-time `RotatingHashMatcher`, `MockBleScanner` `<= 3 s` mock discovery, scoped link-local IPv6 `%scope_id` parser, and `CON-04` `FallbackStateMachine`.
  - Result (inside full workspace `cargo test` below): **`17 passed; 0 failed; 0 ignored`** (`finished in 0.11s`).
- [x] **End-to-end `discovery_flow` integration test & live Java <-> Rust BLE vector parity** (Plan 3.5)
  - Command:
    ```powershell
    $env:PATH = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:PATH
    $javaOut = (java -cp "android-app/build/classes-core;android-app/build/classes-test" dev.modorid.app.CoreAppLogicTest) -join "`n"
    if ($javaOut -match "GOLDEN_BLE_VECTOR bucket=5887194 token=([0-9a-f]{16})") { $env:EXPECTED_JAVA_BLE_TOKEN = $Matches[1] } else { throw "Failed to parse Java golden BLE token" }
    Write-Host "Comparing Java token $env:EXPECTED_JAVA_BLE_TOKEN against Rust..."
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-discovery --test discovery_flow -- --nocapture
    ```
  - Result: exit `0`; `2 passed; 0 failed; 0 ignored` (`finished in 0.18s`):
    ```text
    Comparing Java token 0f0871d250da260d against Rust...
    RUST_GOLDEN_BLE_VECTOR bucket=5887194 token=0f0871d250da260d
    CROSS_LANG_BLE_PARITY_VERIFIED java=0f0871d250da260d rust=0f0871d250da260d
    END_TO_END_FLOW_OK w1_ms=121 w2_ms=61 v6=[fe80::1%12]:27183 freq=5180
    ```
  - Confirms: exact byte-for-byte HKDF-SHA256 parity across Java and Rust, 29-byte AD round-trip & `audit_ad_no_static_pii`, 2-window rotation matching amidst 3 noise beacons within `<= 3 s` (`NFR-07` mock SLO), scoped link-local IPv6 `[fe80::1%12]:27183` resolution, `ConnectedWifiDirect` (`TLS13_PINNED`, `5180 MHz`), automatic `HotspotActive` and `P2pGroupFailed` fallback to `ConnectedLanFallback` (`TLS13_PINNED`), `CON-04` refusal of `InsecureLanDevOnly` on both lanes, and `BleDerivationSecret::wipe()` zeroing all 32 bytes.

### Full Desktop Workspace & Tauri Bridge (`desktop-app/` & `modorid-tauri`, Plans 3.4 & 3.5)
- [x] **Full `desktop-app/` workspace test suite — zero Phase 0/1/2/3 regressions**
  - Command:
    ```powershell
    $env:PATH = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:PATH
    cargo test --manifest-path desktop-app/Cargo.toml --workspace
    ```
  - Result: exit `0`; **98 passed; 0 failed; 0 ignored** across all 5 crates (all doc-tests `0 passed; 0 failed`):
    - `modorid-core`: `22 passed` (`0.04s`)
    - `modorid-desktop`: `0` unit + `3` `quic_smoke_e2e` (`0.15s`) + `4` `smoke_e2e` (`0.18s`) = `7 passed`
    - `modorid-discovery`: `17` unit (`0.11s`) + `2` `discovery_flow` (`0.19s`) = `19 passed`
    - `modorid-protocol`: `11 passed` (`0.00s`)
    - `modorid-transport`: `26` unit (`0.03s`) + `4` `loopback` (`0.00s`) + `3` `quic_resilience` (`5.65s`) + `6` `quic_security` (`0.15s`) = `39 passed`
- [x] **Workspace Clippy `-D warnings`**
  - Command:
    ```powershell
    $env:PATH = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:PATH
    cargo clippy --manifest-path desktop-app/Cargo.toml --workspace --all-targets -- -D warnings
    ```
  - Result: exit `0`, zero Clippy warnings/errors (`Finished 'dev' profile ... in 2.33s`; note Cargo reports 2 pre-existing unused workspace dependency warnings in `desktop-app/Cargo.toml` for `bytes` and `serde_json`).
- [x] **`modorid-tauri` discovery bridge tests & Clippy `-D warnings` (`222f587`)**
  - Commands:
    ```powershell
    $env:PATH = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:PATH
    cargo test --manifest-path desktop-app/src-tauri/Cargo.toml
    cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings
    ```
  - Result: `cargo test` exit `0` (**13 passed; 0 failed; 0 ignored**, `finished in 0.01s` — 8 Phase 1 tests preserved + 5 Phase 3 discovery/`CON-04`/PII tests); `cargo clippy` exit `0` (`Finished 'dev' profile ... in 0.47s`).

### Strict-CSP Connect UI (`desktop-app/src-tauri/ui/`, Plan 3.4 / `222f587`)
- [x] **`app.js` syntax check & strict CSP parity audit** (re-verified live in this session)
  - Commands:
    ```powershell
    node --check desktop-app/src-tauri/ui/app.js
    @'
    import json, re, pathlib
    conf = json.loads(pathlib.Path("desktop-app/src-tauri/tauri.conf.json").read_text(encoding="utf-8"))
    csp_conf = conf["app"]["security"]["csp"]
    html = pathlib.Path("desktop-app/src-tauri/ui/index.html").read_text(encoding="utf-8")
    js = pathlib.Path("desktop-app/src-tauri/ui/app.js").read_text(encoding="utf-8")
    css = pathlib.Path("desktop-app/src-tauri/ui/styles.css").read_text(encoding="utf-8")
    m = re.search(r'http-equiv="Content-Security-Policy"\s+content="([^"]+)"', html)
    assert m and m.group(1) == csp_conf, (m and m.group(1), csp_conf)
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html, re.I), "inline script found"
    assert not re.search(r"<style\b|\bstyle=", html, re.I), "inline style found"
    assert not re.search(r"innerHTML|outerHTML|document\.write|eval\(|new Function|\bon[a-z]+\s*=", html + js, re.I), "unsafe sink/handler found"
    assert not re.search(r"https?://", html + css + js, re.I), "external URL found"
    print("CSP_PARITY_OK:", csp_conf)
    '@ | & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" -
    ```
  - Result: `node --check` exit `0`; `CSP_PARITY_OK: default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'`. Zero inline scripts/styles/event handlers, zero unsafe DOM sinks, and zero external URLs.
  - Note: Plan 3.4 (`222f587`) additionally ran a Node DOM/IPC harness exercising `DEMO / PREVIEW MODE` and Tauri IPC commands plus a headless Edge screenshot inspection; manual interactive browser verification remains unchecked in §2.

---

## 2. Pending Real Hardware & External Setup Checks (Must Remain `[ ]` Until Executed)

> All checks below require **physical Android handsets**, **PC Bluetooth/Wi-Fi radios**, **BLE capture tooling**, **Google Cloud OAuth credentials**, or **JDK 17/21 + Gradle**. Do not mark any checkbox `[x]` until real output is captured.

- [ ] **`NFR-07` — Real BLE radio discovery `<= 3 s` without manual IP entry**
  - Prerequisites: physical Android phone running `android-app/` (`BleAdvertiserManager`) + PC Bluetooth adapter.
  - Build/verify optional real scanner backend on a toolchain supporting `btleplug` / WinRT (`windows` 0.62 bindings; Windows MSVC or compatible target):
    ```powershell
    cargo check --manifest-path desktop-app/Cargo.toml -p modorid-discovery --features btleplug-scanner
    ```
  - Measure wall-clock time from starting desktop scan to peer appearing in the Connect UI with zero manual IP entry. Pass criteria: `<= 3 s`.

- [ ] **`T-04` / `CON-02` — Real BLE sniffer privacy audit**
  - Capture over-the-air advertising packets using nRF Connect or Wireshark + a BLE capture dongle across at least two 300-second rotation windows.
  - Confirm packets contain only Flags (`0x01`) and 128-bit Service Data (`0x21`) with the rotating 8-byte HKDF-SHA256 truncated hash — zero static email, static device name (`0x08`/`0x09`), TX power (`0x0A`), manufacturer data (`0xFF`), or static MAC.
  - Confirm OS BLE Resolvable Private Address (RPA) rotation behaves as expected (and document any adapter/handset driver caveat per [docs/THREAT_MODEL.md](THREAT_MODEL.md) §3.3).

- [ ] **`CON-01` — Google Sign-In OAuth 2.0 real setup**
  - Create an Android OAuth 2.0 Client ID in Google Cloud Console bound to the app package name and debug/release SHA-1 fingerprint.
  - Place the downloaded `google-services.json` at `android-app/google-services.json` (confirmed gitignored — never commit it).
  - Test `CredentialManagerAuthHelper` on a real device and verify Credential Manager returns an OAuth 2.0 token only and **never** prompts for or exposes a Google password.

- [ ] **Gradle + JDK 17/21 build & `./gradlew test lint`**
  - Host JDK is `26.0.1`, which is incompatible with AGP `8.13.2`. Run `./gradlew test lint` under JDK 17 or JDK 21 (aligns with the Phase 4 lint gate, `NFR-10`):
    ```powershell
    # Set JAVA_HOME to JDK 17 or 21 first
    ./gradlew -p android-app test lint
    ```

- [ ] **Live STA+P2P internet concurrency**
  - Connect a physical Android handset to a home Wi-Fi router with active internet access, start a mirroring session over Wi-Fi Direct using `setGroupOperatingFrequency` matched to the router's operating frequency, and connect over scoped link-local IPv6 (`fe80::.../10%scope_id`).
  - Verify **both** phone and desktop keep active home Wi-Fi internet access while mirroring, and confirm Wireshark captures show 100% TLS 1.3-encrypted traffic (`CON-04`).

- [ ] **Live automatic LAN fallback**
  - Test (a) disabling Wi-Fi Direct and (b) separately enabling the phone's Wi-Fi hotspot while starting/negotiating a session.
  - Confirm automatic transition to encrypted local LAN `quinn` + `rustls` TLS 1.3 with zero plaintext packets (`CON-04`) and an allowlisted fallback reason surfaced to the UI.

- [ ] **`NFR-08` — `>= 2` distinct Wi-Fi chipsets logged in [docs/CHIPSET_MATRIX.md](CHIPSET_MATRIX.md)**
  - Run STA+P2P and fallback tests on at least two distinct Wi-Fi chipset vendors (e.g., Qualcomm + MediaTek).
  - Record exact `ro.product.model`, `ro.soc.model`, `ro.hardware`, `ro.build.version.release`, `dumpsys wifi` frequency/driver info, `setGroupOperatingFrequency` behavior, `STA+P2P Works?` (`Yes` / `No (LAN fallback)` / `Partial`), hotspot fallback result, and hardware `MediaCodec` encode latency in [docs/CHIPSET_MATRIX.md](CHIPSET_MATRIX.md). All rows remain `Untested` until physical device output is recorded.

- [ ] **Manual browser visual check of `desktop-app/src-tauri/ui/index.html`**
  - Open `desktop-app/src-tauri/ui/index.html` directly in a desktop browser and inspect `DEMO / PREVIEW MODE` banner, interactive Preview Controls, responsive narrow layout (`<= 820px`), keyboard focus states, and zero DevTools console or CSP errors.

- [ ] **Live `QuicSession::connect` + Tauri WebView2 runtime wiring**
  - Wire optional `btleplug-scanner` discovery -> scoped link-local IPv6 Wi-Fi Direct / LAN resolution -> mutual pinned-key `quinn` + `rustls` TLS 1.3 `QuicSession::connect` inside `modorid-tauri` (`--features tauri-app`, `build.rs` + `tauri-build`) alongside the Phase 4 biometric gate.
