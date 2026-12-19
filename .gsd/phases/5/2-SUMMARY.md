---
phase: 5
plan: 2
completed_at: 2026-12-19
commits: pending (orchestrator commits verified files)
---

# Summary: Release Signing Guide (`docs/RELEASE_SIGNING.md`) & End-to-End Onboarding `README.md`

## Results
- 2/2 tasks completed and verified passing
- Zero commits created by this subagent (per invocation override — orchestrator commits verified files)
- Scope guard respected: `scripts/`, `.github/`, `docs/LEVEL5_CHECKLIST.md`, `.gsd/STATE.md`, and `.gsd/ROADMAP.md` were not modified

## Tasks Completed
| Task | Description | Commit | Status |
|------|-------------|--------|--------|
| 1 | Author `docs/RELEASE_SIGNING.md` (309 lines) covering all 14 GitHub Secrets, generation/encoding/upload commands, rotation & compromise recovery, honest tooling prerequisites, and `SHA-256` + `apksigner` verification | Pending (orchestrator) | ✅ |
| 2 | Rewrite `README.md` (302 lines) with complete end-to-end onboarding (Shizuku / Wireless Debugging, USB ADB fallback, pairing, BLE rotating hash / Wi-Fi Direct STA+P2P / encrypted LAN fallback, security & privacy guarantees, `SHA-256` verification, local build/verify commands, docs index) | Pending (orchestrator) | ✅ |

## Deviations Applied
- None — executed as planned, with one factual accuracy adjustment in `docs/RELEASE_SIGNING.md` §1: inspected `.gitignore` and confirmed it currently excludes `*.jks`, `*.keystore`, `*.pem`, `*.key`, `.env`, `.env.*`, `local.properties`, and `google-services.json`, but does **not** currently list `*.pfx` or `*.p12`. Rather than falsely claiming `.pfx`/`.p12` are already gitignored (or modifying out-of-scope `.gitignore`), §1 accurately distinguishes core `.gitignore`-excluded patterns and instructs operators to keep `.pfx`/`.p12` outside the working tree and confirm `.gitignore` coverage.

## Deferred (Out-of-Scope Observations)
- Consider adding `*.pfx` and `*.p12` to `.gitignore` if desktop code-signing certs are ever handled locally.
- Verify sibling-plan links `.github/workflows/ci.yml` (Plan 5.3) and `docs/LEVEL5_CHECKLIST.md` (Plan 5.4) once Plans 5.3/5.4 land, and confirm `scripts/verify-release.py` CLI flags match the documented `verify-checksums`, `scan-secrets --include-history`, and `lint-workflow` invocations.

## Files Changed
- `docs/RELEASE_SIGNING.md` (new, 309 lines) — Zero-secret principles, complete 14-secret inventory matching Plan 5.3 (`.github/workflows/ci.yml`), PowerShell + Bash `keytool` / Base64 / `cargo tauri signer generate` / `gh secret set` commands, key rotation (`apksigner rotate` v3 lineage) and compromise recovery playbook, honest Gradle wrapper / `tauri-app` prerequisite matrix, and cross-platform `SHA-256` + `apksigner verify` + desktop signature verification commands.
- `README.md` (rewritten from 2-line stub to 302 lines) — Product overview and Levels 0–5 status table, distribution channels (explicitly noting no Google Play Store v1), Android/desktop/radio requirements, `SHA-256` release verification, step-by-step Developer Options + Shizuku/Wireless Debugging + USB ADB `mirror-helper.jar` fallback (verified against `AdbShellMain.java` and `modorid-desktop` CLI flags), battery optimization / Linux `udev` & BlueZ notes, OAuth 2.0 token-only pairing + BLE 5-min rotating HKDF-SHA256 hash + STA+P2P / encrypted LAN fallback + troubleshooting table, `CON-01`..`CON-04` / Biometric Gate / Dark Screen / 64 KiB opt-in Clipboard Sync / sanitized Export Logs guarantees, exact local build & test commands, and full docs index.

## Verification

1. **Task 1 — `docs/RELEASE_SIGNING.md` completeness check:**
   - Required tokens checked: all 14 GitHub Secret names (`ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`, `TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`, `WINDOWS_CERTIFICATE`, `WINDOWS_CERTIFICATE_PASSWORD`, `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID`), `SHA256SUMS.txt`, `apksigner verify`, `verify-checksums`.
   - Output: `docs/RELEASE_SIGNING.md completeness check PASSED (309 lines)` (exit 0).

2. **Task 2 — `README.md` completeness check:**
   - Required phrases checked: `Shizuku`, `Wireless Debugging`, `Developer Options`, `adb forward`, `OAuth 2.0`, `BiometricPrompt`, `Dark Screen`, `Clipboard`, `Export`, `Wi-Fi Direct`, `STA+P2P`, `LAN fallback`, `SHA256SUMS.txt`, `verify-release.py`, `docs/RELEASE_SIGNING.md`, `docs/THREAT_MODEL.md`, `docs/CHIPSET_MATRIX.md`, `docs/LEVEL5_CHECKLIST.md`, `Google Play`, `udev`, `BlueZ`, `cargo clippy`.
   - Output: `README.md completeness check PASSED (302 lines)` (exit 0).

3. **Secret/key literal scan on both files:**
   - Regexes checked: `BEGIN [A-Z ]*PRIVATE KEY`, `AIza[0-9A-Za-z\-_]{30,}`, `ghp_[0-9A-Za-z]{20,}`, `AKIA[0-9A-Z]{16}`, `[A-Za-z0-9+/]{80,}={0,2}`.
   - Output: `Secret/key literal scan PASSED on both docs` (exit 0).

4. **Relative link check:**
   - Verified existing on disk: `docs/BLUEPRINT.md`, `docs/THREAT_MODEL.md`, `docs/CHIPSET_MATRIX.md`, `docs/RELEASE_SIGNING.md`, `docs/LEVEL1_CHECKLIST.md`, `docs/LEVEL2_CHECKLIST.md`, `docs/LEVEL3_CHECKLIST.md`, `docs/LEVEL4_CHECKLIST.md`, `protocol-spec/FRAMING.md`, `scripts/verify-release.py`, `.gitignore`.
   - Pending sibling Phase 5 plans (expected): `.github/workflows/ci.yml` (Plan 5.3), `docs/LEVEL5_CHECKLIST.md` (Plan 5.4).

5. **Repo state & scope check (`git status --short`):**
   - `M README.md`
   - `?? docs/RELEASE_SIGNING.md`
   - (Untouched pre-existing / sibling items: `?? .gsd/phases/5/`, `?? android-mirroring-blueprint.md`, `?? scripts/verify-release.py`.)

6. **Facts verified directly from source before authoring:**
   - `mirror-helper/src/main/java/dev/modorid/helper/AdbShellMain.java`: `--host`, `--port` (`27183`), loopback enforcement (`CON-04`).
   - `desktop-app/crates/modorid-desktop/src/lib.rs`: `--mode usb|lan-dev|quic`, `--host`, `--port` (`27183`), `--adb-serial`, `--pinned-key-hex`, `--smoke-quic-loopback`.
   - `desktop-app/crates/modorid-discovery/src/beacon.rs`: `BLE_ROTATION_WINDOW_SECS = 300` (5 min), 8-byte HKDF-SHA256 rotating token.
   - `desktop-app/crates/modorid-core/src/clipboard.rs`: `MAX_CLIPBOARD_BYTES = 65_536` (64 KiB), default OFF, `text/plain` only.
   - `android-app/build.gradle.kts`, `mirror-helper/build.gradle.kts`, `desktop-app/Cargo.toml`, `desktop-app/src-tauri/Cargo.toml`, `desktop-app/src-tauri/tauri.conf.json`.

## Suggested Commit Messages (for Orchestrator)
- Task 1 (`docs/RELEASE_SIGNING.md`): `docs(phase-5): add release signing, key rotation, and SHA-256 verification guide`
- Task 2 (`README.md`): `docs(phase-5): replace README stub with end-to-end onboarding and verification guide`
