---
phase: 5
plan: 4
wave: 3
depends_on:
  - "1"
  - "2"
  - "3"
gap_closure: false
files_modified:
  - docs/LEVEL5_CHECKLIST.md
autonomous: true
must_haves:
  truths:
    - "Full local automated verification matrix executes live with captured exact outputs: `scripts/test_verify_release.py`, `scripts/verify-release.py lint-workflow .github/workflows/ci.yml`, `scripts/verify-release.py scan-secrets --repo-root . --include-history`, `SHA-256` checksum generate/verify/tamper round-trip in an isolated temp directory, `protocol-spec/verify_schemas.py`, `cargo fmt --check` + `cargo test --workspace` + `cargo clippy --workspace --all-targets -- -D warnings`, `modorid-tauri` checks, UI strict-CSP audit, and compiled JVM suites."
    - "`docs/LEVEL5_CHECKLIST.md` honestly separates `[x]` host-verified automated proofs (with exact commands & real captured outputs — zero fabricated passes!) from `[ ]` remote-only and manual release gates (pushing `v1.0.0-beta.1` tag to GitHub Actions with configured GitHub Secrets, provisioning Gradle wrapper/signing config + `tauri-app` bundler icons/`build.rs`, optional Windows Authenticode / Apple Developer ID notarization, clean PC + factory-reset phone pairing test using only `README.md`, and verifying downloaded release binaries match published `SHA256SUMS.txt`)."
    - "Every relative markdown link inside `README.md`, `docs/RELEASE_SIGNING.md`, and `docs/LEVEL5_CHECKLIST.md` resolves to an existing repository file."
  artifacts:
    - "docs/LEVEL5_CHECKLIST.md"
  key_links:
    - "`docs/LEVEL5_CHECKLIST.md` cross-references `.github/workflows/ci.yml`, `scripts/verify-release.py`, `docs/RELEASE_SIGNING.md`, `README.md`, and `docs/LEVEL1_CHECKLIST.md`..`docs/LEVEL4_CHECKLIST.md`."
---

# Plan 5.4: End-to-End Local Release Verification Sweep & Honest `docs/LEVEL5_CHECKLIST.md`

## Objective
Run the complete local automated Phase 5 verification matrix (release script unit tests, workflow security lint, full Git-history secret scan, `SHA-256` checksum round-trip & tamper detection, FlatBuffers schemas, Rust `fmt`/`test`/`clippy`, `modorid-tauri`, UI CSP, and JVM suites), verify markdown link integrity across all new/updated docs, and author an honest `docs/LEVEL5_CHECKLIST.md` clearly separating local automated proofs from remote-only CI/signing/clean-device gates.

## Context
Load these files for context:
- `.gsd/ROADMAP.md` (Phase 5 Level Check)
- `.gsd/REQUIREMENTS.md` (`REQ-14`, `REQ-15`, `NFR-11`)
- `docs/LEVEL3_CHECKLIST.md` (formatting & honesty rules to match)
- `docs/LEVEL4_CHECKLIST.md` (if present — link and avoid duplicating open Phase 4 items inaccurately)
- `.github/workflows/ci.yml` (Plan 5.3)
- `scripts/verify-release.py` (Plan 5.1)
- `docs/RELEASE_SIGNING.md` (Plan 5.2)
- `README.md` (Plan 5.2)

Toolchain notes:
- Prefix PowerShell commands with `$env:Path = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;C:\Users\Acer\AppData\Local\Microsoft\WinGet\Packages\Google.flatbuffers_Microsoft.Winget.Source_8wekyb3d8bbwe;" + $env:Path`.
- Python: `C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe`.
- Do NOT fake any remote GitHub Actions run, signing secret upload, `rustfmt` pass, or clean-PC install result! If any local check (such as `cargo fmt --check` on pre-existing Phase 1–4 files or offline SHA pinning) fails or reports drift, record the exact output honestly and keep its checklist item `[ ]` until resolved!
- Do NOT run `git commit`, `git add`, `git branch`, or `git tag`.

## Tasks

<task type="auto">
  <name>Execute full Phase 5 local verification matrix (release scripts, Git-history secret scan, schemas, Rust, UI & JVM)</name>
  <files>
    docs/LEVEL5_CHECKLIST.md
  </files>
  <action>
    Execute every local automated check and capture real exact outputs (summary lines, counts, exit codes) to record verbatim in `docs/LEVEL5_CHECKLIST.md` in Task 2:
    1. Release verification suite: `python -m unittest -v scripts/test_verify_release.py`
    2. Workflow lint: `python scripts/verify-release.py lint-workflow .github/workflows/ci.yml`
    3. Full tracked + history secret scan: `python scripts/verify-release.py scan-secrets --repo-root . --include-history`
    4. Real artifact checksum round-trip + tamper test inside an isolated `$env:TEMP\modorid-l5-checksum-test` directory (copies `mirror-helper/build/mirror-helper.jar` and `android-app/build/android-app.jar` if present, else synthetic files — generates `SHA256SUMS.txt`, runs `verify-checksums --strict` expecting exit `0`, flips 1 byte on the temp copy, runs `verify-checksums --strict` expecting non-zero exit `1`, then deletes the temp directory!).
    5. Protocol schema verification: `python protocol-spec/verify_schemas.py`
    6. Rust checks:
       - `cargo fmt --manifest-path desktop-app/Cargo.toml --all -- --check` (capture exit code & any pre-existing drift honestly — do NOT reformat unrelated Phase 1–4 crates silently!)
       - `cargo test --manifest-path desktop-app/Cargo.toml --workspace`
       - `cargo clippy --manifest-path desktop-app/Cargo.toml --workspace --all-targets -- -D warnings`
       - `cargo fmt --manifest-path desktop-app/src-tauri/Cargo.toml --all -- --check`
       - `cargo test --manifest-path desktop-app/src-tauri/Cargo.toml`
       - `cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings`
    7. UI syntax & strict-CSP parity check: `node --check desktop-app/src-tauri/ui/app.js` + Python CSP parity check matching `desktop-app/src-tauri/tauri.conf.json`.
    8. Compiled JVM test suites check (using existing compiled classes under `mirror-helper/build/classes/` and `android-app/build/classes-*`; report exact counts, or note if any class dir is absent).
    9. `git status --short` (read-only) confirming zero secrets/keystores/APKs/temp files untracked in the working tree.

    Note: do NOT skip commands or fabricate outputs; Task 2 records real results verbatim (including `[ ]` for anything that fails locally due to pre-existing drift or missing network/tools).
  </action>
  <verify>
    $env:Path = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;C:\Users\Acer\AppData\Local\Microsoft\WinGet\Packages\Google.flatbuffers_Microsoft.Winget.Source_8wekyb3d8bbwe;" + $env:Path
    $py = "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe"
    & $py -m unittest -v scripts/test_verify_release.py
    & $py scripts/verify-release.py lint-workflow .github/workflows/ci.yml
    & $py scripts/verify-release.py scan-secrets --repo-root . --include-history
    $tmp = Join-Path $env:TEMP ("modorid-l5-ck-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
      Set-Content -Path (Join-Path $tmp "sample-release.bin") -Value "modorid-checksum-roundtrip-v1" -NoNewline
      if (Test-Path "android-app/build/android-app.jar") { Copy-Item "android-app/build/android-app.jar" (Join-Path $tmp "android-app.jar") }
      if (Test-Path "mirror-helper/build/mirror-helper.jar") { Copy-Item "mirror-helper/build/mirror-helper.jar" (Join-Path $tmp "mirror-helper.jar") }
      $manifest = Join-Path $tmp "SHA256SUMS.txt"
      & $py scripts/verify-release.py generate-checksums $tmp --output $manifest
      & $py scripts/verify-release.py verify-checksums $tmp --manifest $manifest --strict
      Add-Content -Path (Join-Path $tmp "sample-release.bin") -Value "X" -NoNewline
      & $py scripts/verify-release.py verify-checksums $tmp --manifest $manifest --strict
      if ($LASTEXITCODE -eq 0) { throw "Tampered artifact unexpectedly passed verify-checksums!" }
      Write-Host "CHECKSUM_ROUNDTRIP_AND_TAMPER_DETECTION_OK"
    } finally {
      Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
    & $py protocol-spec/verify_schemas.py
    cargo test --manifest-path desktop-app/Cargo.toml --workspace
    cargo clippy --manifest-path desktop-app/Cargo.toml --workspace --all-targets -- -D warnings
    cargo test --manifest-path desktop-app/src-tauri/Cargo.toml
    cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings
    node --check desktop-app/src-tauri/ui/app.js
    @'
import json, re, pathlib
conf = json.loads(pathlib.Path("desktop-app/src-tauri/tauri.conf.json").read_text(encoding="utf-8"))
csp = conf["app"]["security"]["csp"]
html = pathlib.Path("desktop-app/src-tauri/ui/index.html").read_text(encoding="utf-8")
js = pathlib.Path("desktop-app/src-tauri/ui/app.js").read_text(encoding="utf-8")
css = pathlib.Path("desktop-app/src-tauri/ui/styles.css").read_text(encoding="utf-8")
assert csp in html, f"CSP mismatch: {csp}"
assert not re.search(r"<script(?![^>]*\bsrc=)|<style\b|\bstyle=|\bon[a-z]+\s*=|innerHTML|outerHTML|document\.write|\beval\(|new Function|https?://", html + css + js, re.I), "CSP violation found"
print("UI_CSP_PARITY_OK:", csp)
'@ | & $py -
    $fbJar = ".tools\flatbuffers-java\flatbuffers-java.jar"
    if (Test-Path "mirror-helper/build/classes/test") {
      $cpH = "mirror-helper/build/classes/wire;mirror-helper/build/classes/main;mirror-helper/build/classes/android;$fbJar;mirror-helper/build/classes/test"
      foreach ($cls in @("CoreLogicTest","WireFramingTest","MirrorSessionTest","SecurityTransportTest","DarkScreenAndUnlockTest")) {
        if (Test-Path "mirror-helper/build/classes/test/dev/modorid/helper/$cls.class") { java -cp $cpH "dev.modorid.helper.$cls" }
      }
    }
    if (Test-Path "android-app/build/classes-test") {
      $cpA = "android-app/build/classes-core;android-app/build/classes-test"
      foreach ($cls in @("CoreAppLogicTest","CoordinatorTest","SecurityUxTest")) {
        if (Test-Path "android-app/build/classes-test/dev/modorid/app/$cls.class") { java -cp $cpA "dev.modorid.app.$cls" }
      }
    }
    $fmtWs = cargo fmt --manifest-path desktop-app/Cargo.toml --all -- --check; Write-Host "RUSTFMT_WORKSPACE_EXIT=$LASTEXITCODE"
    $fmtTauri = cargo fmt --manifest-path desktop-app/src-tauri/Cargo.toml --all -- --check; Write-Host "RUSTFMT_TAURI_EXIT=$LASTEXITCODE"
    git status --short
  </verify>
  <done>All Phase 5 automated commands executed with real captured outputs, tamper detection confirmed non-zero exit, temp directory cleaned up, and `rustfmt --check` exit status recorded honestly.</done>
</task>

<task type="auto">
  <name>Author honest `docs/LEVEL5_CHECKLIST.md` and run markdown link integrity audit across all Phase 5 docs</name>
  <files>
    docs/LEVEL5_CHECKLIST.md
  </files>
  <action>
    1. Create `docs/LEVEL5_CHECKLIST.md` matching `docs/LEVEL3_CHECKLIST.md` tone and strict honesty rules:
       - **Section 1 — Local Host-Verified Automated Checks (`[x]` ONLY for commands that actually passed in Task 1, with real exact captured output!):**
         - `scripts/verify-release.py` + `scripts/test_verify_release.py` (exact test count).
         - `.github/workflows/ci.yml` structural YAML/security lint (exact `lint-workflow` output, parser used, SHA pinning status, `CI_CONSISTENCY_OK` output, `.github/workflows/.gitkeep` deleted).
         - Full Git tracked + history secret scan (`scan-secrets --include-history` result, noting any audited synthetic redaction fixtures explicitly!).
         - Deterministic `SHA-256` checksum round-trip & tamper detection proof.
         - `README.md` onboarding completeness & `docs/RELEASE_SIGNING.md` secret-name coverage.
         - Cross-repo regression sweep (`protocol-spec/verify_schemas.py`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `modorid-tauri` tests/clippy, `node --check`, `rustfmt --check` — ONLY mark `rustfmt` `[x]` if exit `0`, otherwise record under Section 2 with exact drift!).
         - Markdown link integrity audit (below).
       - **Section 2 — Remote-Only CI, Signing & Release Exit Gates (ALL `[ ]` unchecked until executed remotely / on clean devices!):**
         - Configure GitHub Repository/Environment Secrets (`ANDROID_KEYSTORE_*`, `TAURI_SIGNING_PRIVATE_KEY*`, optional Windows Authenticode & Apple Developer ID secrets) in GitHub `release` environment per `docs/RELEASE_SIGNING.md`.
         - Provision Gradle wrapper (`android-app/gradlew` + `mirror-helper/gradlew`), release `signingConfigs`, and JDK 17/21 CI verification (`./gradlew test lint` + signed `.apk`).
         - Provision `desktop-app/src-tauri/` bundler prerequisites (`build.rs`, `tauri-build`, app icons, `--features tauri-app`) for Windows `.msi`/`.exe`, macOS `.dmg`, and Linux `.AppImage`/`.deb`.
         - Resolve any remaining offline-unpinned GitHub Action SHAs (only if Task 1 of Plan 5.3 couldn't reach GitHub!).
         - Push a `v1.0.0-beta.1` tag to `origin` after merging to `main` and confirm `.github/workflows/ci.yml` passes all CI + `release-android` + `release-desktop` + `release-publish` jobs automatically.
         - Download every published artifact + `SHA256SUMS.txt` from GitHub Releases and verify every binary matches its published `SHA-256` checksum (`NFR-11`).
         - Execute fresh-install end-to-end onboarding test on a **clean PC + factory-reset Android phone** using **only `README.md`** (Shizuku / Wireless Debugging, OAuth 2.0 pairing, BLE/Wi-Fi Direct/LAN fallback, biometric gate, dark screen restore).
         - Complete remaining physical hardware / external gates cross-referenced in `docs/LEVEL1_CHECKLIST.md`..`docs/LEVEL4_CHECKLIST.md` (`docs/CHIPSET_MATRIX.md` `>= 2` chipsets, Wireshark capture, real OLED dark screen, real `BiometricPrompt`/Windows Hello).
    2. Run a Python markdown link integrity audit checking every relative file link `[text](path)` in `README.md`, `docs/RELEASE_SIGNING.md`, and `docs/LEVEL5_CHECKLIST.md` resolves to an existing file on disk (ignoring `http://`, `https://`, `#anchors`, and stripping `#line` suffixes).

    AVOID: Marking any remote GitHub Actions tag run, Secrets configuration, APK signature, or clean-PC install `[x]` without empirical evidence from the live remote run/devices.
    USE: Exact captured outputs, clear `[x]` vs `[ ]` separation, and automated relative-link verification.
  </action>
  <verify>
    Test-Path docs/LEVEL5_CHECKLIST.md
    $checked = (Select-String -Path docs/LEVEL5_CHECKLIST.md -Pattern "- \[x\]").Count
    $unchecked = (Select-String -Path docs/LEVEL5_CHECKLIST.md -Pattern "- \[ \]").Count
    if ($checked -lt 5 -or $unchecked -lt 5) { throw "Checklist balance unexpected: checked=$checked unchecked=$unchecked" }
    @'
import re, pathlib
broken = []
for doc_path in ["README.md", "docs/RELEASE_SIGNING.md", "docs/LEVEL5_CHECKLIST.md"]:
    p = pathlib.Path(doc_path)
    text = p.read_text(encoding="utf-8")
    for m in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", text):
        target = m.group(1).strip().split("#")[0]
        if not target or target.startswith(("http://", "https://", "mailto:")):
            continue
        resolved = (p.parent / target).resolve()
        if not resolved.exists():
            broken.append(f"{doc_path} -> {target}")
assert not broken, "Broken markdown links:\n  " + "\n  ".join(broken)
print("MARKDOWN_LINKS_OK (README.md, docs/RELEASE_SIGNING.md, docs/LEVEL5_CHECKLIST.md)")
'@ | & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" -
    Write-Host "docs/LEVEL5_CHECKLIST.md verified (checked=$checked, remote_or_manual_pending=$unchecked)"
  </verify>
  <done>`docs/LEVEL5_CHECKLIST.md` honestly separates local automated proofs from remote-only CI/signing/clean-device gates, and all relative markdown links across `README.md`, `docs/RELEASE_SIGNING.md`, and `docs/LEVEL5_CHECKLIST.md` resolve cleanly.</done>
</task>

## Must-Haves
- [ ] All local Phase 5 automated checks execute live with exact outputs recorded (including honest `rustfmt --check` and SHA-pinning status).
- [ ] `docs/LEVEL5_CHECKLIST.md` clearly distinguishes `[x]` local proofs from `[ ]` remote-only tag release, signing secrets, Gradle/Tauri bundler, and clean-PC/phone gates.
- [ ] Zero broken relative markdown links across `README.md`, `docs/RELEASE_SIGNING.md`, and `docs/LEVEL5_CHECKLIST.md`.

## Success Criteria
- [ ] All 2 tasks verified passing
- [ ] Zero fabricated CI runs, checksums, or clean-device passes anywhere
- [ ] Ready for independent Phase 5 verification (`gsd-verifier`) and branch review
