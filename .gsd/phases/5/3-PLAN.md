---
phase: 5
plan: 3
wave: 2
depends_on:
  - "1"
  - "2"
gap_closure: false
files_modified:
  - .github/workflows/.gitkeep
  - .github/workflows/ci.yml
autonomous: true
must_haves:
  truths:
    - "`.github/workflows/.gitkeep` is removed and replaced by a unified `.github/workflows/ci.yml` covering PR/push CI checks AND `v*` tag release builds/uploads."
    - "Top-level `permissions: {}` enforces least privilege; every job explicitly declares `permissions: contents: read` except `release-publish`, which alone declares `permissions: contents: write`; every job declares `timeout-minutes:`; every `actions/checkout` declares `persist-credentials: false`; zero `${{ github.event.* }}` script injection inside `run:` blocks; zero hardcoded keys/tokens/passwords anywhere."
    - "Every external `uses:` action reference is pinned to a real verified 40-character lowercase Git commit SHA resolved via `git ls-remote` (NEVER fabricated!). If outbound network access is unavailable in the execution environment, the executor stops short of fabricating SHAs, explicitly reports the blocker/unresolved refs, and documents the exact `git ls-remote` command without pretending pinning passed."
    - "PR/push CI jobs verify: (1) FlatBuffers schemas (`protocol-spec/verify_schemas.py` with `flatc 25.12.19`), (2) `scripts/test_verify_release.py`, `lint-workflow`, and `scan-secrets --include-history` (`fetch-depth: 0`), (3) Rust workspace `cargo fmt --check`, `cargo test --workspace`, and `cargo clippy --workspace --all-targets -- -D warnings`, (4) `desktop-app/src-tauri` `cargo fmt --check`, `cargo test`, `cargo clippy --all-targets -- -D warnings`, `node --check ui/app.js`, and strict CSP parity audit, and (5) `android-app` + `mirror-helper` JDK 17 `javac --release 17 -Xlint:all -Werror`, all JVM test suites, duplicate-class check, and `d8 --min-api 26` DEX packaging (plus automatic `./gradlew test lint` execution when Gradle wrapper exists)."
    - "Tag release jobs (`if: startsWith(github.ref, 'refs/tags/v')`, gated by `needs:` on all CI jobs) decode signing secrets exclusively into `$RUNNER_TEMP` with `if: always()` cleanup, fail fast if required signing secrets or `gradlew`/`tauri-app` bundler prerequisites are missing (NEVER falling back to debug signing or uploading empty stub artifacts), build Android APK (or DEX + explicit prerequisite failure) + Tauri Windows/macOS/Linux matrix installers, generate & verify `SHA256SUMS.txt` via `scripts/verify-release.py`, and publish via `softprops/action-gh-release`."
  artifacts:
    - ".github/workflows/ci.yml"
  key_links:
    - "`.github/workflows/ci.yml` invokes `scripts/verify-release.py` and `scripts/test_verify_release.py` from Plan 5.1."
    - "Every `secrets.*` name referenced in `.github/workflows/ci.yml` matches `docs/RELEASE_SIGNING.md` (Plan 5.2) character-for-character."
---

# Plan 5.3: Hardened Unified CI/CD & Release Pipeline (`.github/workflows/ci.yml`)

## Objective
Remove `.github/workflows/.gitkeep` and author a hardened, least-privilege, unified `.github/workflows/ci.yml` running full protocol, secret-scan, workflow-lint, Rust workspace, Tauri bridge/CSP, and Android/Java JVM+DEX verification on every PR/push, plus `v*` tag release jobs for signed Android APK, Windows/macOS/Linux Tauri desktop installers, deterministic `SHA256SUMS.txt` generation/verification, and GitHub Release publication (`REQ-14`, `NFR-11`).

## Context
Load these files for context:
- `.gsd/REQUIREMENTS.md` (`REQ-14`, `NFR-11`, `NFR-10`, `CON-01..CON-04`)
- `scripts/verify-release.py` (created in Plan 5.1 — exact CLI flags)
- `docs/RELEASE_SIGNING.md` (Plan 5.2 — exact GitHub Secrets names!)
- `protocol-spec/verify_schemas.py`
- `desktop-app/Cargo.toml`
- `desktop-app/src-tauri/Cargo.toml`
- `desktop-app/src-tauri/tauri.conf.json`
- `mirror-helper/build.gradle.kts` (`flatbuffers-java:25.2.10`, `compileSdk = 34`, `minSdk = 26`)
- `android-app/build.gradle.kts` (`compileSdk = 34`, `minSdk = 26`)
- `.gsd/phases/3/3-SUMMARY.md` & `.gsd/phases/4/2-PLAN.md` & `.gsd/phases/4/3-PLAN.md` (exact Java classes & JVM test runner class names!)

Toolchain / security notes:
- Do NOT fabricate 40-character Git commit SHAs! Resolve real SHAs using `git ls-remote` in Task 1; if outbound network is blocked in sandbox, request unsandboxed execution or report clearly — never invent hex hashes.
- Note actual `flatbuffers` versions from `build.gradle.kts`: `mirror-helper` uses `flatc 25.2.10` (for `flatbuffers-java:25.2.10` Java codegen) while `protocol-spec/verify_schemas.py` uses `flatc 25.12.19` (matching `desktop-app/Cargo.toml`).
- Verify exact Java test class names exist on disk before finalizing `ci.yml` (`CoreLogicTest`, `WireFramingTest`, `MirrorSessionTest`, `SecurityTransportTest`, `DarkScreenAndUnlockTest`, `CoreAppLogicTest`, `CoordinatorTest`, `SecurityUxTest`).
- Do NOT run `git commit`, `git add`, `git branch`, or `git tag`.

## Tasks

<task type="auto">
  <name>Resolve real commit SHAs for minimal GitHub Actions dependencies and remove `.github/workflows/.gitkeep`</name>
  <files>
    .github/workflows/.gitkeep
  </files>
  <action>
    1. Keep the third-party GitHub Actions surface strictly minimal:
       - `actions/checkout` (v4 line)
       - `actions/setup-python` (v5 line)
       - `actions/setup-java` (v4 line)
       - `actions/setup-node` (v4 line)
       - `actions/upload-artifact` (v4 line)
       - `actions/download-artifact` (v4 line)
       - `dtolnay/rust-toolchain` (master/stable ref -> pin exact commit SHA!)
       - `softprops/action-gh-release` (v2 line)
       *(Skip extra third-party actions like `setup-android` or `gitleaks-action` unless strictly needed — Android `cmdline-tools` install via official Google URL or runner preinstalled `$ANDROID_HOME` and `scripts/verify-release.py` reduce third-party supply-chain exposure!)*
    2. For each action repository above, query its **real** peeled commit SHA using read-only `git ls-remote`:
       - Example: `git ls-remote https://github.com/actions/checkout.git refs/tags/v4^{} refs/tags/v4`
       - Prefer the `^{}` commit SHA for annotated tags; record the exact `<40-hex> # <tag>` mapping!
       - **CRITICAL:** If outbound HTTPS is blocked in the sandbox, retry via documented/unsandboxed read-only `git ls-remote` OR clearly record each action as `UNRESOLVED_OFFLINE` so Task 2/3 can be completely honest (NEVER invent a random 40-hex string!).
    3. Remove the placeholder `.github/workflows/.gitkeep` file (it is replaced by `.github/workflows/ci.yml` in Task 2).
    4. Also inspect the actual test files present under `mirror-helper/src/test/java/dev/modorid/helper/` and `android-app/src/test/java/dev/modorid/app/` so every class compiled and executed by `ci.yml` exists verbatim!

    AVOID: Fabricating or guessing commit SHAs, adding unnecessary marketplace actions, or deleting `.github/workflows/` directory itself.
    USE: Minimal official actions + `dtolnay/rust-toolchain` + `softprops/action-gh-release`, peeled commit hashes from `git ls-remote`, and verified local Java test class names.
  </action>
  <verify>
    if (Test-Path .github/workflows/.gitkeep) { throw ".github/workflows/.gitkeep was not removed" }
    Get-ChildItem mirror-helper/src/test/java/dev/modorid/helper/*.java, android-app/src/test/java/dev/modorid/app/*.java | Select-Object FullName
  </verify>
  <done>`.github/workflows/.gitkeep` is deleted, real Java test classes are confirmed on disk, and real commit SHAs (or explicit offline unresolved status) are gathered from `git ls-remote` with zero fabricated hashes.</done>
</task>

<task type="auto">
  <name>Author hardened unified `.github/workflows/ci.yml` (CI checks + `v*` tag release pipeline)</name>
  <files>
    .github/workflows/ci.yml
  </files>
  <action>
    Write `.github/workflows/ci.yml` with clean YAML (2-space indentation, LF-friendly, zero tabs, zero duplicate keys, pinned SHAs with `# vX.Y.Z` trailing comments):

    - **Triggers (`on:`):**
      - `push:` branches `[main]`, tags `["v*"]`
      - `pull_request:` branches `[main]`
      - `workflow_dispatch:`
    - **Top-level least privilege & concurrency:**
      - `permissions: {}`
      - `concurrency:` `group: ${{ github.workflow }}-${{ github.ref }}`, `cancel-in-progress: ${{ !startsWith(github.ref, 'refs/tags/v') }}`
    - **CI Jobs (all `permissions: contents: read`, explicit `timeout-minutes:`, `actions/checkout` with `persist-credentials: false`):**
      1. **`protocol-spec`** (`ubuntu-latest`, `timeout-minutes: 10`):
         - Setup Python `3.12`.
         - Download official `flatc` `v25.12.19` Linux release zip from `google/flatbuffers` — verify the exact release asset filename on `github.com/google/flatbuffers/releases/tag/v25.12.19` (do NOT guess asset names like `g++-13` blindly; if offline, note the release asset URL in `docs/LEVEL5_CHECKLIST.md` as requiring remote confirmation) and verify `flatc --version` matches `25.12.19`.
         - Run `python3 protocol-spec/verify_schemas.py`.
      2. **`secret-and-workflow-audit`** (`ubuntu-latest`, `timeout-minutes: 10`):
         - Checkout with `fetch-depth: 0` (full history scan!).
         - Setup Python `3.12`.
         - Run `python3 -m unittest -v scripts/test_verify_release.py`.
         - Run `python3 scripts/verify-release.py lint-workflow .github/workflows/ci.yml`.
         - Run `python3 scripts/verify-release.py scan-secrets --repo-root . --include-history`.
      3. **`rust-workspace`** (`ubuntu-latest`, `timeout-minutes: 25`):
         - Install stable Rust with `components: rustfmt, clippy` (`dtolnay/rust-toolchain`).
         - Run `cargo fmt --manifest-path desktop-app/Cargo.toml --all -- --check`.
         - Run `cargo test --manifest-path desktop-app/Cargo.toml --workspace`.
         - Run `cargo clippy --manifest-path desktop-app/Cargo.toml --workspace --all-targets -- -D warnings`.
      4. **`rust-tauri`** (`ubuntu-latest`, `timeout-minutes: 20`):
         - Install stable Rust (`rustfmt`, `clippy`) + Node `20`.
         - Run `cargo fmt --manifest-path desktop-app/src-tauri/Cargo.toml --all -- --check`.
         - Run `cargo test --manifest-path desktop-app/src-tauri/Cargo.toml`.
         - Run `cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings`.
         - Run `node --check desktop-app/src-tauri/ui/app.js` + inline Python strict-CSP parity & unsafe-sink check matching `tauri.conf.json`.
      5. **`android-jvm-and-dex`** (`ubuntu-latest`, `timeout-minutes: 20`):
         - `actions/setup-java` (`distribution: temurin`, `java-version: "17"`).
         - Ensure Android SDK `platforms;android-34` and `build-tools;36.0.0` are installed via runner `sdkmanager` (using `$ANDROID_SDK_ROOT` / `$ANDROID_HOME`).
         - Fetch `flatc` `v25.2.10` (matching the real `google/flatbuffers` release asset name, never guessed) + `flatbuffers-java-25.2.10.jar` from official GitHub/Maven Central releases into `$RUNNER_TEMP`.
         - Compile `protocol-spec/*.fbs` with `flatc --java`, compile `mirror-helper` (pure + wire + Android wrappers) and `android-app` (pure + Android wrappers) using `javac --release 17 -Xlint:all -Werror`.
         - Run **all** verified JVM test suites on desktop JVM (`mirror-helper`: `CoreLogicTest`, `WireFramingTest`, `MirrorSessionTest`, `SecurityTransportTest`, `DarkScreenAndUnlockTest`; `android-app`: `CoreAppLogicTest`, `CoordinatorTest`, `SecurityUxTest`).
         - Check zero duplicate `.class` entries across `mirror-helper/build/classes/{wire,main,android}`, package `mirror-helper.jar` and `android-app.jar` via `d8 --min-api 26`, verify `classes.dex` exists in both.
         - Conditional Gradle gate: if `android-app/gradlew` and `mirror-helper/gradlew` exist, run `./gradlew test lint`; otherwise print explicit `::notice::` pointing to `docs/RELEASE_SIGNING.md` (honest — never fakes a Gradle lint pass!).
         - Upload `mirror-helper.jar` + `android-app.jar` DEX bundles as workflow artifacts (`retention-days: 14`).
    - **Tag Release Jobs (`if: startsWith(github.ref, 'refs/tags/v')`, `needs: [protocol-spec, secret-and-workflow-audit, rust-workspace, rust-tauri, android-jvm-and-dex]`):**
      6. **`release-android`** (`ubuntu-latest`, `permissions: contents: read`, `timeout-minutes: 25`):
         - Env maps `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD` strictly from `${{ secrets.* }}` (never hardcoded!).
         - Fail fast with `::error::` naming `docs/RELEASE_SIGNING.md` if any required Android signing secret is empty or if `android-app/gradlew` is not yet provisioned (NO silent fallback to unsigned/debug APK on a `v*` tag!).
         - Decodes `ANDROID_KEYSTORE_BASE64` strictly into `$RUNNER_TEMP/release.keystore`, builds `./gradlew assembleRelease`, signs/verifies with `apksigner verify --verbose`, moves signed `.apk` into `release-android-out/`, uploads artifact (`if-no-files-found: error`).
         - `if: always()` cleanup step removes `$RUNNER_TEMP/release.keystore` (`rm -f "$RUNNER_TEMP/release.keystore"`).
      7. **`release-desktop`** (matrix `[windows-latest, macos-latest, ubuntu-latest]`, `fail-fast: false`, `permissions: contents: read`, `timeout-minutes: 40`):
         - Passes `TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`, `WINDOWS_CERTIFICATE`, `WINDOWS_CERTIFICATE_PASSWORD`, `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID` strictly via `${{ secrets.* }}` env vars (exact names matching `docs/RELEASE_SIGNING.md`!).
         - Installs Linux WebKitGTK/GTK/BlueZ build deps on `ubuntu-latest`.
         - Verifies `desktop-app/src-tauri/build.rs` and `icons/` exist before attempting Tauri bundle build (`--features tauri-app`); fails loudly with `::error::` referencing `docs/RELEASE_SIGNING.md` if Tauri bundler prerequisites aren't yet checked in (never uploads empty stub installers!).
         - Uploads platform installers (`.msi`/`.exe`, `.dmg`, `.AppImage`/`.deb`) as `desktop-installers-${{ matrix.os }}` (`if-no-files-found: error`).
      8. **`release-publish`** (`ubuntu-latest`, `needs: [android-jvm-and-dex, release-android, release-desktop]`, **`permissions: contents: write`** — ONLY job with write permission!, `timeout-minutes: 10`):
         - Downloads artifacts from `android-jvm-and-dex`, `release-android`, and `release-desktop` into `dist/` (`merge-multiple: true` or explicit flattened copy).
         - Runs `python3 scripts/verify-release.py generate-checksums dist --output dist/SHA256SUMS.txt`.
         - Runs `python3 scripts/verify-release.py verify-checksums dist --manifest dist/SHA256SUMS.txt --strict`.
         - Uploads `dist/*` (APK, installers, DEX helpers, `SHA256SUMS.txt`) via `softprops/action-gh-release` (`generate_release_notes: true`, `fail_on_unmatched_files: true`).

    AVOID: Putting `contents: write` at workflow top-level, referencing `secrets.*` inside `echo`, interpolating `${{ github.event.* }}` inside `run:`, inventing fake SHAs, falling back to debug signing on `v*` tags, or skipping `rm -f "$RUNNER_TEMP/release.keystore"`.
    USE: Strict `permissions: {}` default, `$RUNNER_TEMP` secret isolation with `if: always()` wipe, exact `docs/RELEASE_SIGNING.md` secret names, and `scripts/verify-release.py` directly.
  </action>
  <verify>
    Test-Path .github/workflows/ci.yml
    & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" scripts/verify-release.py lint-workflow .github/workflows/ci.yml
    & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" scripts/verify-release.py scan-secrets --repo-root .
  </verify>
  <done>`.github/workflows/ci.yml` passes `verify-release.py lint-workflow` (exit `0`, full SHA pinning, least-privilege permissions, zero injection, acyclic `needs:`, zero hardcoded secrets) and `scan-secrets` finds zero leaks. *(If outbound HTTPS prevented resolving SHAs in Task 1, report that explicitly instead of forcing a fake pass!)*</done>
</task>

<task type="auto">
  <name>Cross-check secret names against `docs/RELEASE_SIGNING.md` and validate `ci.yml` Java/Rust commands match repo layout</name>
  <files>
    .github/workflows/ci.yml
  </files>
  <action>
    Run a deterministic consistency check proving:
    1. Every `secrets.<NAME>` referenced in `.github/workflows/ci.yml` is explicitly documented in `docs/RELEASE_SIGNING.md` (zero drift / typo!).
    2. Every repository path referenced in `.github/workflows/ci.yml` (`protocol-spec/verify_schemas.py`, `scripts/verify-release.py`, `scripts/test_verify_release.py`, `desktop-app/Cargo.toml`, `desktop-app/src-tauri/Cargo.toml`, `desktop-app/src-tauri/tauri.conf.json`, `desktop-app/src-tauri/ui/app.js`, `android-app/src/main/AndroidManifest.xml`, and every JVM test class name) exists on disk!
    3. Confirm `permissions: contents: write` appears **exactly once** (only on `release-publish`), and `persist-credentials: false` count equals `actions/checkout` count!
    4. Fix any mismatch directly in `.github/workflows/ci.yml` and re-run `lint-workflow`.
  </action>
  <verify>
    @'
import re, pathlib
ci = pathlib.Path(".github/workflows/ci.yml").read_text(encoding="utf-8")
doc = pathlib.Path("docs/RELEASE_SIGNING.md").read_text(encoding="utf-8")

secrets = sorted(set(re.findall(r"secrets\.([A-Z0-9_]+)", ci)))
missing_docs = [s for s in secrets if s not in doc]
assert not missing_docs, f"Secrets undocumented in docs/RELEASE_SIGNING.md: {missing_docs}"

writes = re.findall(r"contents:\s*write", ci)
assert len(writes) == 1, f"Expected exactly 1 'contents: write' (release-publish), found {len(writes)}"

checkouts = len(re.findall(r"uses:\s*actions/checkout@", ci))
no_persist = len(re.findall(r"persist-credentials:\s*false", ci))
assert checkouts >= 1 and checkouts == no_persist, f"checkout={checkouts} vs persist-credentials:false={no_persist}"

for p in [
    "protocol-spec/verify_schemas.py",
    "scripts/verify-release.py",
    "scripts/test_verify_release.py",
    "desktop-app/Cargo.toml",
    "desktop-app/src-tauri/Cargo.toml",
    "desktop-app/src-tauri/tauri.conf.json",
    "desktop-app/src-tauri/ui/app.js",
    "android-app/src/main/AndroidManifest.xml",
]:
    assert pathlib.Path(p).is_file(), f"Missing path referenced by ci.yml: {p}"

print(f"CI_CONSISTENCY_OK secrets={len(secrets)} checkouts={checkouts} writes={len(writes)}")
'@ | & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" -
  </verify>
  <done>All `secrets.*` match `docs/RELEASE_SIGNING.md` 1:1, `contents: write` appears exactly once (`release-publish`), every `actions/checkout` disables `persist-credentials`, and every referenced repo path exists on disk.</done>
</task>

## Must-Haves
- [ ] `.github/workflows/.gitkeep` removed; `.github/workflows/ci.yml` covers protocol, secret/workflow audit, Rust workspace, Tauri bridge/CSP, Android JVM+DEX, and `v*` tag release jobs.
- [ ] Least-privilege permissions (`permissions: {}` top-level, single `contents: write` job), `persist-credentials: false`, zero script injection, zero hardcoded secrets, and real SHA pinning (never fabricated).
- [ ] 100% consistency between `ci.yml` secret names, repo paths, and `docs/RELEASE_SIGNING.md`.

## Success Criteria
- [ ] All 3 tasks verified passing (or explicit offline SHA-resolution note reported honestly)
- [ ] Record exact job list, pinned SHAs (with `# vX.Y.Z`), and `CI_CONSISTENCY_OK` output in execution summary
