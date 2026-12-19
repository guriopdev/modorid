---
phase: 5
plan: 1
wave: 1
depends_on: []
gap_closure: false
files_modified:
  - scripts/verify-release.py
  - scripts/test_verify_release.py
autonomous: true
must_haves:
  truths:
    - "`scripts/verify-release.py` is 100% Python stdlib-only (zero pip installs required), works identically on Windows (`python.exe` / `py`), macOS, and Linux (`python3`), and never writes temporary artifacts into the repository."
    - "`generate-checksums` deterministically emits lowercase SHA-256 `SHA256SUMS.txt` entries sorted lexicographically by POSIX relative path (two-space separator compatible with `sha256sum -c` and `Get-FileHash`), and `verify-checksums` detects modified bytes, missing files, unexpected extra files (when `--strict`), and malformed manifest lines with non-zero exit code (`NFR-11`)."
    - "`scan-secrets` checks Git-tracked filenames (blocking `*.jks`, `*.keystore`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `.env`, `.env.*`, `local.properties`, `google-services.json`, `*.apk`, `*.aab`), scans tracked file contents (and optional `--include-history` across `git log --all -p --no-color`) for PEM private-key blocks, AWS keys, GitHub/Slack/Stripe tokens, Google API/OAuth tokens, and hardcoded CI signing secrets — never printing full matched secret values (redacts output!) and never broadly suppressing `tests/` directories."
    - "`lint-workflow` validates `.github/workflows/ci.yml` syntax (using PyYAML if installed, or an explicit strict stdlib YAML structure validator covering tabs, indentation, duplicate keys, required top-level `name`/`on`/`permissions`/`jobs`, job `runs-on`/`steps`), enforces least-privilege `permissions:` (forbids `write-all` / missing top-level `permissions:`), forbids `${{ github.event.* }}` interpolation inside `run:` blocks, forbids `persist-credentials: true` / missing `persist-credentials: false` on `actions/checkout`, forbids hardcoded signing passwords, and enforces 40-hex commit-SHA pinning on every `uses:` line (with explicit loud-warning `--allow-unpinned-tags` flag solely for offline syntax checks)."
    - "`scripts/test_verify_release.py` (`unittest`) passes 100% offline using runtime-constructed synthetic secret sentinels so the test suite itself contains zero committed secret literals."
  artifacts:
    - "scripts/verify-release.py"
    - "scripts/test_verify_release.py"
  key_links:
    - "`.github/workflows/ci.yml` (Plan 5.3) invokes `scripts/test_verify_release.py`, `scripts/verify-release.py lint-workflow`, `scripts/verify-release.py scan-secrets --include-history`, `generate-checksums`, and `verify-checksums`."
    - "`docs/RELEASE_SIGNING.md` and `README.md` (Plan 5.2) document `scripts/verify-release.py` checksum verification commands."
---

# Plan 5.1: Cross-Platform Release Verification CLI (`scripts/verify-release.py`) & Unit Tests

## Objective
Create a zero-dependency, stdlib-only Python CLI (`scripts/verify-release.py`) implementing deterministic `SHA-256` checksum generation/verification (`SHA256SUMS.txt`), Git-tracked and Git-history secret scanning (with redacted reporting and zero broad test-directory blind spots), and strict GitHub Actions workflow YAML/security linting — backed by comprehensive `unittest` coverage (`scripts/test_verify_release.py`) using runtime-constructed synthetic sentinels.

## Context
Load these files for context:
- `.gsd/SPEC.md` (Non-Goals, `CON-01..CON-04`, Success Criteria Level 5)
- `.gsd/REQUIREMENTS.md` (`REQ-14`, `NFR-11`)
- `.gitignore` (forbidden secret/artifact extensions)
- `protocol-spec/verify_schemas.py` (match repository Python stdlib coding style and error reporting conventions)
- `desktop-app/crates/modorid-logging/tests/log_sanitization.rs` (lines 68-100 — inspect known synthetic redaction test fixtures)

Toolchain notes:
- Python path on Windows host: `C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe` (bare `python` hits Microsoft Store alias stub; use full path in PowerShell `<verify>` blocks).
- Keep `scripts/verify-release.py` 100% Python stdlib (`argparse`, `hashlib`, `json`, `os`, `re`, `subprocess`, `sys`, `pathlib`, `tempfile`, `typing`), with optional opportunistic `import yaml` when PyYAML happens to be installed on CI runners.
- Do NOT write literal fake secrets (`ghp_...`, `-----BEGIN PRIVATE KEY-----`, `ya29....`, `AKIA...`) into `scripts/test_verify_release.py` or `scripts/verify-release.py` — assemble synthetic test strings dynamically via `"".join(...)` / repetition so `scan-secrets` stays clean with zero self-exemptions!
- Do NOT run `git commit`, `git add`, `git branch`, or any Git write command.

## Tasks

<task type="auto">
  <name>Implement `scripts/verify-release.py` subcommands for checksums and secret scanning</name>
  <files>
    scripts/verify-release.py
  </files>
  <action>
    Create `scripts/verify-release.py` (`#!/usr/bin/env python3`, `from __future__ import annotations`) with `argparse` subcommands (leaving `lint-workflow` cleanly implemented in Task 2 so Task 1 stays focused and testable immediately):

    1. **`generate-checksums <target_dir> --output <manifest_path> [--exclude-name SHA256SUMS.txt]`**:
       - Validates `<target_dir>` exists and is a directory.
       - Walks files recursively (ignoring directories, symlinks escaping `<target_dir>`, and the output manifest file itself / `--exclude-name`).
       - Computes streaming `hashlib.sha256()` (64 KiB chunks — handles multi-GB installers without loading into RAM).
       - Formats lines as `<64-hex-lowercase>  <posix/relative/path>\n` (standard GNU `sha256sum` double-space format), sorted lexicographically by POSIX relative path, UTF-8 LF (`newline="\n"`).
       - Writes atomically via temp file in destination parent dir (or direct write if same dir).
       - Exits `1` if zero input files exist (unless `--allow-empty` is passed).

    2. **`verify-checksums <target_dir> --manifest <manifest_path> [--strict]`**:
       - Parses `<manifest_path>` line-by-line (skips blank lines and `#` comments).
       - Validates each line matches `^([0-9a-f]{64})  (.+)$` (rejects CRLF trailing artifacts via `.rstrip("\r\n")`, rejects absolute paths, rejects `..` path traversal segments, rejects duplicate paths!).
       - Recomputes streaming SHA-256 of every referenced file and compares using `hmac.compare_digest` (constant-time).
       - Reports missing files, mismatched hashes, and (when `--strict`) any extra unlisted files present under `<target_dir>` (excluding manifest filename itself).
       - Exits `0` only when all entries match and manifest is non-empty; otherwise exits `1` with actionable stderr lines.

    3. **`scan-secrets [--repo-root .] [--include-history] [--strict] [--json]`**:
       - Uses read-only `git -C <repo_root> ls-files -z --cached --others --exclude-standard` to enumerate tracked AND non-gitignored newly created files (never walks ignored local dirs like `.tools/`, `target/`, `build/`, or user-local `google-services.json`, so Phase 5 files created before commit are still audited!).
       - Checks **forbidden tracked filenames** (case-insensitive):
         - Extensions: `.jks`, `.keystore`, `.pem`, `.key`, `.p12`, `.pfx`, `.apk`, `.aab`
         - Basenames: `.env`, `local.properties`, `google-services.json`, and `.env.*` (except `.env.example` / `.env.sample`).
       - Checks **high-confidence secret content patterns** (binary files skipped cleanly by NUL-byte sniff in first 8 KiB):
         - `pem_private_key`: `BEGIN [A-Z0-9 ]*PRIVATE KEY`
         - `aws_access_key`: `\bAKIA[0-9A-Z]{16}\b`
         - `github_token`: `\b(?:gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b`
         - `google_api_key`: `\bAIza[0-9A-Za-z\-_]{35}\b`
         - `google_oauth_token`: `\bya29\.[0-9A-Za-z\-_]{20,}\b`
         - `slack_token`: `\bxox[baprs]-[0-9A-Za-z\-]{10,}\b`
         - `stripe_live_key`: `\bsk_live_[0-9A-Za-z]{20,}\b`
         - `hardcoded_signing_secret`: lines assigning `ANDROID_KEYSTORE_PASSWORD|KEYSTORE_PASSWORD|ANDROID_KEY_PASSWORD|KEY_PASSWORD|TAURI_SIGNING_PRIVATE_KEY|TAURI_SIGNING_PRIVATE_KEY_PASSWORD|WINDOWS_CERTIFICATE_PASSWORD|APPLE_PASSWORD` to a literal quoted/unquoted value (excluding `${{ secrets.* }}`, `$env:`, `${...}`, `<placeholder>`, `***`, empty strings, and documentation placeholders containing `YOUR_` / `EXAMPLE`).
       - **Redaction rule:** Output NEVER prints raw matched secrets — prints only `<rule_id>`, `<path>:<line_or_commit>`, and first 4 + `...<len>chars` preview.
       - **Synthetic test fixture audit rule (narrow, non-blind):** When NOT `--strict`, allow a match ONLY if the exact file path is in an explicitly documented `AUDITED_SYNTHETIC_TEST_FILES` set (initially `{"desktop-app/crates/modorid-logging/tests/log_sanitization.rs", "android-app/src/test/java/dev/modorid/app/SecurityUxTest.java"}`) **AND** the matched line/snippet contains an explicit synthetic marker (`FAKE`, `SYNTH`, `FakeEd25519KeyBody`, `SUPER_SECRET`, `TEST_TOKEN`, `EXAMPLE`, `PLACEHOLDER`, `redaction`) — emit `NOTE [synthetic-test-fixture]` instead of silently hiding it! Any real-looking secret even inside those files STILL fails with exit `1`.
       - When `--include-history` is set, runs read-only `git -C <repo_root> log --all -p --no-color --diff-filter=AM -U0 --format=commit:%H` and scans added lines (`+` excluding `+++ `) with the same rules (tracking current commit SHA + file path from `diff --git a/... b/...`). Note: skip `dev/null` and apply the same narrow synthetic marker check only to audited test paths.
       - Note: do NOT run `git add`/`git commit`; only read-only `git ls-files` and `git log`.

    AVOID: Printing raw secret values in error messages, reading `target/`/`node_modules/`/`build/` into memory, accepting `..` in `SHA256SUMS.txt` paths, or broadly allowlisting `tests/`.
    USE: Streaming 64 KiB SHA-256 reads, `hmac.compare_digest`, NUL-byte binary sniff, and redacted finding reports.
  </action>
  <verify>
    & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" scripts/verify-release.py --help
    & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" -m py_compile scripts/verify-release.py
  </verify>
  <done>`scripts/verify-release.py` compiles cleanly under `py_compile`, prints `--help` listing `generate-checksums`, `verify-checksums`, and `scan-secrets`, and uses only Python stdlib imports.</done>
</task>

<task type="auto">
  <name>Add `lint-workflow` YAML/security linter subcommand to `scripts/verify-release.py`</name>
  <files>
    scripts/verify-release.py
  </files>
  <action>
    Add the `lint-workflow <workflow_path> [--allow-unpinned-tags] [--json]` subcommand to `scripts/verify-release.py`:

    1. **YAML syntax validation (dual backend — honest reporting):**
       - First attempt `import yaml` (`yaml.safe_load(text)` with a duplicate-key-detecting `SafeLoader` subclass!). If PyYAML is installed, validate full YAML grammar and report `parser=pyyaml`.
       - Otherwise fall back to a strict stdlib structural YAML validator (`parser=stdlib-structural`) that checks:
         - Valid UTF-8, zero tab characters in leading indentation.
         - Consistent 2-space block indentation (rejects odd/unaligned indent jumps and unclosed single/double quotes on scalar lines).
         - Zero duplicate top-level keys and zero duplicate job IDs under `jobs:`.
         - Parses top-level keys (`name`, `on`, `permissions`, `concurrency`, `env`, `jobs`), each job's `permissions`, `runs-on`, `timeout-minutes`, `needs`, `if`, and `steps` list (`uses:`, `run:`, `with:`, `env:`).
         - Clearly prints `NOTE: PyYAML not installed; validated with stdlib structural YAML checker`.
    2. **Security & supply-chain policy checks (`NFR-11`, `REQ-14`):**
       - Top-level `name`, `on`, `permissions`, and `jobs` must all exist and be non-empty (`on:` triggers present; `permissions:` must NOT be `write-all` or `read-all` — prefer `{}` or `contents: read`!).
       - Every job must declare `runs-on`, `timeout-minutes`, and explicit `permissions:` (forbids `write-all`).
       - Every `uses: owner/repo@ref` action reference (ignoring local `./...` and `docker://` only if noted, rejecting unpinned `docker://...:latest`):
         - By default requires `@[0-9a-f]{40}` (full 40-char lowercase Git commit SHA) with a version tag comment recommended (warn if no `# v...` comment).
         - When `--allow-unpinned-tags` is explicitly passed, permits `@vX.Y.Z` immutable-looking semver tags while STILL rejecting `@main`, `@master`, `@HEAD`, `@latest` and printing a loud `WARN [unpinned-tag-allowed]` summary!
       - Every `actions/checkout@...` step must set `persist-credentials: false` inside its `with:` block (prevents leaking `GITHUB_TOKEN` into `.git/config` or build scripts).
       - Every `run:` block is checked against `${{ github.event.` untrusted-input shell interpolation (must pass through `env:` instead to prevent GitHub Actions script injection!).
       - Hardcoded secret check on workflow text using the same `hardcoded_signing_secret` + high-confidence token rules from `scan-secrets` (ensures zero tokens/passwords in CI YAML).
       - Verify `jobs.<id>.needs` references only existing job IDs and has zero dependency cycles (simple DFS cycle check!).
       - Verify no `secrets` literal is echoed inside `run:` (`echo` + `secrets.`).

    AVOID: Silently ignoring unpinned `@v4` or `@main` action refs, allowing missing top-level `permissions:`, or skipping cycle checks on `needs:`.
    USE: Fail-closed checks returning exit code `1` on any error, PyYAML when present + strict stdlib fallback when absent, and explicit `WARN` banner whenever `--allow-unpinned-tags` is used.
  </action>
  <verify>
    & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" -m py_compile scripts/verify-release.py
    & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" scripts/verify-release.py lint-workflow --help
  </verify>
  <done>`lint-workflow` subcommand is wired, compiles cleanly, displays `--allow-unpinned-tags` and `--json` options in `--help`, and enforces least-privilege permissions, SHA pinning, `persist-credentials: false`, DAG acyclicity, and injection checks.</done>
</task>

<task type="auto">
  <name>Write `scripts/test_verify_release.py` and run offline self-tests + initial repo secret scan</name>
  <files>
    scripts/test_verify_release.py
  </files>
  <action>
    Write a comprehensive `unittest` suite in `scripts/test_verify_release.py` importing `scripts/verify-release.py` via `importlib.util.spec_from_file_location`:
    - Construct ALL synthetic secret sentinels dynamically at runtime (`"".join([...])` / string multiplication) so zero secret-like literals ever live on disk in `scripts/test_verify_release.py`!
    - Test cases:
      1. `test_checksums_generate_verify_roundtrip_and_determinism`: generates `SHA256SUMS.txt` twice over nested files (`a/one.bin`, `b.txt`, `windows.msi`), asserts byte-identical sorted POSIX paths with double-space separator, verifies exit `0`.
      2. `test_checksums_detect_tamper_missing_extra_and_traversal`: modifies 1 byte -> fail; deletes 1 file -> fail; adds unlisted file -> passes without `--strict` and fails with `--strict`; injects `../evil` path in manifest -> fail; injects uppercase/short hash -> fail.
      3. `test_secret_scan_catches_forbidden_filenames_and_patterns`: creates isolated temp Git-like/mock repo (or calls scanner helper directly without mutating project `.git`!) verifying `.jks`, `.keystore`, `.pem`, `.key`, `.env`, `local.properties`, `google-services.json`, `.apk`, `.aab` are flagged (while `.env.example` passes), and synthetic PEM/AWS/GitHub/Google API/OAuth/Slack/Stripe/hardcoded-password patterns are ALL caught with **redacted** output (full sentinel MUST NOT appear in stdout/stderr!).
      4. `test_synthetic_fixture_rule_never_hides_real_looking_secret`: proves even on an audited test path, a token lacking synthetic markers STILL triggers failure, while a marked synthetic redaction fixture emits `NOTE` and passes non-strict (and fails under `--strict`).
      5. `test_workflow_lint_accepts_hardened_fixture`: valid workflow with `permissions: {}`, job `permissions: contents: read`, `persist-credentials: false`, `timeout-minutes: 15`, 40-hex pinned SHAs, and clean `needs:` passes with exit `0`.
      6. `test_workflow_lint_rejects_security_violations`: separately breaks each rule (tab indent, duplicate job ID, `write-all`, missing top-level `permissions`, unpinned `@v4`, `@main` even with `--allow-unpinned-tags`, missing `persist-credentials: false`, `${{ github.event.pull_request.title }}` inside `run:`, hardcoded `ANDROID_KEYSTORE_PASSWORD: realvalue`, cyclic `needs:`, missing `needs:` target) and confirms every single violation fails with exit `1`.
    - Run `scripts/test_verify_release.py` AND run `scripts/verify-release.py scan-secrets` against the real repo (read-only) to inspect real repo status before Wave 2/3!

    AVOID: Calling `git init` or mutating the repository's `.git/` directory, or placing literal fake tokens in `test_verify_release.py`.
    USE: `tempfile.TemporaryDirectory()`, runtime-assembled sentinels, and direct invocation of `verify-release.py` functions + CLI subprocesses.
  </action>
  <verify>
    & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" -m unittest -v scripts/test_verify_release.py
    & "C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe" scripts/verify-release.py scan-secrets --repo-root .
  </verify>
  <done>All `unittest` cases in `scripts/test_verify_release.py` pass with exit `0`, zero synthetic secrets exist literally on disk in `scripts/`, and `scan-secrets` runs cleanly against the real repository (reporting any genuine hits honestly without hiding them).</done>
</task>

## Must-Haves
- [ ] `scripts/verify-release.py` is stdlib-only and provides `generate-checksums`, `verify-checksums`, `scan-secrets`, and `lint-workflow`.
- [ ] Checksum round-trip, tamper/traversal detection, secret-pattern redaction, and workflow security rules are all proven by `scripts/test_verify_release.py`.
- [ ] Real repo `scan-secrets` run passes (or reports exact pre-existing synthetic test fixtures explicitly audited — never blindly suppressed).

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Record exact unit test count and `scan-secrets` summary in execution summary
