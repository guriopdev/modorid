---
phase: 5
plan: 1
completed_at: 2026-12-19T16:45:00Z
branch: chore/level-5-release-pipeline
commits: none (orchestrator commits verified files)
---

# Summary: Cross-Platform Release Verification CLI (`scripts/verify-release.py`) & Unit Tests

## Results
- 3/3 tasks completed and verified.
- `scripts/verify-release.py` implemented using 100% Python stdlib (with opportunistic PyYAML backend when installed; host ran `stdlib-structural` because `pyyaml: False`).
- `scripts/test_verify_release.py` passed **7/7** unit tests (`OK`, 19.571s) offline using runtime-assembled synthetic secret sentinels.
- Read-only `scan-secrets` audited **296** tracked/unignored files (and full `git log --all` history with `--include-history`): **0** real secrets, **0** forbidden filenames, **0** hits in `scripts/`. Found **9** pre-existing doc/test-assertion hits in working tree (+ **7** matching historical additions) and **6** working-tree (+ **6** historical) audited synthetic fixture `NOTE` entries — documented honestly below for Plan 5.3 CI follow-up.

## Tasks Completed
| Task | Description | Commit | Status |
|------|-------------|--------|--------|
| 1 | Implement `generate-checksums`, `verify-checksums`, and `scan-secrets` in `scripts/verify-release.py` | Pending (orchestrator) | ✅ |
| 2 | Add `lint-workflow` dual-backend YAML/security linter subcommand to `scripts/verify-release.py` | Pending (orchestrator) | ✅ |
| 3 | Write `scripts/test_verify_release.py`, run offline self-tests, and run read-only repo secret scan | Pending (orchestrator) | ✅ |

## Files Changed
- `scripts/verify-release.py` — New stdlib-only CLI providing `generate-checksums`, `verify-checksums`, `scan-secrets`, and `lint-workflow` (streaming 64 KiB SHA-256, `hmac.compare_digest`, atomic manifest writes, traversal/duplicate/CRLF checks, forbidden filename & high-confidence pattern scanning with redaction, narrow `AUDITED_SYNTHETIC_TEST_FILES` non-blind `NOTE` reporting, optional `--include-history`, dual PyYAML/`stdlib-structural` YAML validation, least-privilege permissions, 40-hex SHA pinning with `--allow-unpinned-tags` warning mode, `persist-credentials: false`, untrusted `github.event.*` injection check, `echo secrets.*` check, and `needs:` DFS cycle check).
- `scripts/test_verify_release.py` — New offline `unittest` suite (7 tests including 17 `subTest` workflow violation cases) covering determinism, tamper/missing/extra/traversal/malformed/duplicate checksum failures, forbidden filenames (with `.env.example`/`.env.sample` allowed), all 8 secret pattern rules with redaction checks across text & JSON outputs, safe placeholder exclusions, non-blind synthetic fixture enforcement, history diff parsing, hardened workflow acceptance, loud `--allow-unpinned-tags` semver warning, and all workflow security violation rejections. All synthetic sentinels are constructed dynamically at runtime.
- `.gsd/phases/5/1-SUMMARY.md` — This summary.

## Deviations Applied
- `[Rule 1 - Bug]` Updated `HARDCODED_SECRET_RE` unquoted value branch in `scripts/verify-release.py` from `[^\s#,;)}]+` to `[^\s#,;)}"']+` and added explicit `\$\{[^}]*\}` branch before it. Previously, Python string literals in tests/code caused trailing `"` to be absorbed into unquoted values (breaking `APPLE_PASSWORD=<placeholder>`, `$env:...`, and `***` exclusions), and `}` in the negated class truncated `${TAURI_SIGNING_PRIVATE_KEY}` before its closing brace (causing `9 != 8` in `test_secret_scan_catches_forbidden_filenames_and_patterns`).
- `[Rule 1 - Bug]` Dynamically assembled the key name (`f"{'ANDROID_KEYSTORE'}_PASSWORD"`) in two synthetic test lines of `scripts/test_verify_release.py` (lines 253 and 433) so the test suite itself produces zero `scan-secrets` findings without any exemption.

## Verification Outputs

### Environment & Syntax
- Python: `C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe` (Python 3.14.2)
- `pyyaml` availability check: `pyyaml: False` (exercised `stdlib-structural` YAML validator)
- `verify-release.py --help`: exit `0`, lists `{generate-checksums,verify-checksums,scan-secrets,lint-workflow}` (Task 1 checked before Task 2; Task 2 checked `lint-workflow --help` with `--allow-unpinned-tags` and `--json`)
- `python -m py_compile scripts/verify-release.py scripts/test_verify_release.py`: exit `0`

### Unit Tests (`unittest -v scripts/test_verify_release.py`)
Exit code: `0`
```text
test_checksums_detect_tamper_missing_extra_and_traversal ... ok
test_checksums_generate_verify_roundtrip_and_determinism ... ok
test_secret_scan_catches_forbidden_filenames_and_patterns ... ok
test_synthetic_fixture_rule_never_hides_real_looking_secret ... ok
test_workflow_lint_accepts_hardened_fixture ... ok
test_workflow_lint_allow_unpinned_semver_warns_loudly ... ok
test_workflow_lint_rejects_security_violations ... ok

Ran 7 tests in 19.571s

OK
```

### Real Repo Secret Scan — Working Tree (`scan-secrets --repo-root .`)
Exit code: `1` (0 real secrets, 0 forbidden filenames, 0 hits in `scripts/`; 9 pre-existing doc/test-assertion hits, 6 audited synthetic test `NOTE`s across 296 files):
```text
ERROR [pem_private_key] .gsd/phases/4/5-PLAN.md:142 (BEGI...17chars): Matched secret pattern 'pem_private_key'
ERROR [pem_private_key] .gsd/phases/5/1-PLAN.md:42 (BEGI...17chars): Matched secret pattern 'pem_private_key'
ERROR [hardcoded_signing_secret] .gsd/phases/5/1-PLAN.md:151 (real...10chars): Hardcoded value assigned to 'ANDROID_KEYSTORE_PASSWORD'
ERROR [pem_private_key] android-app/src/test/java/dev/modorid/app/SecurityUxTest.java:172 (BEGI...17chars): Matched secret pattern 'pem_private_key'
ERROR [pem_private_key] desktop-app/crates/modorid-logging/tests/log_sanitization.rs:103 (BEGI...17chars): Matched secret pattern 'pem_private_key'
ERROR [pem_private_key] desktop-app/crates/modorid-logging/tests/log_sanitization.rs:151 (BEGI...25chars): Matched secret pattern 'pem_private_key'
ERROR [pem_private_key] desktop-app/src-tauri/tests/security_ux.rs:286 (BEGI...17chars): Matched secret pattern 'pem_private_key'
ERROR [pem_private_key] desktop-app/src-tauri/tests/security_ux.rs:327 (BEGI...17chars): Matched secret pattern 'pem_private_key'
ERROR [pem_private_key] desktop-app/src-tauri/tests/security_ux.rs:364 (BEGI...17chars): Matched secret pattern 'pem_private_key'
Summary: 9 error(s), 0 warning(s), 6 note(s), 296 file(s) scanned
```
Audited synthetic `NOTE` hits (6):
- `android-app/src/test/java/dev/modorid/app/SecurityUxTest.java:173, 174, 192`
- `desktop-app/crates/modorid-logging/tests/log_sanitization.rs:72, 81, 98`

### Real Repo Secret Scan — History Inclusive (`scan-secrets --repo-root . --include-history`)
Exit code: `1` (`Summary: 16 error(s), 0 warning(s), 12 note(s), 296 file(s) scanned (history included)`).
The 7 additional historical errors are exclusively the exact prior commits introducing the same plan/test lines above (0 real secrets, 0 forbidden filenames anywhere in Git history):
- `d6fe3b76b2e1:.gsd/phases/4/5-PLAN.md` (`pem_private_key`)
- `2aa4782773c5:desktop-app/src-tauri/tests/security_ux.rs` (`pem_private_key` x3)
- `f724a6bd7b4d:android-app/src/test/java/dev/modorid/app/SecurityUxTest.java` (`pem_private_key`)
- `ad9fcad5ad92:desktop-app/crates/modorid-logging/tests/log_sanitization.rs` (`pem_private_key` x2)

### Scope Compliance (`git status --short`)
```text
?? .gsd/phases/5/
?? android-mirroring-blueprint.md
?? scripts/test_verify_release.py
?? scripts/verify-release.py
```
No out-of-scope files modified; `README.md`, `docs/`, `.github/`, `.gsd/STATE.md`, and `.gsd/ROADMAP.md` untouched. No Git write commands executed.

## Deferred / Notes for Plan 5.3 (CI Integration)
Every `scan-secrets` error above was individually inspected and confirmed benign (no real credentials or forbidden files exist in the working tree or Git history):
1. **Plan markdown prose (3 working-tree hits, 1 historical):** `.gsd/phases/4/5-PLAN.md:142` (grep pattern doc), `.gsd/phases/5/1-PLAN.md:42` (negative example warning), `.gsd/phases/5/1-PLAN.md:151` (test case description). Do not touch without orchestrator decision.
2. **Pre-existing test assertions & unclosed-PEM fixtures (6 working-tree hits, 6 historical):**
   - `desktop-app/src-tauri/tests/security_ux.rs:286, 327, 364` — `assert!(!...contains("BEGIN PRIVATE KEY"))` and poisoned log fixture line.
   - `android-app/src/test/java/dev/modorid/app/SecurityUxTest.java:172` — synthetic PEM body contains `SECRETKEYDATA` (not in `SYNTHETIC_MARKERS`).
   - `desktop-app/crates/modorid-logging/tests/log_sanitization.rs:103, 151` — denylist assertion string and `TRUNCATED_SECRET_BODY` synthetic unclosed-PEM test.
   - Note for Plan 5.3: Running `scripts/verify-release.py scan-secrets --include-history` as a blocking CI gate will fail until those 9/16 pre-existing doc/test lines are either assembled dynamically in tests / scrubbed in docs or handled via an explicit, narrow, reviewed allowlist policy. We intentionally did **not** weaken `scan-secrets` or suppress them blindly here.

## Must-Haves Check
- [x] `scripts/verify-release.py` is stdlib-only and provides `generate-checksums`, `verify-checksums`, `scan-secrets`, and `lint-workflow`.
- [x] Checksum round-trip, tamper/traversal detection, secret-pattern redaction, and workflow security rules are all proven by `scripts/test_verify_release.py` (7/7 passing).
- [x] Real repo `scan-secrets` run completed cleanly and reported exact pre-existing doc/test hits honestly without hiding them (0 real secrets, 0 forbidden filenames, 0 hits in `scripts/`).

## Suggested Commit Messages
1. `feat(phase-5): add stdlib release verification CLI (scripts/verify-release.py)`
2. `test(phase-5): add offline unit tests for verify-release CLI (scripts/test_verify_release.py)`
3. `docs(phase-5): add Plan 5.1 execution summary`
