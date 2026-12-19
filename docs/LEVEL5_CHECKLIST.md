# Level 5 Checklist — CI/CD, Signing & Beta Release

**Status:** CI and release documentation are authored. Local verification is partly complete; history scanning, formatting, Android DEX packaging, and remote release gates remain open.

## Automated Checks

- [x] `python -m unittest -v scripts/test_verify_release.py` — 7 tests passed (`OK`). Python 3.14.2; temporary files were directed into the workspace.
- [x] `python scripts/verify-release.py lint-workflow .github/workflows/ci.yml` — exit 0; stdlib structural YAML parser; 0 errors, 0 warnings.
- [x] `python scripts/verify-release.py scan-secrets --repo-root <repo>` — 0 errors, 0 warnings, 6 notes. Notes identify the known synthetic redaction fixtures in the two explicitly audited test files; no secret values or forbidden filenames were reported.
- [ ] `python scripts/verify-release.py scan-secrets --repo-root . --include-history` — blocked by the local Git ref `refs/heads/chore/level-5-release-pipeline` pointing to an invalid object. Git reports `fatal: bad object refs/heads/chore/level-5-release-pipeline`. Re-run after the checkout refs are repaired; do not treat this as a passing history audit.
- [x] Checksum round-trip — generated a sorted two-file manifest, strict verification passed, and a tampered file was rejected with exit 1.
- [x] `python protocol-spec/verify_schemas.py` — all three schemas compiled with zero warnings; five input-event variants measured 48 bytes, round-trips passed, and PII checks passed.
- [x] `cargo test --manifest-path desktop-app/Cargo.toml --workspace` — passed on the final repeat. One earlier run exceeded the 3-second cable-pull limit at 3.571 seconds; the isolated case passed at 2.119 seconds and the full repeat passed.
- [x] `cargo test --manifest-path desktop-app/src-tauri/Cargo.toml` — 19 tests passed.
- [x] `cargo clippy --manifest-path desktop-app/Cargo.toml --workspace --all-targets -- -D warnings` — exit 0. Cargo reports the existing unused workspace dependency `bytes` warning.
- [x] `cargo clippy --manifest-path desktop-app/src-tauri/Cargo.toml --all-targets -- -D warnings` — exit 0.
- [x] `node --check desktop-app/src-tauri/ui/app.js` — exit 0.
- [x] Python syntax — `python -m py_compile scripts/verify-release.py scripts/test_verify_release.py` exited 0.
- [x] Strict CSP parity and unsafe-sink audit — `UI_CSP_OK policy=default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'`.
- [x] Relative Markdown link audit — `MARKDOWN_LINKS_OK files=3` for the onboarding, signing, and Level 5 checklist documents.
- [ ] `cargo fmt --manifest-path desktop-app/Cargo.toml --all -- --check` and the separate Tauri format check — both report formatting diffs in existing source. The first reported diff is in `desktop-app/crates/modorid-core/src/biometric.rs`; formatting was not applied to unrelated files.
- [ ] Android/JVM + DEX build matrix — not verified locally. The required JDK 17, Android SDK platform/build tools, FlatBuffers Java runtime, and `d8` environment were not established in this run. CI provisions these tools; Gradle wrapper checks remain conditional because neither module currently has a wrapper.
- [x] CI consistency audit — `CI_CONSISTENCY_OK secrets=14 checkouts=8 writes=1 pinned_actions=23`; all 14 referenced secret names appear in `docs/RELEASE_SIGNING.md`, the only `contents: write` grant is on `release-publish`, and every checkout disables persisted credentials.
- [ ] Verify the action SHAs against their upstream tags with `git ls-remote`. The network lookup failed with `Could not resolve host: github.com`; the workflow contains 40-character lowercase pins, but this run did not verify their upstream provenance.

## Workflow Coverage

`.github/workflows/ci.yml` defines `protocol-spec`, `secret-and-workflow-audit`, `rust-workspace`, `rust-tauri`, `android-jvm-and-dex`, `release-android`, `release-desktop`, and `release-publish`. It uses top-level `permissions: {}`, read-only permissions for build jobs, and a single write-capable publish job.

External action references are pinned in the workflow. To independently resolve each upstream tag, run `git ls-remote https://github.com/<owner>/<repo>.git refs/tags/<tag> refs/tags/<tag>^{}` and compare the peeled commit with the pinned 40-character SHA. Network access was unavailable during this verification.

## Manual and Remote Release Gates

- [ ] Provision Android Gradle wrapper and release signing configuration; configure the Android secrets described in [RELEASE_SIGNING.md](RELEASE_SIGNING.md).
- [ ] Provision Tauri bundler prerequisites (`build.rs`, icons, CLI) and any platform signing secrets. The current release jobs intentionally fail closed while these prerequisites are missing.
- [ ] Run the workflow on GitHub for a pull request and `main` push; confirm every required job succeeds.
- [ ] Configure protected release secrets, push a `v*` tag, and confirm signed Android/desktop artifacts and `SHA256SUMS.txt` are published.
- [ ] Install the release on a clean PC and factory-reset Android phone using only [README.md](../README.md); verify every downloaded artifact against the published checksum manifest.
- [ ] Complete device-level gates still open in [Level 1](LEVEL1_CHECKLIST.md), [Level 2](LEVEL2_CHECKLIST.md), [Level 3](LEVEL3_CHECKLIST.md), and [Level 4](LEVEL4_CHECKLIST.md).

## Supporting Files

- [CI workflow](../.github/workflows/ci.yml)
- [Release signing guide](RELEASE_SIGNING.md)
- [Release verifier](../scripts/verify-release.py)
- [Onboarding guide](../README.md)
- [Release requirements](../.gsd/REQUIREMENTS.md)
