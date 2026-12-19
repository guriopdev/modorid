---
phase: 5
plan: 3
completed_at: 2026-12-20
commits: none (plan prohibits Git writes)
---

# Summary: Hardened Unified CI/CD & Release Pipeline

## Results

- `.github/workflows/ci.yml` is present and passes `scripts/verify-release.py lint-workflow` with 0 errors and 0 warnings.
- CI consistency audit passed: `CI_CONSISTENCY_OK secrets=14 checkouts=8 writes=1 pinned_actions=23`.
- Workflow jobs cover protocol schemas, workflow and secret audit, Rust workspace, Tauri/CSP, Android JVM+DEX, and tag release/publish.
- All action refs have 40-character lowercase pins. Upstream provenance could not be verified because `git ls-remote` failed with `Could not resolve host: github.com`; no SHA values were fabricated.
- The working-tree secret scan now passes with 0 errors and 6 explicitly marked synthetic-fixture notes. The history-inclusive scan is blocked by the invalid local branch ref.

## Pinned Action Mapping (Present in Workflow; Upstream Lookup Unverified)

| Action | Pinned commit | Version comment |
|---|---|---|
| `actions/checkout` | `11d5960a326750d5838078e36cf38b85af677262` | `v4.4.0` |
| `actions/setup-python` | `a26af69be951a213d495a4c3e4e4022e16d87065` | `v5.6.0` |
| `actions/setup-java` | `cf277c60eb25467037889841efdb72551f06f6c3` | `v4.9.1` |
| `actions/setup-node` | `49933ea5288caeca8642d1e84afbd3f7d6820020` | `v4.4.0` |
| `actions/upload-artifact` | `ea165f8d65b6e75b540449e92b4886f43607fa02` | `v4.6.2` |
| `actions/download-artifact` | `d3f86a106a0bac45b974a628896c90dbdf5c8093` | `v4.3.0` |
| `dtolnay/rust-toolchain` | `d915a31d3cb64096b97269d1c7dd6373c82e7d31` | `v1` |
| `softprops/action-gh-release` | `3bb12739c298aeb8a4eeaf626c5b8d85266b0e65` | `v2.6.2` |

Exact read-only lookup form, to run when GitHub DNS is available:

```text
git ls-remote https://github.com/<owner>/<repo>.git refs/tags/<tag> refs/tags/<tag>^{}
```

## Verification

- `python scripts/verify-release.py lint-workflow .github/workflows/ci.yml`: passed; stdlib structural YAML parser used because PyYAML is absent.
- CI consistency script: passed with the counts above.
- Working-tree `scan-secrets`: 0 errors, 0 warnings, 6 synthetic-fixture notes.
- `scan-secrets --include-history`: blocked by `fatal: bad object refs/heads/chore/level-5-release-pipeline`.
- No Git commands that modify the index, branches, refs, or history were run.
