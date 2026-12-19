---
updated: 2026-12-19
---

# Project State

## Current Position

**Milestone:** Modorid v1.0 Beta
**Phase:** 3 - BLE Discovery & Wi-Fi Direct (Code Verified 12/12; ⏳ HW Checks Open) → Phase 4
**Status:** phase 3 automated verification passed (`.gsd/phases/3/VERIFICATION.md`); ready to merge/push and execute Phase 4
**Branch:** `feat/level-3-ble-wifidirect` (5 commits ahead of `main` @ `v0.2.0-level2-code`: `8003d9a`, `cae82f6`, `9fd9116`, `222f587`, `20e3260`)
**Plan:** 5/5 Phase 3 plans complete; 5/5 Phase 4 plans ready in `.gsd/phases/4/`

## Last Action

Merged Phase 2 into `main` (`v0.2.0-level2-code`) and pushed to `origin`. Executed all 5 Phase 3 plans (`android-app/`, `modorid-discovery`, Java↔Rust BLE interop, strict-CSP Connect UI), verified `node --check` + `--smoke-quic-loopback`, and passed independent `gsd-verifier` (12/12 automated must-haves).

## Next Steps

1. Commit `.gsd/phases/3/` + updated tracking docs, merge `feat/level-3-ble-wifidirect` → `main` (`v0.3.0-level3-code`), push to `origin`.
2. Create `feat/level-4-security-ux` off `main`, execute Phase 4 plans (5 plans across 3 waves), verify, merge & push.
3. Plan & execute Phase 5 (CI/CD, Signing & Beta Release), verify, merge & push.

## Active Decisions

Decisions made from [android-mirroring-blueprint.md](../android-mirroring-blueprint.md) (defaults — adjustable before execution):

| Decision | Choice | Made | Affects |
|----------|--------|------|---------|
| Wire schema format | FlatBuffers (`.fbs`) | 2026-12-19 | Phase 0+ |
| Encrypted transport | `quinn` + `rustls` (TLS 1.3, pinned keys) | 2026-12-19 | Phase 2+ |
| Desktop renderer | `wgpu` inside Tauri + Rust | 2026-12-19 | Phase 1+ |
| Primary desktop OS | Windows first (portable design for macOS/Linux) | 2026-12-19 | Phases 1–5 |
| Phase numbering | Phase 0–5 mapped 1:1 to Blueprint Level 0–5 | 2026-12-19 | All |
| Branching workflow | Dedicated branch per feature/level; merge to `main` only after verification | 2026-12-19 | All |

## Blockers

None for planning.

## Concerns

- **Local CLI tools status** (updated 2026-12-19):
  - `flatc` `25.12.19` — INSTALLED via `winget` (`Google.flatbuffers`), located at `C:\Users\Acer\AppData\Local\Microsoft\WinGet\Packages\Google.flatbuffers_Microsoft.Winget.Source_8wekyb3d8bbwe\flatc.exe` (works in sandbox).
  - `python` — `Python 3.14.2` at `C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe` (works in sandbox; bare `python` hits the Microsoft Store WindowsApps alias stub).
  - `rustc` / `cargo` `1.100.1` — INSTALLED via `rustup` (`stable-x86_64-pc-windows-gnu` default with `clippy` & `rustfmt`, linked via MSYS2 `gcc.exe`).
  - `adb` `37.0.1` — INSTALLED in Android SDK (`C:\Users\Acer\AppData\Local\Android\Sdk\platform-tools`, added to User `PATH`). Android platforms `android-34`/`36.1`/`37.0`, build-tools `34.0.0`/`36.0.0`.
  - `ffmpeg` dev libs / MSVC `cl.exe` — NOT installed (optional `ffmpeg-hw` feature gated).
  - Physical Android device — NOT attached (hardware Level Checks remain open in `docs/LEVEL*_CHECKLIST.md`).
  - `protoc` — MISSING (not needed with FlatBuffers default)
  - `gh` — MISSING (optional; useful in Phase 5)
  - Present: `git`, `node`, `npm`, `java` (`26.0.1`), `javac`, `winget`, `cmake`, `gcc` (MSYS2 UCRT64), Android Studio JBR (`25.0.2`).
- **Repository name vs folder name:** Remote is `https://github.com/guriopdev/modorid.git`; local folder is `modroid`. Keep repo references aligned with `modorid`.
- **Blueprint `develop` branch vs user rule:** User requested feature branches merged directly to `main` after checking code works; Blueprint §4–5 also mentions `develop`. Defaulting to `main` + feature branches until user confirms if they also want `develop`.
- **Git write operations in sandbox:** Sandbox blocks writes to `.git/index.lock` (`Permission denied`); `git add` / `git commit` require unsandboxed execution on Windows.

## Session Context

- Remote `origin` is `https://github.com/guriopdev/modorid.git` (`main` at `a66f504`).
- `android-mirroring-blueprint.md` is currently untracked in the repo root; Phase 0 should decide whether to copy/link it to `docs/BLUEPRINT.md`.
- `.gemini/GEMINI.md` stores the Project Git Workflow rule.
