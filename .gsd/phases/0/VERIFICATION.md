---
phase: 0
verified: 2026-12-19T00:42:00Z
status: passed
score: 11/11 must-haves verified
is_re_verification: false
branch: feat/level-0-protocol-spec
base_commit: a66f5046e7c1075450b0837e4087414ef1fce41b
head_commit: b692262fc1fcee0d63908e7b88afd9ac372b4afd
---

# Phase 0 Verification — Protocol Spec & Design Docs (Blueprint Level 0)

Independent verification performed directly against repository files, Git state, `flatc 25.12.19`, and Python 3.14.2 on branch `feat/level-0-protocol-spec`. No Git state was modified.

## Environment Verified

- **Branch:** `feat/level-0-protocol-spec` (HEAD `b692262`), branched off `main` (`a66f504`, untouched).
- **flatc:** `flatc version 25.12.19` at `C:\Users\Acer\AppData\Local\Microsoft\WinGet\Packages\Google.flatbuffers_Microsoft.Winget.Source_8wekyb3d8bbwe\flatc.exe` (outside repo, present on User `PATH`).
- **Python:** `Python 3.14.2` at `C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe`.
- **Untracked working-tree items:** `.gsd/REQUIREMENTS.md`, `.gsd/ROADMAP.md`, `.gsd/SPEC.md`, `.gsd/STATE.md`, `.gsd/phases/`, `android-mirroring-blueprint.md` (expected planning artifacts and root blueprint source; zero untracked secrets or build outputs).

## Must-Haves

### Truths

| # | Truth | Source | Status | Evidence |
|---|-------|--------|--------|----------|
| 1 | Execution runs on dedicated branch `feat/level-0-protocol-spec` off `main`; `main` is untouched (`CON-05`) | Plan 0.1 | ✓ VERIFIED | `git branch --show-current` → `feat/level-0-protocol-spec`; `git rev-parse main feat/level-0-protocol-spec` → `a66f504...` / `b692262...`; `git merge-base --is-ancestor main feat/level-0-protocol-spec` → exit `0`; `git merge-base --is-ancestor docs/project-plan main` → exit `0`. |
| 2 | All six monorepo directories exist (`.github/workflows/`, `docs/`, `protocol-spec/`, `android-app/`, `mirror-helper/`, `desktop-app/`), with `.gitkeep` only in the four empty directories (`REQ-01`) | Plan 0.1 | ✓ VERIFIED | Directory listing confirmed all 6 directories; `.gitkeep` present in `.github/workflows/`, `android-app/`, `mirror-helper/`, `desktop-app/`; `Test-Path "docs/.gitkeep","protocol-spec/.gitkeep"` → `False`, `False`. |
| 3 | `.gitignore` excludes secret files and build/tooling artifacts; zero secrets tracked or committed (`REQ-01`, `CON-01`) | Plan 0.1 | ✓ VERIFIED | `.gitignore` (33 lines) covers OS/editor, secrets (`*.jks`, `*.keystore`, `*.pem`, `*.key`, `.env`, `.env.*`, `local.properties`, `google-services.json`), Android/Gradle, Rust/Tauri, and tooling (`__pycache__/`, `*.pyc`, `.tools/`, `*.bin`). `git check-ignore -q` exited `0` for all 24 sample paths. `git ls-files` secret/binary regex scan returned empty. `git diff a66f504..HEAD` key-material scan returned empty. |
| 4 | `docs/BLUEPRINT.md` is byte-identical to `android-mirroring-blueprint.md` with root source intact | Plan 0.1 | ✓ VERIFIED | Both files are `16907` bytes (`equal=True`) and share SHA-256 `393A0D120F7B8BFC2499E597EEF77EECF87B90FDA0AAC450973523A2F302241D`. |
| 5 | `flatc` is installed outside the repository and resolves from Machine+User `PATH` | Plan 0.2 | ✓ VERIFIED | Refreshing `$env:Path` from Machine+User registry resolves `flatc` to `C:\Users\Acer\AppData\Local\Microsoft\WinGet\Packages\Google.flatbuffers_Microsoft.Winget.Source_8wekyb3d8bbwe\flatc.exe` (`flatc version 25.12.19`, `inRepo=False`). Repo scan for `flatc` or `*.zip` returned `0` files. |
| 6 | All `.fbs` schemas (`video.fbs`, `input.fbs`, `control.fbs`) define `VideoFrame`, `InputEvent`/`InputPacket`, `Handshake`, and `Heartbeat`, and compile cleanly with zero warnings individually and together (`REQ-02`) | ROADMAP / Plan 0.2 | ✓ VERIFIED | Direct `flatc` invocations returned exit `0` with empty output (zero warnings) for `--schema --binary` (each file), `--jsonschema` (each file), `--rust` (all 3 combined: `video_generated.rs`, `input_generated.rs`, `control_generated.rs`), and `--kotlin` (all 3 combined: 17 `.kt` files). |
| 7 | `InputEvent` / `InputPacket` serializes via `flatc --binary` to strictly `< 64` bytes for all 5 `InputEventType` variants, both unprefixed and `--size-prefixed` (`NFR-01`) | ROADMAP / Plan 0.2 | ✓ VERIFIED | `verify_schemas.py` reported `unprefixed=48 B, size_prefixed=48 B (< 64 B)` for `TOUCH_DOWN`, `TOUCH_MOVE`, `TOUCH_UP`, `SCROLL`, and `KEY` with worst-case populated fields and round-trip decode passed. Raw byte inspection on `KEY` independently confirmed `uLen=48` (`uFileId=MINP`, 24 B packed `InputEvent` struct) and `pLen=48` (`pPrefixU32=44`, `pRemaining=44`, `pFileId=MINP`, 24 B `InputEvent` struct). |
| 8 | Zero raw password, PIN, passcode, email, username, device name, static MAC, OAuth token, or private-key fields exist anywhere in the schemas (`CON-01`, `CON-02`) | ROADMAP / Plan 0.2 | ✓ VERIFIED | `verify_schemas.py` PII self-check passed (`6 flagged, 3 allowed`), parsed all 3 generated JSON Schemas, verified all 9 required definitions (`17 total definitions, 38 fields inspected`), and found zero violations. Manual read of all 3 `.fbs` files and generated `.schema.json` files confirmed zero PII/credential field names or enum values. |
| 9 | `protocol-spec/verify_schemas.py` runs repeatably via real `flatc` and leaves `protocol-spec/` spotless | Plan 0.2 | ✓ VERIFIED | Executed with Python 3.14.2 and WinGet `flatc` on session `PATH`: exited `0`, printed `ALL CHECKS PASSED`. `protocol-spec/` contains solely `control.fbs`, `input.fbs`, `verify_schemas.py`, and `video.fbs`. |
| 10 | `docs/THREAT_MODEL.md` covers security assumptions, key rotation, hardware-backed storage, log sanitization, and stolen-device, MITM, and BLE tracking threats (`REQ-03`, `CON-01`, `CON-02`) | ROADMAP / Plan 0.3 | ✓ VERIFIED | Read full file (183 lines, `25152` chars). Contains Scope/Assets/Trust Boundaries, `CON-01`–`CON-04` invariants, explicit assumptions/out-of-scope threats, 9-row threat matrix (`T-01`–`T-09`) with deep dives for Stolen/Lost Device (§3.1), MITM & Forward Secrecy (§3.2), BLE Tracking (`rotating_ble_hash` + OS RPA caveat, §3.3), and Wire/Helper Hardening (§3.4), Hardware-Backed Key Storage & Key Rotation (§4), Allowlist/Denylist Log Sanitization (§5), and Level 0–4 Verification Mapping (§6). Zero missing required terms; zero `TODO`/`FIXME`/`TBD` markers. |
| 11 | `docs/CHIPSET_MATRIX.md` has exact required 5 columns (`Device`, `SoC / Wi-Fi Chip`, `Android Ver`, `STA+P2P Works?`, `MediaCodec Latency`) with `Untested` placeholders and zero fabricated metrics (`REQ-04`) | ROADMAP / Plan 0.3 | ✓ VERIFIED | Read full file (83 lines). Exact header row at index 10: `| Device | SoC / Wi-Fi Chip | Android Ver | STA+P2P Works? | MediaCodec Latency |`. Contains Qualcomm, MediaTek, and Broadcom/Exynos rows all marked `Untested`; `fabricatedCount=0` (zero `Yes`/`No`/`Partial` or `\d+ ms` entries in primary table). Includes ADB discovery commands, STA+P2P/fallback test steps, and `MediaCodec` encode-latency guidance. |

### Artifacts (3-Level Check)

| Path | Exists | Substantive | Wired / Consistent | Notes |
|------|--------|-------------|--------------------|-------|
| `.gitignore` | ✓ | ✓ (33 lines) | ✓ | Passes `git check-ignore -q` on 24/24 secret/build/tooling paths. |
| `.github/workflows/.gitkeep` | ✓ | ✓ (sentinel) | ✓ | Empty directory placeholder for Phase 5 CI. |
| `android-app/.gitkeep` | ✓ | ✓ (sentinel) | ✓ | Empty directory placeholder for Phase 3. |
| `mirror-helper/.gitkeep` | ✓ | ✓ (sentinel) | ✓ | Empty directory placeholder for Phase 1. |
| `desktop-app/.gitkeep` | ✓ | ✓ (sentinel) | ✓ | Empty directory placeholder for Phase 1. |
| `docs/BLUEPRINT.md` | ✓ | ✓ (373 lines, 16907 B) | ✓ | Exact SHA-256 match to `android-mirroring-blueprint.md`; linked by `THREAT_MODEL.md` and `CHIPSET_MATRIX.md`. |
| `protocol-spec/video.fbs` | ✓ | ✓ (46 lines) | ✓ | Defines `CodecId`, `VideoFlags`, `VideoFrame` (`MVID`); compiles cleanly standalone and combined. |
| `protocol-spec/input.fbs` | ✓ | ✓ (49 lines) | ✓ | Defines `InputEventType`, `InputModifier`, 24 B `InputEvent` struct, `InputPacket` (`MINP`); 48 B wire size verified. |
| `protocol-spec/control.fbs` | ✓ | ✓ (110 lines) | ✓ | Defines `CapabilityFlags`, `ScreenState`, `DisconnectReason`, `DeviceCapabilities`, `Handshake`, `Heartbeat`, `KeyframeRequest`, `DisconnectNotice`, `ControlPayload`, `ControlMessage` (`MCTL`). |
| `protocol-spec/verify_schemas.py` | ✓ | ✓ (499 lines) | ✓ | Stdlib-only harness driving real `flatc`; round-trips `InputPacket` (x5), `VideoFrame`, `Handshake`, `Heartbeat`, plus JSON Schema PII audit. |
| `docs/THREAT_MODEL.md` | ✓ | ✓ (183 lines, 25152 B) | ✓ | References exact repo paths and schema symbols (`protocol_version`, `rotating_ble_hash`, `ephemeral_public_key`, `nonce`, `InputPacket`, `VideoFrame`, `Heartbeat`). |
| `docs/CHIPSET_MATRIX.md` | ✓ | ✓ (83 lines, 5195 B) | ✓ | Exact 5-column primary table; links `docs/BLUEPRINT.md`; references `NFR-08`, `NFR-03`, `WifiP2pManager`, `setGroupOperatingFrequency`. |

### Key Links

| From | To | Via | Status |
|------|----|-----|--------|
| `protocol-spec/verify_schemas.py` | `protocol-spec/{video,input,control}.fbs` | `flatc` (`--schema --binary`, `--jsonschema`, `--rust`, `--binary`, `--json`) | ✓ WIRED |
| `docs/THREAT_MODEL.md` | `protocol-spec/{video,input,control}.fbs` | Exact message & field references (`VideoFrame`, `InputEvent`/`InputPacket`, `Handshake`, `Heartbeat`, `rotating_ble_hash`, `ephemeral_public_key`, `protocol_version`, `nonce`) | ✓ WIRED |
| `docs/THREAT_MODEL.md` | `docs/BLUEPRINT.md` | Relative Markdown link `[docs/BLUEPRINT.md](BLUEPRINT.md)` (exists) | ✓ WIRED |
| `docs/CHIPSET_MATRIX.md` | `docs/BLUEPRINT.md` | Relative Markdown link `[docs/BLUEPRINT.md](BLUEPRINT.md)` (exists) | ✓ WIRED |
| `docs/BLUEPRINT.md` | `android-mirroring-blueprint.md` | Byte-identical SHA-256 copy | ✓ WIRED |

## Requirements Coverage

| Requirement | Status | Supporting Evidence |
|-------------|--------|---------------------|
| `REQ-01` (Monorepo layout + `.gitignore`) | ✓ SATISFIED | Truths 2, 3 |
| `REQ-02` (FlatBuffers schemas zero-warning compile) | ✓ SATISFIED | Truth 6 |
| `REQ-03` (`docs/THREAT_MODEL.md`) | ✓ SATISFIED | Truth 10 |
| `REQ-04` (`docs/CHIPSET_MATRIX.md` 5 columns) | ✓ SATISFIED | Truth 11 |
| `NFR-01` (`InputEvent` strictly `< 64` B) | ✓ SATISFIED | Truth 7 (48 B unprefixed and 48 B size-prefixed) |
| `CON-01` (No password/PIN/passcode prompts or schema fields) | ✓ SATISFIED | Truths 3, 8, 10 |
| `CON-02` (No raw email/name/static MAC in BLE or schemas) | ✓ SATISFIED | Truths 8, 10 |
| `CON-05` (Dedicated branch off `main`, `main` untouched) | ✓ SATISFIED | Truth 1 |

## Key Empirical Command Outputs

### `verify_schemas.py`
```text
Using flatc version 25.12.19 at C:\Users\Acer\AppData\Local\Microsoft\WinGet\Packages\Google.flatbuffers_Microsoft.Winget.Source_8wekyb3d8bbwe\flatc.EXE
OK: PII detector self-check passed (6 flagged, 3 allowed)
OK: compiled all 3 schemas individually (--schema --binary, --jsonschema) and together (--rust) with zero warnings
InputPacket wire sizes (worst-case populated fields, flatc --binary):
  TOUCH_DOWN: unprefixed=48 B, size_prefixed=48 B (< 64 B)
  TOUCH_MOVE: unprefixed=48 B, size_prefixed=48 B (< 64 B)
  TOUCH_UP  : unprefixed=48 B, size_prefixed=48 B (< 64 B)
  SCROLL    : unprefixed=48 B, size_prefixed=48 B (< 64 B)
  KEY       : unprefixed=48 B, size_prefixed=48 B (< 64 B)
OK: all 5 InputEventType variants passed < 64 B wire size and round-trip assertions
OK: VideoFrame round-trip verified (size=88 B)
OK: ControlMessage(Handshake) round-trip verified (size=208 B)
OK: ControlMessage(Heartbeat) round-trip verified (size=72 B)
OK: parsed all 9 required definitions (17 total definitions, 38 fields inspected); zero PII/credential fields
ALL CHECKS PASSED
```

### Independent Raw Binary Inspection (`InputPacket` / `KEY`)
```text
uExit=0 uLen=48 hex=14-00-00-00-4D-49-4E-50-00-00-00-00-00-00-06-00-1C-00-04-00-06-00-00-00-04-09-1F-00-EF-FF-7F-3F-EF-FF-7F-3F-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF
pExit=0 pLen=48 hex=2C-00-00-00-10-00-00-00-4D-49-4E-50-00-00-06-00-1C-00-04-00-06-00-00-00-04-09-1F-00-EF-FF-7F-3F-EF-FF-7F-3F-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF
pPrefixU32=44 pRemaining=44
uFileId=MINP
pFileId=MINP
```
Both buffers carry valid `MINP` headers and the packed 24-byte `InputEvent` struct; the 4-byte size prefix (`44`) displaces 4 bytes of internal 8-byte alignment padding ahead of the table/struct, explaining why both wire lengths are exactly `48 B`.

### Phase 0 Git Diff Summary (`a66f504..HEAD`)
12 files added, 0 existing files modified:
`.github/workflows/.gitkeep`, `.gitignore`, `android-app/.gitkeep`, `desktop-app/.gitkeep`, `docs/BLUEPRINT.md`, `docs/CHIPSET_MATRIX.md`, `docs/THREAT_MODEL.md`, `mirror-helper/.gitkeep`, `protocol-spec/control.fbs`, `protocol-spec/input.fbs`, `protocol-spec/verify_schemas.py`, `protocol-spec/video.fbs`.

Commits:
- `edd614d` — `feat(phase-0): prepare feature branch and scaffold monorepo skeleton directories`
- `806193a` — `chore(repo): add secret-safe gitignore and docs/BLUEPRINT.md`
- `1100e23` — `feat(phase-0): add FlatBuffers wire schemas and verification script`
- `b692262` — `docs(phase-0): add threat model and chipset matrix template`

## Anti-Patterns Found

- 🛑 Blockers: **None.**
- ⚠️ Warnings: **None.**
- ℹ️ Info:
  1. The current subshell inherited a stale `$env:PATH` snapshot that lacked the WinGet `flatc` directory even though it is registered in User `PATH`; refreshing `$env:PATH` from `Machine`+`User` resolves `flatc` cleanly. For Phase 5 CI, install `flatc` onto `PATH` before running `protocol-spec/verify_schemas.py`.
  2. `protocol-spec/verify_schemas.py` programmatically inspects all 38 object `properties` keys across all 17 definitions, not `enum` literal strings. Manual inspection of all 3 generated `.schema.json` files confirmed zero PII/credential enum values as well.
  3. Execution summaries `.gsd/phases/0/{1,2,3}-SUMMARY.md` contain pre-commit handoff wording (`pending-orchestrator-commit` / `untracked, pending commit`) even though all 12 Phase 0 deliverables are committed in `edd614d`, `806193a`, `1100e23`, and `b692262`. (Untracked planning notes only; zero impact on codebase deliverables.)
  4. `docs/CHIPSET_MATRIX.md` intentionally uses `TBD` and `Untested` placeholders for physical devices pending Phases 1 and 3 (`NFR-08`).

## Human Verification Needed

None required for Level 0 automated checks. Merging `feat/level-0-protocol-spec` into `main` and tagging `v0.0.1-level0` remains the orchestrator/user Git gate (`CON-05`).

## Gaps

None.

## Verdict

**PASSED (11/11 must-haves verified).** All Phase 0 ("Protocol Spec & Design Docs", Blueprint Level 0) deliverables exist, are substantive, are internally consistent, and passed empirical verification with zero warnings, zero secrets, and zero gaps.
