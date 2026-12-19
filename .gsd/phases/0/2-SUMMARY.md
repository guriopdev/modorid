---
phase: 0
plan: 2
completed_at: 2026-12-19T00:40:00Z
duration_minutes: 5
---

# Summary: FlatBuffers Wire Protocol Schemas, `flatc` Setup, and Real Size/PII Verification

## Results
- 3/3 tasks completed
- All verifications passed empirically against real `flatc version 25.12.19` and Python 3.14.2
- Zero warnings on individual (`--schema --binary`, `--jsonschema`) and combined (`--rust`) compilation
- All 5 `InputEventType` variants serialize via `flatc --binary` to **48 B** unprefixed and **48 B** `--size-prefixed` (strictly `< 64` B)
- All 9 required definitions (17 total definitions, 38 inspected fields) verified free of PII/password/credential/static-MAC fields
- Commits deferred to orchestrator (sandbox blocks `.git/index.lock`); planned atomic commits recorded below

## Tasks Completed
| Task | Description | Commit | Status |
|------|-------------|--------|--------|
| 1 | Verify `flatc` installed outside the repository (WinGet `flatc 25.12.19` on User `PATH`) | N/A (host tool only, no repo files) | Pass |
| 2 | Author `protocol-spec/{video,input,control}.fbs` and verify zero-warning individual + combined compilation | pending-orchestrator-commit (`feat(phase-0): author FlatBuffers wire schemas for video, input, and control`) | Pass |
| 3 | Write and execute `protocol-spec/verify_schemas.py` for real size, round-trip, and PII assertions | pending-orchestrator-commit (`test(phase-0): add repeatable FlatBuffers schema verification harness`) | Pass |

## Planned Orchestrator Commits
1. Task 2 — `feat(phase-0): author FlatBuffers wire schemas for video, input, and control`
   - `protocol-spec/video.fbs`
   - `protocol-spec/input.fbs`
   - `protocol-spec/control.fbs`
2. Task 3 — `test(phase-0): add repeatable FlatBuffers schema verification harness`
   - `protocol-spec/verify_schemas.py`
   - `.gsd/phases/0/2-SUMMARY.md` (or separate docs commit if preferred)

## Deviations Applied
- [Environment Note] Skipped `flatc` installation per orchestrator note — `flatc version 25.12.19` was already installed at `C:\Users\Acer\AppData\Local\Microsoft\WinGet\Packages\Google.flatbuffers_Microsoft.Winget.Source_8wekyb3d8bbwe\flatc.exe` (and present in User `PATH`, though omitted from the sandbox's inherited process `PATH` snapshot). Verified directly by prepending that directory to `$env:PATH` per invocation.
- [Environment Note] Invoked `C:\Users\Acer\AppData\Local\Programs\Python\Python314\python.exe` (Python 3.14.2) instead of bare `python` (WindowsApps stub). Sandbox printed a non-fatal stderr line (`Failed to find real location of ...python.exe`) with exit code 0.
- [Environment Note] Skipped `git add` / `git commit` because sandbox blocks `.git/index.lock`; orchestrator will commit the verified files after Wave 2 completes.
- [Rule 1 - Bug] Initial draft of `protocol-spec/verify_schemas.py` assumed `size_prefixed_size == unprefixed_size + 4`. Empirical `flatc --binary` inspection proved both unprefixed and `--size-prefixed` `InputPacket` buffers are **48 B** because the 4-byte length prefix (`2C 00 00 00`, length = 44 B) replaces 4 bytes of internal alignment padding ahead of the 8-byte-aligned 24 B `InputEvent` struct. Updated the check to `prefixed_size >= unprefixed_size` while still strictly asserting `0 < size < 64` for both and round-trip decoding each with matching flags.

## Files Changed
- `protocol-spec/video.fbs` — Lane A `VideoFrame` table (`CodecId`, `VideoFlags` bit flags, `frame_id`, `timestamp_us`, `is_keyframe`, dimensions, optional fragment fields, required `payload`, `file_identifier "MVID"`).
- `protocol-spec/input.fbs` — Lane B `InputPacket` wrapping fixed 24-byte zero-padding `InputEvent` struct (`InputEventType`, `pointer_id`, `InputModifier` bit flags, `x`, `y`, `keycode`, `timestamp_us`, `file_identifier "MINP"`).
- `protocol-spec/control.fbs` — Lane B `ControlMessage` with required `ControlPayload` union (`Handshake`, `Heartbeat`, `KeyframeRequest`, `DisconnectNotice`), `DeviceCapabilities`, `CapabilityFlags`, `ScreenState`, `DisconnectReason`, `file_identifier "MCTL"`.
- `protocol-spec/verify_schemas.py` — Stdlib-only, ASCII-safe verification harness invoking real `flatc` in `tempfile.TemporaryDirectory()` for zero-warning compilation, `< 64` B wire-size checks, encode/decode round-trips, PII detector self-check, and parsed JSON Schema audit.

## Verification

### 1. `flatc --version` (Task 1)
```text
flatc version 25.12.19
```
Binary path (outside repo, present on User `PATH`):
`C:\Users\Acer\AppData\Local\Microsoft\WinGet\Packages\Google.flatbuffers_Microsoft.Winget.Source_8wekyb3d8bbwe\flatc.exe`

### 2. Individual & Combined Schema Compilation (Task 2)
```text
Individual OK: protocol-spec/video.fbs
Individual OK: protocol-spec/input.fbs
Individual OK: protocol-spec/control.fbs
OK: all 3 .fbs schemas compiled cleanly individually (--schema --binary) and together (--rust) with zero warnings
control.bfbs
control_generated.rs
input.bfbs
input_generated.rs
video.bfbs
video_generated.rs
```

### 3. `verify_schemas.py` Full Verification (Task 3)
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
OK: verify_schemas.py passed and protocol-spec/ is clean
```

### 4. Exact `InputPacket` Wire Layout Inspection
```text
Unprefixed (48 B): 14-00-00-00-4D-49-4E-50-00-00-00-00-00-00-06-00-1C-00-04-00-06-00-00-00-00-09-1F-00-EF-FF-7F-3F-EF-FF-7F-3F-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF
Prefixed   (48 B): 2C-00-00-00-10-00-00-00-4D-49-4E-50-00-00-06-00-1C-00-04-00-06-00-00-00-00-09-1F-00-EF-FF-7F-3F-EF-FF-7F-3F-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF
Prefixed uint32 len field = 44
```

## Must-Haves Status
- [x] `flatc` installed outside the repo and runnable from PowerShell
- [x] `protocol-spec/{video,input,control}.fbs` compile cleanly with zero warnings individually and together (`REQ-02`)
- [x] Every `InputEventType` variant serializes via `flatc --binary` to strictly `< 64` B (48 B unprefixed and 48 B `--size-prefixed`) (`NFR-01`)
- [x] Zero raw password/PIN/passcode/email/username/device-name/static-MAC/OAuth-token/private-key fields across all parsed definitions (`CON-01`, `CON-02`)
- [x] `protocol-spec/verify_schemas.py` is repeatable for CI and leaves only the 4 tracked files in `protocol-spec/`

## Deferred / Out of Scope
- None in `protocol-spec/`. Phase 0 Plan 0.3 (`docs/THREAT_MODEL.md`, `docs/CHIPSET_MATRIX.md`) and `.gsd/STATE.md` were intentionally left untouched.
- Note for Phase 5 CI: ensure `flatc` is installed and on `PATH` (and invoke `python3`/`python` on a runner without the WindowsApps alias) before running `protocol-spec/verify_schemas.py`.
