---
phase: 0
plan: 2
wave: 2
depends_on: ["1"]
files_modified:
  - protocol-spec/video.fbs
  - protocol-spec/input.fbs
  - protocol-spec/control.fbs
  - protocol-spec/verify_schemas.py
autonomous: true
gap_closure: false
must_haves:
  truths:
    - "flatc is installed locally (not committed to repo) and runnable from PowerShell"
    - "protocol-spec/{video,input,control}.fbs define VideoFrame, InputEvent/InputPacket, Handshake, and Heartbeat and compile cleanly with zero warnings individually and together (REQ-02)"
    - "Every InputEventType variant (TOUCH_DOWN, TOUCH_MOVE, TOUCH_UP, SCROLL, KEY) serializes via flatc to strictly under 64 bytes per event, both unprefixed and --size-prefixed (NFR-01)"
    - "Zero raw password, PIN, passcode, email, username, device name, static MAC, OAuth token, or private-key fields exist anywhere in the parsed FlatBuffers schemas (CON-01, CON-02)"
  artifacts:
    - "protocol-spec/video.fbs"
    - "protocol-spec/input.fbs"
    - "protocol-spec/control.fbs"
    - "protocol-spec/verify_schemas.py"
---

# Plan 0.2: FlatBuffers Wire Protocol Schemas, `flatc` Setup, and Real Size/PII Verification

## Objective
Install or locate `flatc` on Windows, lock down the Modorid binary FlatBuffers wire schemas in `protocol-spec/video.fbs`, `protocol-spec/input.fbs`, and `protocol-spec/control.fbs`, and add a repeatable, non-tautological Python verification script (`protocol-spec/verify_schemas.py`) that invokes `flatc` directly to prove zero-warning compilation, `< 64`-byte serialized wire size for every `InputEventType`, encode/decode round-trip integrity, and zero PII/password fields across all parsed schema definitions.

## Context
Load these files for context:
- `.gsd/SPEC.md` (Wire Schema Format default: FlatBuffers `.fbs`)
- `.gsd/REQUIREMENTS.md` (`REQ-02`, `NFR-01`, `CON-01`, `CON-02`)
- `.gsd/STATE.md` (toolchain note: `flatc` is currently MISSING on PATH; `python`, `winget`, `git` are installed)
- `docs/BLUEPRINT.md` (§1 7-Stage Runtime Workflow, §2 Non-Negotiable Security Rules, §5 Level 0)

## Tasks

<task type="auto">
  <name>Locate or install `flatc` compiler outside the repository</name>
  <files>
    None (host PATH only; no repository files modified)
  </files>
  <action>
    Ensure the official FlatBuffers compiler (`flatc`) is installed on the host machine and accessible on `PATH`, without placing binaries inside the repository.

    Steps:
    1. Check if `flatc` is already available: `Get-Command flatc -ErrorAction SilentlyContinue`. If present and `flatc --version` exits 0, skip installation.
    2. If missing, check `winget` first (temporarily allowing non-zero exit codes so Step 3 fallback runs cleanly if no match is found):
       - Run `winget search flatbuffers` to verify the exact package ID and publisher (`Google.FlatBuffers` or equivalent official Google package).
       - If an official Google FlatBuffers package exists, inspect it with `winget show --exact --id <PackageId>` and install it with `winget install --exact --id <PackageId> --accept-source-agreements --accept-package-agreements`.
       - Refresh `$env:PATH` in the current PowerShell session from Machine + User `PATH` registry values.
    3. If `winget` does not offer an official Google FlatBuffers binary (or install fails), download the latest official Windows binary zip from `https://api.github.com/repos/google/flatbuffers/releases/latest` (select the asset whose `name` matches `Windows.*flatc.*binary\.zip$`, verifying `browser_download_url` starts with `https://github.com/google/flatbuffers/releases/download/`):
       - Download into `$env:TEMP\flatc-install.zip` using `Invoke-WebRequest`.
       - Extract with `Expand-Archive -Force` into `$installDir = Join-Path $env:LOCALAPPDATA "flatc"`.
       - Locate `flatc.exe` via `Get-ChildItem -Path $installDir -Recurse -Filter "flatc.exe" | Select-Object -First 1` and use its `.DirectoryName` (handles archives that wrap `flatc.exe` in a subfolder).
       - Append that directory to User `PATH` (only if not already present) using `[Environment]::SetEnvironmentVariable("Path", ..., "User")` and to `$env:PATH` for the current session.
       - Remove `$env:TEMP\flatc-install.zip`.
    4. Confirm `flatc --version` runs cleanly and no `flatc.exe` or `.zip` exists inside the workspace directory.

    AVOID: Placing `flatc.exe` or downloaded zip archives inside the repository root or `protocol-spec/`.
    AVOID: Installing unofficial third-party forks or unverified winget packages.
    AVOID: Using `&&` or `||` chaining in PowerShell 5.1.
    USE: Official `google/flatbuffers` GitHub release binary or official `Google.FlatBuffers` winget package.
  </action>
  <verify>
    $cmd = Get-Command flatc -ErrorAction Stop
    $ver = (& flatc --version | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw "flatc --version exited $LASTEXITCODE" }
    if ($ver -notmatch "flatc version \d+") { throw "Unexpected flatc version output: $ver" }
    if ($cmd.Source.StartsWith((Get-Location).Path, [System.StringComparison]::OrdinalIgnoreCase)) {
      throw "flatc binary must NOT live inside the repo: $($cmd.Source)"
    }
    Write-Output "OK: $ver at $($cmd.Source)"
  </verify>
  <done>
    `flatc` resolves on `PATH` outside the repository, `flatc --version` exits 0 with a valid `flatc version <N>` string, and zero installer/binary artifacts exist inside the repo.
  </done>
</task>

<task type="auto">
  <name>Author FlatBuffers schemas in `protocol-spec/{video,input,control}.fbs`</name>
  <files>
    protocol-spec/video.fbs
    protocol-spec/input.fbs
    protocol-spec/control.fbs
  </files>
  <action>
    Author the three shared FlatBuffers schema files in `namespace Modorid.Protocol;` matching Blueprint §5 Level 0 and Security Rules §2, with zero duplicate symbol names across files so they compile cleanly both individually and together.

    Steps:
    1. Create `protocol-spec/video.fbs` (Lane A — unreliable QUIC datagrams):
       - `namespace Modorid.Protocol;`
       - `enum CodecId : ubyte { UNKNOWN = 0, H264 = 1, HEVC = 2 }`
       - `enum VideoFlags : ubyte (bit_flags) { CONFIG, END_OF_STREAM }` (do NOT assign manual `= 0` values on `bit_flags` enums!)
       - `table VideoFrame`:
         - `frame_id: ulong;` (monotonic frame sequence)
         - `timestamp_us: ulong;` (capture timestamp in microseconds)
         - `is_keyframe: bool;` (true for IDR frames)
         - `codec_id: CodecId;`
         - `flags: VideoFlags;` (SPS/PPS/VPS config or EOS)
         - `width: ushort;`
         - `height: ushort;`
         - `fragment_index: ushort = 0;` (optional datagram fragment index for Level 2 MTU splitting)
         - `fragment_count: ushort = 1;` (optional total fragments per frame)
         - `payload: [ubyte] (required);` (raw H.264/HEVC NAL bytes)
       - `root_type VideoFrame;`
       - `file_identifier "MVID";`
    2. Create `protocol-spec/input.fbs` (Lane B — reliable low-latency QUIC stream, strictly `< 64` bytes on wire):
       - `namespace Modorid.Protocol;`
       - `enum InputEventType : ubyte { TOUCH_DOWN = 0, TOUCH_MOVE = 1, TOUCH_UP = 2, SCROLL = 3, KEY = 4 }`
       - `enum InputModifier : ushort (bit_flags) { SHIFT, CTRL, ALT, META, CAPS_LOCK }`
       - `struct InputEvent` (fixed 24-byte layout, zero vtable overhead, 8-byte max alignment, zero padding):
         - `type: InputEventType;` (1 B, offset 0)
         - `pointer_id: ubyte;` (1 B, offset 1; multitouch pointer ID, 0 for mouse/primary)
         - `modifiers: InputModifier;` (2 B, offset 2)
         - `x: float;` (4 B, offset 4; normalized 0.0–1.0 for TOUCH_*, horizontal delta for SCROLL, 0.0 for KEY)
         - `y: float;` (4 B, offset 8; normalized 0.0–1.0 for TOUCH_*, vertical delta for SCROLL, 0.0 for KEY)
         - `keycode: uint;` (4 B, offset 12; Android KeyEvent / HID code for KEY, 0 otherwise)
         - `timestamp_us: ulong;` (8 B, offset 16; monotonic sender timestamp in microseconds)
       - `table InputPacket { event: InputEvent (required); }` (root table wrapping fixed 24 B `InputEvent` so full FlatBuffers message stays ~36–52 B even with `file_identifier` and 4-byte length prefix)
       - `root_type InputPacket;`
       - `file_identifier "MINP";`
    3. Create `protocol-spec/control.fbs` (Lane B — reliable low-latency QUIC stream):
       - `namespace Modorid.Protocol;`
       - `enum CapabilityFlags : ubyte (bit_flags) { H264, HEVC, DARK_SCREEN, CLIPBOARD_TEXT, BIOMETRIC_REQUIRED }`
       - `enum ScreenState : ubyte { UNKNOWN = 0, ON = 1, OFF = 2, DARK_MIRROR = 3, LOCKED = 4 }`
       - `enum DisconnectReason : ubyte { USER_CLOSED = 0, HEARTBEAT_TIMEOUT = 1, PHYSICAL_UNLOCK = 2, AUTH_FAILED = 3, NETWORK_ERROR = 4, PROTOCOL_MISMATCH = 5 }`
       - `table DeviceCapabilities { max_width: ushort; max_height: ushort; max_fps: ubyte; capabilities: CapabilityFlags; }`
       - `table Handshake`:
         - `protocol_version: ushort;`
         - `rotating_ble_hash: [ubyte] (required);` (truncated rotating hash derived from paired identity token — never raw email/name/MAC)
         - `ephemeral_public_key: [ubyte] (required);` (ephemeral X25519/Ed25519 session public key; long-term keys are pinned out-of-band)
         - `key_id_fingerprint: [ubyte];` (optional truncated hash fingerprint of pinned long-term key)
         - `capabilities: DeviceCapabilities;`
         - `nonce: [ubyte];` (fresh random nonce for replay defense)
       - `table Heartbeat`:
         - `sequence: ulong;`
         - `timestamp_us: ulong;`
         - `battery_percent: ubyte = 255;` (0–100; 255 = unknown)
         - `is_charging: bool;`
         - `screen_state: ScreenState;`
       - `table KeyframeRequest { last_received_frame_id: ulong; timestamp_us: ulong; }` (Level 2 IDR recovery on datagram loss)
       - `table DisconnectNotice { reason: DisconnectReason; }`
       - `union ControlPayload { Handshake, Heartbeat, KeyframeRequest, DisconnectNotice }`
       - `table ControlMessage { payload: ControlPayload (required); }` (if the installed `flatc` version rejects or warns on `(required)` on a union field, omit `(required)` and add a schema comment noting receivers MUST reject `ControlPayload.NONE`)
       - `root_type ControlMessage;`
       - `file_identifier "MCTL";`
    4. Keep concise doc comments on every table/struct/field (and do NOT add any password, PIN, email, username, device name, static MAC, OAuth token, or private-key fields).

    AVOID: Assigning `= 0` manually to `(bit_flags)` enums — FlatBuffers requires auto-assigned bit positions.
    AVOID: Setting `root_type InputEvent;` when `InputEvent` is a `struct` — FlatBuffers only allows a `table` as `root_type`.
    AVOID: Duplicating enum/table names across files in `Modorid.Protocol` namespace — `CapabilityFlags` in `control.fbs` keeps all 3 files self-contained and collision-free.
    AVOID: Leaving any temp generated files inside `protocol-spec/`.
  </action>
  <verify>
    $tmp = Join-Path $env:TEMP "modorid-fbs-smoke"
    if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
      $prevEap = $ErrorActionPreference
      $ErrorActionPreference = "Continue"
      $schemas = @("protocol-spec/video.fbs", "protocol-spec/input.fbs", "protocol-spec/control.fbs")
      foreach ($s in $schemas) {
        if (-not (Test-Path $s -PathType Leaf)) { throw "Missing schema: $s" }
        $out = (& flatc --schema --binary -o $tmp $s 2>&1 | Out-String)
        $code = $LASTEXITCODE
        if ($code -ne 0) { throw "flatc failed on $s (exit $code): $out" }
        if ($out -match "(?i)warning") { throw "flatc warning on ${s}: $out" }
      }
      $rustOut = (& flatc --rust -o $tmp @schemas 2>&1 | Out-String)
      $rustCode = $LASTEXITCODE
      if ($rustCode -ne 0) { throw "flatc --rust failed (exit $rustCode): $rustOut" }
      if ($rustOut -match "(?i)warning") { throw "flatc --rust warning: $rustOut" }
      Write-Output "OK: all 3 .fbs schemas compiled cleanly individually (--schema --binary) and together (--rust) with zero warnings"
    } finally {
      if ($null -ne $prevEap) { $ErrorActionPreference = $prevEap }
      if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
    }
  </verify>
  <done>
    `protocol-spec/video.fbs`, `protocol-spec/input.fbs`, and `protocol-spec/control.fbs` exist, define `VideoFrame`, `InputEvent` (24 B struct inside `InputPacket`), `Handshake`, and `Heartbeat`, and compile cleanly with `flatc` both individually and together with zero warnings.
  </done>
</task>

<task type="auto">
  <name>Write and execute `protocol-spec/verify_schemas.py` for real size, round-trip, and PII assertions</name>
  <files>
    protocol-spec/verify_schemas.py
  </files>
  <action>
    Create a repeatable Python 3 stdlib-only verification harness `protocol-spec/verify_schemas.py` that drives the real `flatc` binary (no pip dependencies, zero temp artifacts committed) and run it to empirically prove all Level 0 schema checks.

    Steps:
    1. Locate `flatc` via `shutil.which("flatc")`; exit non-zero with an actionable error if missing.
    2. Use `tempfile.TemporaryDirectory()` with separate `fixtures/`, `encode/`, `encode_prefixed/`, `decode/`, `decode_prefixed/`, and `schema/` subdirectories so `flatc` JSON outputs never overwrite input fixtures and `protocol-spec/` stays spotless.
    3. Compilation & zero-warning check:
       - Compile each of `video.fbs`, `input.fbs`, `control.fbs` individually with `flatc --schema --binary` and `flatc --jsonschema`.
       - Compile all 3 together with `flatc --rust` (confirms zero cross-file collisions for Rust `desktop-app` / transport core).
       - Fail immediately on `returncode != 0` or if `"warning"` appears (case-insensitive) in combined stdout/stderr.
    4. Real serialized-size & round-trip check (`NFR-01`):
       - Build worst-case JSON fixtures (all fields populated, non-zero representative max values) for all 5 `InputEventType` values: `TOUCH_DOWN`, `TOUCH_MOVE`, `TOUCH_UP`, `SCROLL`, `KEY` (e.g., `pointer_id: 9`, all 5 `InputModifier` flags enabled — use `flatc`-accepted syntax, verify decoded value, `x: 0.999999`, `y: 0.999999`, `keycode: 4294967295`, `timestamp_us: 18446744073709551615`).
       - For each fixture, invoke `flatc --binary --strict-json` AND `flatc --binary --strict-json --size-prefixed` against `protocol-spec/input.fbs` to produce real wire `.bin` files.
       - Measure `os.path.getsize(...)` on both `.bin` files and assert `0 < unprefixed_size < 64` AND `0 < prefixed_size < 64` for every event type! Print the exact byte counts.
       - Decode each `.bin` file back to JSON with `flatc --json --strict-json` (plus `--size-prefixed` for the prefixed file) and assert round-trip equality on `type`, `pointer_id`, `keycode`, `timestamp_us`, and float closeness (`math.isclose(..., rel_tol=1e-5, abs_tol=1e-6)`) for `x` and `y`.
       - Also serialize + decode round-trip fixtures for `VideoFrame` (16-byte dummy payload, `H264`, `is_keyframe: true`, `width: 1920`, `height: 1080`), `ControlMessage` containing `Handshake` (16-byte `rotating_ble_hash`, 32-byte `ephemeral_public_key`, 32-byte `key_id_fingerprint`, 16-byte `nonce`, `DeviceCapabilities`), and `ControlMessage` containing `Heartbeat` (`battery_percent: 87`, `is_charging: true`, `screen_state: "DARK_MIRROR"`). Verify key decoded fields match inputs.
    5. Non-tautological zero-PII/credential schema audit (`CON-01`, `CON-02`):
       - Tokenize identifiers by splitting on `_` and camelCase boundaries into lowercase tokens.
       - Define forbidden single tokens: `{"password", "passwd", "pwd", "pin", "passcode", "secret", "email", "mail", "username", "mac", "bssid", "ssid", "imei", "imsi", "phone", "token", "oauth", "credential", "privkey", "name"}` and forbidden token pairs: `{("private", "key"), ("user", "name"), ("display", "name"), ("device", "name"), ("full", "name"), ("mac", "address"), ("mac", "addr")}`.
       - Run a quick self-check proving the detector flags synthetic names `"google_password"`, `"userEmail"`, `"device_mac"`, `"pinCode"`, `"private_key"`, `"oauthToken"` and allows `"ephemeral_public_key"`, `"key_id_fingerprint"`, `"rotating_ble_hash"`.
       - Parse all three `flatc --jsonschema` outputs (`*.schema.json`). Assert ALL 9 required definitions (`VideoFrame`, `InputEvent`, `InputPacket`, `DeviceCapabilities`, `Handshake`, `Heartbeat`, `KeyframeRequest`, `DisconnectNotice`, `ControlMessage`) are found (matching exact name or namespace-prefixed suffix) AND each has non-empty `properties` (or `oneOf`/`anyOf` if `flatc` represents `ControlMessage`'s union that way) — fail hard if parsing misses any definition!
       - Inspect every property name across every definition found in all three `.schema.json` files and fail if any forbidden token or pair matches.
       - Note: keep all `print()` output ASCII-safe (no `µ` or em-dashes) so Windows PowerShell 5.1 default encoding never throws `UnicodeEncodeError`.
    6. Execute `python protocol-spec/verify_schemas.py` and confirm clean exit 0.

    AVOID: Computing fake sizes by estimating struct fields in Python instead of measuring real `flatc --binary` output bytes.
    AVOID: Checking raw `.fbs` text with naive regexes that might pass on empty files or trip over comments like "never add email".
    AVOID: Using `--size-prefixed` only on encode without passing `--size-prefixed` on decode.
    AVOID: Leaving `__pycache__/` or `.bin` files in `protocol-spec/`.
    USE: `tempfile.TemporaryDirectory()` and `encoding="utf-8"` for all file I/O.
  </action>
  <verify>
    python protocol-spec/verify_schemas.py
    if ($LASTEXITCODE -ne 0) { throw "verify_schemas.py failed with exit code $LASTEXITCODE" }
    $stray = Get-ChildItem -Path "protocol-spec" -Force | Where-Object { $_.Name -notin @("video.fbs", "input.fbs", "control.fbs", "verify_schemas.py") }
    if ($stray) { throw "Unexpected leftover files in protocol-spec/: $($stray.Name -join ', ')" }
    Write-Output "OK: verify_schemas.py passed and protocol-spec/ is clean"
  </verify>
  <done>
    `python protocol-spec/verify_schemas.py` exits 0 with zero `flatc` warnings, prints actual `flatc --binary` byte sizes strictly `< 64` bytes (both unprefixed and `--size-prefixed`) for all 5 `InputEventType` variants, verifies round-trip decode for `InputPacket`/`VideoFrame`/`Handshake`/`Heartbeat`, confirms all 9 definitions parsed cleanly with zero PII/credential fields, and leaves only the 4 tracked files in `protocol-spec/`.
  </done>
</task>

## Must-Haves
After all tasks complete, verify:
- [ ] `flatc` is installed outside the repo and executes cleanly on `PATH`
- [ ] `protocol-spec/video.fbs`, `protocol-spec/input.fbs`, and `protocol-spec/control.fbs` compile cleanly with zero warnings (`REQ-02`)
- [ ] `InputPacket` / `InputEvent` serializes via `flatc --binary` to strictly `< 64` bytes (both unprefixed and `--size-prefixed`) across all 5 `InputEventType` variants (`NFR-01`)
- [ ] Zero raw password/PIN/email/name/MAC/token/private-key fields exist in any parsed schema definition (`CON-01`, `CON-02`)
- [ ] `protocol-spec/verify_schemas.py` is repeatable for future CI runs (Phase 5)

## Success Criteria
- [ ] All tasks verified passing
- [ ] Must-haves confirmed with exact printed byte sizes in verification output
- [ ] Zero binary/temp artifacts left in `protocol-spec/`
