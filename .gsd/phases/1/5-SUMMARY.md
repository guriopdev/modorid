---
phase: 1
plan: 5
completed_at: 2026-12-19T00:57:00Z
duration_minutes: 4
---

# Summary: Plan 1.5 — `mirror-helper/` Wire Framing & `flatc --java` Protocol Codec

## Results
- 2/2 tasks completed and verified on local JDK 26 (`--release 17`)
- Zero external `.jar` or `.bin` artifacts in tracked paths (build dependencies cached strictly under gitignored `.tools/` and generated sources/classes under gitignored `mirror-helper/build/`)
- Real `flatc --binary` (`25.12.19`) wire interoperability verified **byte-for-byte** (48 B `InputPacket`)
- Zero edits to `desktop-app/`, `protocol-spec/*.fbs`, `.gsd/STATE.md`, or `.gsd/ROADMAP.md`
- No `git add` or `git commit` executed (left for orchestrator per instructions)

## Tasks Completed
| Task | Description | Status | Suggested Commit |
|------|-------------|--------|------------------|
| 1 | Cache `flatbuffers-java:25.2.10`, generate `flatc --java` bindings, implement `WireFraming.java` and `ProtocolCodec.java` | ✅ Verified | `feat(phase-1): add Java wire framing and FlatBuffers codec` |
| 2 | Implement and execute `WireFramingTest.java` with real `flatc --binary` interop vector | ✅ Verified | `test(phase-1): verify Java wire framing and flatc interop` |

## Deviations Applied
- `[Rule 3 - Blocking]` **Compiler/runtime version skew (`flatc 25.12.19` vs `flatbuffers-java:25.2.10`):**
  Compiling Java bindings emitted by WinGet `flatc 25.12.19` against Maven Central's latest `com.google.flatbuffers:flatbuffers-java:25.2.10` (confirmed via `maven-metadata.xml` and `javap`) failed with 8 errors: `cannot find symbol: method FLATBUFFERS_25_12_19()`. Resolved without modifying `mirror-helper/build.gradle.kts` or patching generated sources by fetching official upstream `flatc` `v25.2.10` (`Windows.flatc.binary.zip`, `1405170` bytes from `github.com/google/flatbuffers/releases/tag/v25.2.10`) into gitignored `.tools/flatc-25.2.10/` and regenerating `mirror-helper/build/generated/flatbuffers/java` (17 files, zero warnings). Cross-version wire interoperability was still proved against WinGet `flatc 25.12.19 --binary`.
- `[Rule 1 - Bug]` **Inline FlatBuffers struct construction order in `ProtocolCodec.encodeInputPacket`:**
  Calling `InputEvent.createInputEvent(...)` before `InputPacket.startInputPacket(builder)` caused `FlatBufferBuilder.endTable()` to emit `objectSize = 4` (`04 00`) instead of `28` (`1C 00`), caught immediately by `ProtocolCodec.verifyFieldOffset` (and incompatible with strict `flatbuffers::Verifier` in Rust). Fixed by calling `InputPacket.startInputPacket(builder)` before `InputEvent.createInputEvent(...)`, matching `flatc --binary` byte-for-byte.
- `[Rule 2 - Missing Critical]` **Added structural bounds validation and `T-08`-safe `toString()`:**
  Because `flatbuffers-java` ships no built-in `Verifier`, `ProtocolCodec` validates root offset, vtable bounds, field slot bounds, indirect table offsets, and byte vector lengths before reading fields (preventing `IndexOutOfBoundsException` / `BufferUnderflowException` on malformed packets per `protocol-spec/FRAMING.md` §3.7). Regular immutable Java classes (no Java `record`) were used for compatibility with `platforms/android-34/android.jar` and `d8 --min-api 26`.

## Files Changed
- `mirror-helper/src/main/java/dev/modorid/helper/WireFraming.java` (new) — 5-byte big-endian envelope (`HEADER_LEN = 5`, `CHANNEL_VIDEO = 0x01`, `CHANNEL_INPUT = 0x02`, `CHANNEL_CONTROL = 0x03`, `MAX_VIDEO_PAYLOAD = 4 MiB`, `MAX_INPUT_PAYLOAD = 63 B`, `MAX_CONTROL_PAYLOAD = 4096 B`, `PROTOCOL_VERSION = 1`), immutable `Frame` with defensive copy, `maxPayloadFor`, `writeFrame`, and fail-closed `readFrame` checking channel and length strictly before allocating `new byte[len]`.
- `mirror-helper/src/main/java/dev/modorid/helper/ProtocolCodec.java` (new) — Unprefixed FlatBuffers codec wrapping generated `Modorid.Protocol.*` bindings (`encodeVideoFrame` with `MVID`, `encodeInputPacket`/`decodeInputPacket` with `MINP` and `< 64 B` + structural checks, `encodeHandshake`/`encodeHeartbeat`/`encodeKeyframeRequest`/`encodeDisconnectNotice`/`decodeControlMessage` with `MCTL` + `ControlPayload.NONE` rejection + structural checks) and immutable DTOs (`DecodedInput`, `ControlKind`, `Capabilities`, `HandshakeData`, `HeartbeatData`, `KeyframeRequestData`, `DecodedControl`).
- `mirror-helper/src/test/java/dev/modorid/helper/WireFramingTest.java` (new) — Zero-dependency test runner covering exact header bytes (`[0x02, 0x00, 0x00, 0x00, 0x30]`), EOF/truncation/trickle reads, pre-allocation bounds rejection (`0x00`, `0x04`, `0x99`, `0`, `64`, `4097`, `4_194_305`, `0x8000_0000`, `0xFFFF_FFFF`), `writeFrame` validation, all 5 `InputEventType` round-trips (`48 B`), `VideoFrame` (`MVID`) encoding, all 4 `ControlMessage` union kinds (including optional-null `Handshake` and default `batteryPercent = 255`), wrong-identifier/size-prefix/oversized-`MINP`/`ControlPayload.NONE`/corrupted-offset rejections, defensive copies + `T-08`-safe `toString()`, and `flatc --binary` interop + byte-for-byte re-encode match.

## Local Untracked / Gitignored Tooling Created
- `.tools/flatbuffers-java/flatbuffers-java.jar` (`110881` bytes, `com.google.flatbuffers:flatbuffers-java:25.2.10` from Maven Central, verified via `jar tf`)
- `.tools/flatc-25.2.10/` (official `flatc version 25.2.10` extracted from `Windows.flatc.binary.zip`, `1405170` bytes)
- `mirror-helper/build/generated/flatbuffers/java/Modorid/Protocol/*.java` (17 generated files)
- `mirror-helper/build/classes/{wire,test}/` (compiled bytecode)

## Verification
- **Download & JAR check (`flatbuffers-java:25.2.10`):** ✅ Passed (`110881` bytes; `jar tf` confirmed `com/google/flatbuffers/*.class` entries).
- **Download & version check (`flatc 25.2.10`):** ✅ Passed (`ZIP size: 1405170`, `flatc version 25.2.10`).
- **Codegen & generated compile:** ✅ Passed (`Generated & compiled 17 files, exit=0` via `javac --release 17`).
- **Main sources compile (`-Xlint:all -Werror`):** ✅ Passed (`javac main exit=0`).
- **Test compile (`-Xlint:all -Werror`) & run with WinGet `flatc 25.12.19 --binary` vector in `$env:TEMP`:** ✅ Passed:
  ```text
  PASS: WireFramingTest (13 checks passed)
  java exit=0
  ```
  Temp `$env:TEMP\modorid-interop-*` directory removed in `finally`.
- **No stray `.jar` / `.bin` files in `mirror-helper/` or repo (outside gitignored `.tools/`, `mirror-helper/build/`, and existing `desktop-app/target/`):** ✅ Passed.
- **`git status --short` scope check:** Only the 3 new Java files under `mirror-helper/src/` were added by this plan (note pre-existing untracked `.gsd/phases/1/`, `android-mirroring-blueprint.md`, `desktop-app/crates/modorid-core/`, and modified `desktop-app/Cargo.lock` from concurrent wave work — untouched).

## Deferred
- Align `mirror-helper/build.gradle.kts` `generateFlatBuffers` documentation/tooling to pin `flatc 25.2.10` (or upgrade `flatbuffers-java` when a `25.12.x+` version is published to Maven Central) before activating Gradle builds in Phase 4.
- Suggested commit sequence for orchestrator:
  1. `git add mirror-helper/src/main/java/dev/modorid/helper/WireFraming.java mirror-helper/src/main/java/dev/modorid/helper/ProtocolCodec.java` -> `git commit -m "feat(phase-1): add Java wire framing and FlatBuffers codec"`
  2. `git add mirror-helper/src/test/java/dev/modorid/helper/WireFramingTest.java` -> `git commit -m "test(phase-1): verify Java wire framing and flatc interop"`
