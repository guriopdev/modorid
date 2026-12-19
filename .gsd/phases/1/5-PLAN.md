---
phase: 1
plan: 5
wave: 2
depends_on:
  - 1
  - 2
gap_closure: false
files_modified:
  - mirror-helper/src/main/java/dev/modorid/helper/WireFraming.java
  - mirror-helper/src/main/java/dev/modorid/helper/ProtocolCodec.java
  - mirror-helper/src/test/java/dev/modorid/helper/WireFramingTest.java
autonomous: true
must_haves:
  truths:
    - "`WireFraming.java` implements the exact 5-byte envelope from `protocol-spec/FRAMING.md` (`[1B channel][4B BE len][payload]`) and enforces hard bounds (`VIDEO <= 4 MiB`, `INPUT <= 63 B`, `CONTROL <= 4096 B`) before allocating payload buffers."
    - "`ProtocolCodec.java` encodes and decodes `VideoFrame` (`MVID`), `InputPacket` (`MINP`), and `ControlMessage` (`MCTL` — `Handshake`, `Heartbeat`, `KeyframeRequest`, `DisconnectNotice`) using real `flatc --java` generated classes and verifies file identifiers before access."
    - "`WireFramingTest.java` proves byte-level compatibility against a real `flatc --binary` generated `InputPacket` (`48 B < 64 B`) and rejects unknown channels, zero-length frames, wrong identifiers, and oversized `INPUT >= 64 B` packets."
    - "Zero external `.jar` binaries are committed to Git (build caches `flatbuffers-java` strictly under gitignored `.tools/` and generated Java classes under gitignored `mirror-helper/build/`)."
  artifacts:
    - "mirror-helper/src/main/java/dev/modorid/helper/WireFraming.java"
    - "mirror-helper/src/main/java/dev/modorid/helper/ProtocolCodec.java"
    - "mirror-helper/src/test/java/dev/modorid/helper/WireFramingTest.java"
  key_links:
    - "`WireFraming` byte layout matches `desktop-app/crates/modorid-protocol/src/framing.rs` and `protocol-spec/FRAMING.md` identically."
    - "`ProtocolCodec` consumes `flatc --java` classes generated directly from `protocol-spec/{video,input,control}.fbs`."
---

# Plan 1.5: `mirror-helper/` Wire Framing & `flatc --java` Protocol Codec

## Objective
Implement the Java side of Modorid's canonical 5-byte wire envelope (`WireFraming.java`) and FlatBuffers codec (`ProtocolCodec.java`) backed by genuine `flatc --java` generated classes from `protocol-spec/*.fbs`, and verify byte-level interoperability against real `flatc --binary` test vectors on the local JVM.

## Context
Load these files for context:
- `protocol-spec/FRAMING.md`
- `protocol-spec/video.fbs`
- `protocol-spec/input.fbs`
- `protocol-spec/control.fbs`
- `mirror-helper/build.gradle.kts` (for the verified `flatbuffers-java` version)

Toolchain notes:
- `flatc 25.12.19` is at `C:\Users\Acer\AppData\Local\Microsoft\WinGet\Packages\Google.flatbuffers_Microsoft.Winget.Source_8wekyb3d8bbwe\flatc.exe`.
- `.tools/` and `mirror-helper/build/` and `*.bin` are already in `.gitignore`.
- Fetch the exact `com.google.flatbuffers:flatbuffers-java` jar matching `mirror-helper/build.gradle.kts` from Maven Central into `.tools/flatbuffers-java/` (ONLY if not already cached) so `javac --release 17` compiles real `flatc --java` generated code without hand-rolling a brittle FlatBuffers parser or committing any jar!
- Do NOT run `git commit` or `git branch`.

## Tasks

<task type="auto">
  <name>Generate `flatc --java` bindings and implement `WireFraming.java` and `ProtocolCodec.java`</name>
  <files>
    mirror-helper/src/main/java/dev/modorid/helper/WireFraming.java
    mirror-helper/src/main/java/dev/modorid/helper/ProtocolCodec.java
  </files>
  <action>
    1. Cache the `flatbuffers-java` jar matching the verified version from `mirror-helper/build.gradle.kts` under `.tools/flatbuffers-java/flatbuffers-java.jar` (gitignored; verify non-zero file size and valid JAR structure via `jar tf`).
    2. Generate Java bindings into `mirror-helper/build/generated/flatbuffers/java` using `flatc --java -o mirror-helper/build/generated/flatbuffers/java protocol-spec/video.fbs protocol-spec/input.fbs protocol-spec/control.fbs`.
    3. Create `WireFraming.java` (pure Java `java.io.*` / `java.nio.*`):
       - Constants matching `protocol-spec/FRAMING.md` exactly: `HEADER_LEN = 5`, `CHANNEL_VIDEO = 0x01`, `CHANNEL_INPUT = 0x02`, `CHANNEL_CONTROL = 0x03`, `MAX_VIDEO_PAYLOAD = 4 * 1024 * 1024`, `MAX_INPUT_PAYLOAD = 63`, `MAX_CONTROL_PAYLOAD = 4096`, `PROTOCOL_VERSION = 1`.
       - `Frame(byte channel, byte[] payload)` immutable class.
       - `maxPayloadFor(byte channel)` throwing `IllegalArgumentException` on unknown channel.
       - `writeFrame(OutputStream out, byte channel, byte[] payload)` validating channel, non-empty payload, and `payload.length <= maxPayloadFor(channel)` before writing the 5-byte big-endian header + payload and flushing.
       - `readFrame(InputStream in)` returning `null` on clean EOF at header byte 0, throwing `EOFException` on mid-header/mid-payload truncation, and rejecting unknown channel, `len <= 0`, or `len > maxPayloadFor(channel)` **before** allocating `new byte[len]`!
    4. Create `ProtocolCodec.java` wrapping the `flatc --java` generated `Modorid.Protocol.*` classes:
       - `encodeVideoFrame(long frameId, long timestampUs, boolean isKeyframe, byte codecId, byte flags, int width, int height, int fragmentIndex, int fragmentCount, byte[] nalPayload) -> byte[]` (sets file identifier `MVID`, unprefixed buffer!).
       - `encodeInputPacket(...) -> byte[]` (sets `MINP`, asserts `< 64` bytes!).
       - `decodeInputPacket(byte[] bytes) -> DecodedInput`: rejects `bytes.length >= 64` or missing `MINP` identifier (`InputPacket.InputPacketBufferHasIdentifier`) BEFORE accessing fields! Rejects missing `event()` struct or invalid `InputEventType`.
       - `encodeHandshake(...)`, `encodeHeartbeat(...)`, `encodeKeyframeRequest(...)`, `encodeDisconnectNotice(byte reason)` (sets `MCTL`).
       - `decodeControlMessage(byte[] bytes) -> DecodedControl`: rejects `bytes.length > MAX_CONTROL_PAYLOAD`, missing `MCTL`, or `ControlPayload.NONE`.
       - Clean immutable Java value types (`DecodedInput`, `DecodedControl`, `ControlKind`) so callers (`MirrorSession`) never leak `ByteBuffer` aliasing bugs.

    AVOID: Hand-writing custom FlatBuffers byte parsers or checking `payload.length` after allocating `new byte[len]`.
    USE: Real `flatc --java` generated bindings, `BufferHasIdentifier` checks, and strict pre-allocation header validation.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User")
    $fbJar = ".tools/flatbuffers-java/flatbuffers-java.jar"
    if (-not (Test-Path $fbJar)) { throw "missing cached flatbuffers-java.jar" }
    New-Item -ItemType Directory -Force -Path mirror-helper/build/classes/wire | Out-Null
    $genFiles = Get-ChildItem -Recurse mirror-helper/build/generated/flatbuffers/java -Filter *.java | ForEach-Object { $_.FullName }
    javac --release 17 -cp $fbJar -d mirror-helper/build/classes/wire $genFiles
    javac --release 17 -Xlint:all -Werror -cp "$fbJar;mirror-helper/build/classes/wire" -d mirror-helper/build/classes/wire `
      mirror-helper/src/main/java/dev/modorid/helper/WireFraming.java `
      mirror-helper/src/main/java/dev/modorid/helper/ProtocolCodec.java
  </verify>
  <done>All generated `Modorid.Protocol.*` Java sources plus `WireFraming.java` and `ProtocolCodec.java` compile cleanly with `javac --release 17` (`-Xlint:all -Werror` on handwritten files).</done>
</task>

<task type="auto">
  <name>Write and execute `WireFramingTest.java` including real `flatc --binary` interop vector check</name>
  <files>
    mirror-helper/src/test/java/dev/modorid/helper/WireFramingTest.java
  </files>
  <action>
    Write `WireFramingTest.java` (zero-external-test-framework runnable `main` class) accepting an optional path argument pointing to a temp `flatc --binary`-generated `InputPacket` file (created in `$env:TEMP` during `<verify>` and deleted immediately afterwards so zero `*.bin` files enter the repo!).
    Assert:
    - Exact 5-byte big-endian header layout: `CHANNEL_INPUT` (`0x02`) + 48-byte payload emits header `[0x02, 0x00, 0x00, 0x00, 0x30]`.
    - Clean EOF on empty stream returns `null`; truncated 3-byte header throws `EOFException`.
    - Unknown channel `0x99`, `len == 0`, `INPUT len == 64`, `CONTROL len == 4097`, and `VIDEO len == 4_194_305` are all rejected with `IOException` / `IllegalArgumentException` without OOM.
    - All 5 `InputEventType` values round-trip through `ProtocolCodec` with length strictly `< 64` bytes (expected `48 B`).
    - All `ControlMessage` union kinds (`Handshake`, `Heartbeat`, `KeyframeRequest`, `DisconnectNotice`) round-trip through `ProtocolCodec`.
    - Passing a `VideoFrame` (`MVID`) buffer into `decodeInputPacket` is rejected cleanly.
    - Passing a real `flatc --binary` generated `InputPacket` file (passed via `args[0]` in `<verify>`) decodes cleanly in `ProtocolCodec.decodeInputPacket`, proving 100% Rust/Java/`flatc` binary interoperability!
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User")
    $fbJar = ".tools/flatbuffers-java/flatbuffers-java.jar"
    $tmp = Join-Path $env:TEMP ("modorid-interop-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
      $jsonPath = Join-Path $tmp "input_key.json"
      Set-Content -Path $jsonPath -Value '{"event":{"type":"KEY","pointer_id":0,"modifiers":"SHIFT","x":0.0,"y":0.0,"keycode":66,"timestamp_us":123456789}}'
      flatc --binary -o $tmp protocol-spec/input.fbs $jsonPath
      $binPath = Join-Path $tmp "input_key.bin"
      New-Item -ItemType Directory -Force -Path mirror-helper/build/classes/test | Out-Null
      javac --release 17 -Xlint:all -Werror -cp "$fbJar;mirror-helper/build/classes/wire" -d mirror-helper/build/classes/test `
        mirror-helper/src/test/java/dev/modorid/helper/WireFramingTest.java
      java -cp "$fbJar;mirror-helper/build/classes/wire;mirror-helper/build/classes/test" dev.modorid.helper.WireFramingTest $binPath
    } finally {
      Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
  </verify>
  <done>`WireFramingTest` compiles with `-Xlint:all -Werror`, decodes the real `flatc --binary` `InputPacket` vector cleanly, passes all bounds/round-trip assertions, and leaves zero `*.bin` files in the repository.</done>
</task>

## Must-Haves
- [ ] `WireFraming.java` matches `protocol-spec/FRAMING.md` byte-for-byte with pre-allocation bounds enforcement.
- [ ] `ProtocolCodec.java` uses real `flatc --java` generated bindings and rejects wrong identifiers / `INPUT >= 64 B`.
- [ ] Real `flatc --binary` interoperability test passes on local JVM.
- [ ] Zero `.jar` or `.bin` files tracked in repo.

## Success Criteria
- [ ] Both tasks verified passing
- [ ] `mirror-helper/build/generated/flatbuffers/java` generated cleanly with zero `flatc` warnings
