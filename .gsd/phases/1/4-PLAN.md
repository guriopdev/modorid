---
phase: 1
plan: 4
wave: 2
depends_on:
  - 1
gap_closure: false
files_modified:
  - desktop-app/crates/modorid-transport/Cargo.toml
  - desktop-app/crates/modorid-transport/src/lib.rs
  - desktop-app/crates/modorid-transport/src/error.rs
  - desktop-app/crates/modorid-transport/src/traits.rs
  - desktop-app/crates/modorid-transport/src/tcp.rs
  - desktop-app/crates/modorid-transport/src/adb.rs
  - desktop-app/crates/modorid-transport/tests/loopback.rs
autonomous: true
must_haves:
  truths:
    - "`modorid-transport` exposes split-lane async traits (`VideoReceiver`, `InputSender`, `ControlChannel`, `SessionTransport`) reusable directly by Phase 2 `quinn` + `rustls` QUIC."
    - "Level 1 `TcpTransport` binds/connects to `127.0.0.1` loopback by default and refuses non-loopback LAN addresses unless `allow_insecure_lan_dev = true` is explicitly set (`CON-04`)."
    - "All TCP reads/writes enforce the exact 5-byte `modorid_protocol::framing` envelope with `TCP_NODELAY = true` and reject oversized/unknown-channel frames before allocation."
    - "Calling `disconnect(DisconnectReason::UserClosed)` transmits a `ControlMessage(DisconnectNotice)` frame before cleanly closing the stream."
    - "`adb` USB port-forward helper validates device serials against shell metacharacters and builds/cleans up `adb forward` commands cleanly without requiring a connected phone."
  artifacts:
    - "desktop-app/crates/modorid-transport/Cargo.toml"
    - "desktop-app/crates/modorid-transport/src/traits.rs"
    - "desktop-app/crates/modorid-transport/src/tcp.rs"
    - "desktop-app/crates/modorid-transport/src/adb.rs"
    - "desktop-app/crates/modorid-transport/tests/loopback.rs"
  key_links:
    - "`tcp.rs` encodes/decodes strictly via `modorid_protocol::framing` and `modorid_protocol::decode_*`."
    - "Loopback integration test verifies end-to-end `Handshake`, `VideoFrame`, all 5 `InputPacket` types, `Heartbeat`, oversized rejection, and `DisconnectNotice(USER_CLOSED)` teardown."
---

# Plan 1.4: `modorid-transport` — Split-Lane Traits, Loopback-Safe TCP Carrier & ADB Forward Helper

## Objective
Create `desktop-app/crates/modorid-transport` defining the split-lane async transport traits designed for Phase 2 QUIC drop-in replacement, implementing the Level 1 USB/loopback-default TCP transport using `modorid-protocol` 5-byte framing, and providing a safe `adb forward` command helper verified by an end-to-end loopback integration test.

## Context
Load these files for context:
- `.gsd/SPEC.md` (`CON-04`: zero plaintext fallback on LAN/Wi-Fi Direct)
- `protocol-spec/FRAMING.md`
- `desktop-app/Cargo.toml`
- `desktop-app/crates/modorid-protocol/src/framing.rs`
- `desktop-app/crates/modorid-protocol/src/lib.rs`

Toolchain notes:
- Pure Rust only (`tokio`, `thiserror`, `tracing`, `modorid-protocol`); zero TLS/C crates in Phase 1 (QUIC/TLS 1.3 arrives in Phase 2!).
- Do NOT modify `desktop-app/Cargo.toml` (`members = ["crates/*"]` discovers this crate automatically!).

## Tasks

<task type="auto">
  <name>Create `modorid-transport` crate, `error.rs`, and Phase-2-ready split-lane `traits.rs`</name>
  <files>
    desktop-app/crates/modorid-transport/Cargo.toml
    desktop-app/crates/modorid-transport/src/lib.rs
    desktop-app/crates/modorid-transport/src/error.rs
    desktop-app/crates/modorid-transport/src/traits.rs
  </files>
  <action>
    1. Create `desktop-app/crates/modorid-transport/Cargo.toml` with pure-Rust deps: `modorid-protocol = { path = "../modorid-protocol" }`, `tokio` (features: `rt-multi-thread`, `net`, `io-util`, `sync`, `time`, `macros`), `thiserror`, `tracing`.
    2. Create `error.rs` defining `TransportError` (`InsecureAddressRefused(String)`, `Io(std::io::Error)`, `Protocol(ProtocolError)`, `Framing(FramingError)`, `Closed`, `InvalidAdbSerial(String)`, `AdbFailed(String)`).
    3. Create `traits.rs` defining clean async split-lane abstractions (use native async trait fns or `async-trait` — Rust 1.75+ supports RPITIT; keep traits `Send` cleanly using boxed futures or `std::future::Future + Send` return bounds):
       - `InboundMessage`: `Video(Vec<u8>)`, `Input(Vec<u8>)`, `Control(Vec<u8>)`.
       - `TransportSession`: `send_input(&self, packet: Vec<u8>) -> Result<(), TransportError>`, `send_control(&self, msg: Vec<u8>) -> Result<(), TransportError>`, `send_video(&self, frame: Vec<u8>) -> Result<(), TransportError>`, `disconnect(&self, reason: DisconnectReason) -> Result<(), TransportError>`, `is_closed(&self) -> bool`.
       - `TransportSecurityMode`: `LoopbackOnly`, `InsecureLanDevOnly`, `Tls13Pinned` (reserved for Phase 2!).
       - Note in doc comments how Phase 2 `quinn` + `rustls` maps `send_video` -> unreliable datagrams (Lane A) and `send_input` / `send_control` -> reliable stream (Lane B) with zero API change for callers.
    4. Create `lib.rs` exporting `error`, `traits`, `tcp`, `adb`.

    AVOID: Coupling `modorid-transport` to `ffmpeg`, `wgpu`, or `tauri`.
    USE: Pure `tokio` + `modorid-protocol` split-lane traits reusable across Phases 2–4.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo check --manifest-path desktop-app/Cargo.toml -p modorid-transport
  </verify>
  <done>`modorid-transport` crate structure and split-lane traits check cleanly with zero errors.</done>
</task>

<task type="auto">
  <name>Implement loopback-safe `TcpTransport` (`tcp.rs`) and safe `adb forward` helper (`adb.rs`)</name>
  <files>
    desktop-app/crates/modorid-transport/src/tcp.rs
    desktop-app/crates/modorid-transport/src/adb.rs
  </files>
  <action>
    1. Create `tcp.rs`:
       - `TcpTransportConfig { addr: SocketAddr, allow_insecure_lan_dev: bool, connect_timeout: Duration }` with `usb_loopback(port: u16)` defaulting strictly to `127.0.0.1:port` and `allow_insecure_lan_dev: false`.
       - `validate_security(cfg: &TcpTransportConfig) -> Result<TransportSecurityMode, TransportError>`:
         - If `cfg.addr.ip().is_loopback()` -> `Ok(LoopbackOnly)`.
         - Else if `cfg.allow_insecure_lan_dev` -> emit `tracing::warn!("Level 1 plaintext LAN dev mode active; forbidden outside dev testing — Level 2 QUIC/TLS 1.3 required")` and return `Ok(InsecureLanDevOnly)`.
         - Else -> return `Err(InsecureAddressRefused(...))` enforcing `CON-04`!
       - `TcpSession` splitting `TcpStream` (`set_nodelay(true)`) into a serialized writer (`tokio::sync::Mutex<OwnedWriteHalf>`) and reader (`OwnedReadHalf`):
         - `connect(cfg)` (with `tokio::time::timeout`), `listen_once(cfg)` (for loopback helper simulation / tests).
         - `read_frame_async(&mut reader)` reading exact 5-byte header, calling `FrameHeader::decode` (rejecting unknown channel, zero len, oversized BEFORE allocating `vec![0u8; len]`), reading exact payload bytes, returning `Ok(None)` on clean EOF.
         - `send_video`, `send_input` (rejects `>= 64` B before wire write!), `send_control` writing header + payload atomically under writer mutex and flushing.
         - `disconnect(reason)`: idempotent (`AtomicBool` guard), encodes `ControlMessage(DisconnectNotice(reason))`, writes & flushes (bounded timeout 500 ms), shuts down write half so peer receives clean EOF.
    2. Create `adb.rs`:
       - `validate_serial(serial: &str) -> Result<(), TransportError>`: allow only `[A-Za-z0-9._:-]` (max 64 chars, non-empty) so serial strings can never inject unexpected flags or shell syntax.
       - `build_forward_args(serial: Option<&str>, local_port: u16, remote_port: u16) -> Result<Vec<String>, TransportError>` (reject port `0`).
       - `build_remove_forward_args(serial: Option<&str>, local_port: u16) -> Result<Vec<String>, TransportError>`.
       - `parse_adb_devices(output: &str) -> Vec<AdbDevice>` parsing `adb devices` lines (`<serial>\tdevice|unauthorized|offline`), ignoring header/blank lines.
       - `AdbRunner` trait (`run(&self, args: &[String]) -> Result<String, TransportError>`) + `SystemAdbRunner` (`std::process::Command::new("adb")`, no shell wrapper `cmd /c`!) + `AdbForwardGuard` RAII helper calling `--remove` on explicit `cleanup()`.
       - Unit tests using a fake `AdbRunner`: valid USB/TCP serials (`emulator-5554`, `192.168.1.5:5555`), rejected bad serials (`abc; rm -rf /`, `""`, `--bad`), `adb devices` parser, and `AdbForwardGuard` cleanup args.

    AVOID: Binding `0.0.0.0` or LAN IPs silently, using `cmd /c adb ...`, or skipping `set_nodelay(true)`.
    USE: Loopback-only default, explicit `allow_insecure_lan_dev` guard, direct `Command::new("adb").args(...)`, and serialized header+payload writes.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-transport --lib
  </verify>
  <done>`tcp.rs` and `adb.rs` compile cleanly and all unit tests (security policy refusal, serial validation, `adb devices` parsing, forward guard) pass.</done>
</task>

<task type="auto">
  <name>Add end-to-end TCP loopback integration tests (`tests/loopback.rs`)</name>
  <files>
    desktop-app/crates/modorid-transport/tests/loopback.rs
  </files>
  <action>
    Write integration tests exercising real `TcpListener`/`TcpStream` sockets on `127.0.0.1:0` (ephemeral port, never colliding with host services):
    1. `full_session_round_trip_and_clean_disconnect`: peer sends `Handshake`, `VideoFrame` (with SPS/PPS `CONFIG` flag + IDR payload), `Heartbeat`; client sends all 5 `InputPacket` variants (`TOUCH_DOWN`, `TOUCH_MOVE`, `TOUCH_UP`, `SCROLL`, `KEY`) asserting wire size `< 64` B; client calls `disconnect(DisconnectReason::USER_CLOSED)`; server asserts receiving `ControlMessage(DisconnectNotice(USER_CLOSED))` followed by clean EOF within 1 second.
    2. `rejects_non_loopback_without_opt_in`: `192.168.1.42:27183` fails with `InsecureAddressRefused` when `allow_insecure_lan_dev == false`.
    3. `rejects_oversized_input_and_unknown_channel`: raw socket writes `[0x02, 0x00, 0x00, 0x00, 0x40]` (64-byte `INPUT`) and `[0x99, 0x00, 0x00, 0x00, 0x04]` (unknown channel); receiver rejects both with typed errors without allocating oversized buffers or panicking.
    4. `disconnect_is_idempotent`: calling `disconnect` twice succeeds cleanly without double-write panic.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-transport
    cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-transport --all-targets -- -D warnings
  </verify>
  <done>All unit and loopback integration tests in `modorid-transport` pass, and `cargo clippy -p modorid-transport --all-targets -- -D warnings` exits 0.</done>
</task>

## Must-Haves
- [ ] Split-lane `TransportSession` traits cleanly separate video from input/control for Phase 2 QUIC drop-in.
- [ ] Non-loopback TCP connections fail closed unless `allow_insecure_lan_dev = true` (`CON-04`).
- [ ] Loopback test proves `Handshake`, `VideoFrame`, all 5 `InputPacket` types (`< 64 B`), `Heartbeat`, malformed-frame rejection, and `DisconnectNotice(USER_CLOSED)` teardown.
- [ ] `adb` helper validates serials and never spawns a shell.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] `cargo clippy -p modorid-transport --all-targets -- -D warnings` exits 0
- [ ] Zero connected Android device required
