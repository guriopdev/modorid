---
phase: 2
plan: 3
wave: 2
depends_on:
  - 1
gap_closure: false
files_modified:
  - desktop-app/crates/modorid-transport/src/datagram.rs
  - desktop-app/crates/modorid-transport/src/heartbeat.rs
  - desktop-app/crates/modorid-transport/src/quic.rs
  - desktop-app/crates/modorid-transport/src/lib.rs
autonomous: true
must_haves:
  truths:
    - "Lane A (`datagram.rs`) splits `VideoFrame` payloads dynamically to fit QUIC `max_datagram_size()` without the 5-byte stream header (`protocol-spec/FRAMING.md` §4), reassembles intact frames, drops stale/incomplete frames, tracks `drop_until_keyframe` recovery, and emits rate-limited `KeyframeRequest` triggers on loss (`REQ-07`, `T-05`, `T-06`)."
    - "Lane B (`heartbeat.rs`) enforces `500 ms` heartbeat interval, `2 s` timeout, `3 s` teardown deadline, and strictly monotonic inbound heartbeat sequence checking rejecting replays (`REQ-08`, `T-03`, `T-07`)."
    - "`QuicSession` and `QuicServer` (`quic.rs`) run encrypted split-lane `quinn` + `rustls` TLS 1.3 with mutual pinned Ed25519 auth (`ALPN = modorid/1`), zero plaintext fallback (`CON-04`), post-TLS `Handshake` version/nonce/fingerprint validation + X25519 DH/HKDF secret derivation, concurrent Lane A datagrams + Lane B 5-byte framed stream, and background heartbeat watchdog wiping `EphemeralSessionSecrets` via `zeroize` within `<= 3 s` (`NFR-06`)."
    - "`QuicSession` implements `InputSender`, `ControlChannel`, `TransportSession`, and `VideoReceiver` from `traits.rs`, returning `TransportSecurityMode::Tls13Pinned`."
  artifacts:
    - "desktop-app/crates/modorid-transport/src/datagram.rs"
    - "desktop-app/crates/modorid-transport/src/heartbeat.rs"
    - "desktop-app/crates/modorid-transport/src/quic.rs"
    - "desktop-app/crates/modorid-transport/src/lib.rs"
  key_links:
    - "`quic.rs` reuses `crypto.rs` (Plan 2.1), `modorid_protocol::framing` (Phase 1), `datagram.rs`, and `heartbeat.rs`."
    - "Loss detected in `VideoReassembler` on Lane A triggers rate-limited `ControlMessage(KeyframeRequest)` on Lane B."
---

# Plan 2.3: Split-Lane QUIC (`quinn` + `rustls` TLS 1.3) — Lane A Datagrams, Lane B Heartbeat & `QuicSession`

## Objective
Implement the production encrypted split-lane QUIC transport in `modorid-transport`: Lane A unreliable datagram fragmentation/reassembly with stale-frame drop and rate-limited IDR requests (`datagram.rs`), Lane B replay-resistant 2-second heartbeat watchdog (`heartbeat.rs`), and the full `QuicServer` / `QuicSession` runtime (`quic.rs`) enforcing mutual TLS 1.3 key pinning, post-TLS X25519 handshake, and `<= 3 s` teardown with `zeroize`.

## Context
Load these files for context:
- `protocol-spec/FRAMING.md` (§4 QUIC split-lane continuity)
- `protocol-spec/video.fbs` (`fragment_index`, `fragment_count`)
- `protocol-spec/control.fbs` (`Handshake`, `Heartbeat`, `KeyframeRequest`, `DisconnectNotice`)
- `docs/THREAT_MODEL.md` (`T-02`, `T-03`, `T-05`, `T-06`, `T-07`)
- `desktop-app/crates/modorid-transport/src/crypto.rs`
- `desktop-app/crates/modorid-transport/src/traits.rs`
- `desktop-app/crates/modorid-transport/src/error.rs`

Toolchain notes:
- `rustc` / `cargo` `1.100.1` (`stable-x86_64-pc-windows-gnu`), MSYS2 UCRT64 `gcc` at `C:\msys64\ucrt64\bin`.
- Remember: in `quinn`, a client-opened bidirectional stream does NOT appear in server `accept_bi()` until the client writes at least 1 byte — client must send its `Handshake` immediately after `open_bi()`!
- Do NOT modify `desktop-app/Cargo.toml` or `desktop-app/crates/modorid-transport/Cargo.toml` unless a tiny missing feature flag is strictly needed.

## Tasks

<task type="auto">
  <name>Implement Lane A datagram fragmenter and `VideoReassembler` (`datagram.rs`)</name>
  <files>
    desktop-app/crates/modorid-transport/src/datagram.rs
  </files>
  <action>
    Implement `desktop-app/crates/modorid-transport/src/datagram.rs` matching `protocol-spec/FRAMING.md` §4 (NO 5-byte stream header on Lane A — each datagram is directly an unprefixed `VideoFrame` with `"MVID"`):
    1. Constants:
       - `pub const DEFAULT_MIN_DATAGRAM_BYTES: usize = 512;`
       - `pub const FLATBUFFER_VIDEO_OVERHEAD_RESERVE: usize = 96;`
       - `pub const DEFAULT_KEYFRAME_REQUEST_COOLDOWN: Duration = Duration::from_millis(100);`
       - `pub const DEFAULT_REASSEMBLY_TIMEOUT: Duration = Duration::from_millis(150);`
    2. `pub struct VideoFrameMeta`: `frame_id`, `timestamp_us`, `is_keyframe`, `codec_id`, `flags`, `width`, `height`.
    3. `pub fn max_fragment_payload_len(max_datagram_size: usize) -> Result<usize, TransportError>`:
       - Subtracts `FLATBUFFER_VIDEO_OVERHEAD_RESERVE` (and caps at e.g. `1_024` bytes if desired for clean MTU margin, or uses `max_datagram_size - 96` bounded cleanly above 64 bytes). Returns `Err(DatagramError(...))` if peer negotiated too-small datagrams.
    4. `pub fn fragment_video_frame(meta: VideoFrameMeta, payload: &[u8], max_datagram_bytes: usize) -> Result<Vec<Vec<u8>>, TransportError>`:
       - Rejects empty payload or payload `> MAX_VIDEO_PAYLOAD` (`4 MiB`).
       - Computes chunk size safely, verifies `fragment_count >= 1 && fragment_count <= u16::MAX`, encodes each chunk with `encode_video_frame` (`fragment_index = i`, `fragment_count = count`), and asserts every resulting datagram `<= max_datagram_bytes` (stepping chunk size down cleanly if overhead ever exceeded reserve!).
    5. `pub enum ReassemblyEvent`:
       - `FrameComplete { frame: Vec<u8>, meta: VideoFrameMeta, payload: Vec<u8> }` (also provides re-encoded single unfragmented `VideoFrame` bytes when `fragment_count > 1` so downstream `VideoReceiver` / `decode_video_frame` works identically with zero special cases!).
       - `Incomplete`
       - `DroppedStale { frame_id: u64, request_keyframe: Option<u64> }` (`Some(last_delivered_frame_id)` iff cooldown elapsed!).
    6. `pub struct VideoReassembler`:
       - Bounded memory: tracks ONLY a single `in_flight: Option<InFlightFrame>` (`frame_id`, `meta`, `slots: Vec<Option<Vec<u8>>>`, `received_count`, `total_bytes`, `started_at: Instant`).
       - Validates every datagram with `modorid_protocol::decode_video_frame` (rejects malformed/non-`"MVID"`/`fragment_count == 0`/`fragment_index >= fragment_count`).
       - Drops any fragment with `frame_id <= last_delivered_frame_id` (stale!).
       - If `frame_id < in_flight.frame_id`: stale, ignore cleanly.
       - If `frame_id > in_flight.frame_id`: drops incomplete `in_flight` frame (`dropped_frames += 1`), sets `awaiting_keyframe = true` (when `require_keyframe_after_loss` is enabled), triggers rate-limited `KeyframeRequest` (`last_delivered_frame_id`) if cooldown elapsed, and starts tracking the new `frame_id`!
       - Duplicate fragment index inside current `in_flight`: ignored safely without double-counting `received_count`.
       - Mismatched metadata (`fragment_count`, `width`, `height`, `codec_id`, `is_keyframe`) on an existing `in_flight`: drops frame cleanly and requests keyframe (`T-06`).
       - Enforces `total_bytes <= MAX_VIDEO_PAYLOAD` (`4 MiB`) prior to pushing fragment bytes!
       - When `awaiting_keyframe` is true and a non-keyframe (non-`CONFIG`) completes: drops it cleanly (`dropped_frames += 1`), emits rate-limited `KeyframeRequest` if cooldown elapsed, and resumes normal delivery once `is_keyframe == true` arrives! (`VideoFlags::CONFIG` packets always pass through so SPS/PPS stays fresh!)
       - `flush_expired(&mut self, now: Instant) -> Option<u64>` drops an abandoned `in_flight` frame past `reassembly_timeout` and returns `Some(last_delivered_frame_id)` if cooldown allows.
       - Exposes `stats() -> ReassemblerStats { completed_frames, dropped_frames, dropped_fragments, keyframe_requests_emitted, awaiting_keyframe }`.
    7. Add thorough unit tests in `datagram.rs` covering single-datagram frame, 3-fragment assembly, out-of-order fragments, duplicate fragment idempotency, dropped-fragment stale eviction + `awaiting_keyframe` recovery + 100 ms cooldown rate-limiting, `CONFIG` passthrough, malformed/oversized/`fragment_count == 0` rejection, and `flush_expired`.

    AVOID: Unbounded `HashMap<u64, Frame>` buffering (OOM DoS under loss flood, `T-06`) or forgetting to re-encode multi-fragment complete frames for `decode_video_frame`.
    USE: Single `in_flight` slot, strict `MAX_VIDEO_PAYLOAD` enforcement, `CONFIG` passthrough, and rate-limited IDR recovery.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-transport --lib -- datagram
  </verify>
  <done>`datagram.rs` unit tests all pass (fragmentation within MTU, out-of-order reassembly, stale drop, IDR cooldown, `CONFIG` passthrough, malformed rejection).</done>
</task>

<task type="auto">
  <name>Implement Lane B replay-resistant `HeartbeatWatchdog` (`heartbeat.rs`)</name>
  <files>
    desktop-app/crates/modorid-transport/src/heartbeat.rs
  </files>
  <action>
    Implement `desktop-app/crates/modorid-transport/src/heartbeat.rs`:
    - Constants matching `mirror-helper/HeartbeatWatchdog.java`:
      - `pub const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(500);`
      - `pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(2);`
      - `pub const TEARDOWN_DEADLINE: Duration = Duration::from_secs(3);`
    - `HeartbeatWatchdog` struct holding `interval: Duration`, `timeout: Duration`, `next_outbound_seq: u64`, `last_peer_seq: Option<u64>`, `last_peer_seen: Instant`, `last_sent: Option<Instant>`.
    - Methods:
      - `new(interval, timeout, now)` (validates `interval > 0 && timeout > interval` returning default-safe config or `Result`), `with_defaults(now)`.
      - `next_outbound_seq(&mut self) -> u64` (`1, 2, 3, ...`, checked/wrapping safely).
      - `should_send(&self, now: Instant) -> bool`.
      - `mark_sent(&mut self, now: Instant)`.
      - `record_peer(&mut self, seq: u64, now: Instant) -> Result<(), TransportError>`: strictly rejects `seq == 0` or `seq <= last_peer_seq` with `Err(TransportError::ReplayDetected)` WITHOUT refreshing `last_peer_seen` (`T-03`)! Otherwise updates `last_peer_seq = Some(seq)` and `last_peer_seen = now`.
      - `is_timed_out(&self, now: Instant) -> bool` (`now.saturating_duration_since(self.last_peer_seen) >= self.timeout`).
      - `elapsed_since_last_peer(&self, now: Instant) -> Duration`.
      - `last_peer_seq(&self) -> Option<u64>`.
    - Unit tests: boundary `< 2 s` alive vs `>= 2 s` timed out, `500 ms` send interval, monotonic `1 -> 2 -> 10` accepted, duplicate `10` / out-of-order `9` / `0` return `ReplayDetected` and do NOT extend `last_peer_seen`.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-transport --lib -- heartbeat
  </verify>
  <done>`heartbeat.rs` compiles cleanly and all replay/timeout/interval unit tests pass.</done>
</task>

<task type="auto">
  <name>Implement `QuicServer` & `QuicSession` (`quic.rs`) and export in `lib.rs`</name>
  <files>
    desktop-app/crates/modorid-transport/src/quic.rs
    desktop-app/crates/modorid-transport/src/lib.rs
  </files>
  <action>
    Implement `desktop-app/crates/modorid-transport/src/quic.rs` using `quinn`, `crypto.rs`, `datagram.rs`, `heartbeat.rs`, `tcp::read_frame_async`, and `modorid_protocol`:
    1. `QuicSessionStats` (`Copy + Debug + Default`): `datagrams_sent`, `datagrams_received`, `frames_completed`, `frames_dropped`, `keyframe_requests_sent`, `keyframe_requests_received`, `heartbeats_sent`, `heartbeats_received`, `inputs_sent`, `inputs_received`, `disconnect_reason: Option<DisconnectReason>`, `peer_key_fingerprint: [u8; 8]`.
    2. `QuicServer`:
       - `bind(bind_addr: SocketAddr, identity: DeviceIdentity, pins: PeerPinSet) -> Result<Self, TransportError>` (fails closed on empty pin set via `build_quic_server_config`).
       - `local_addr(&self) -> Result<SocketAddr, TransportError>`.
       - `accept_session(&self) -> Result<Arc<QuicSession>, TransportError>`: accepts incoming QUIC connection, extracts verified peer Ed25519 key by downcasting `conn.peer_identity()` to `Vec<rustls::pki_types::CertificateDer<'static>>` and calling `extract_ed25519_public_key_from_cert_der(&certs[0])` to compute `peer_key_fingerprint`, calls `conn.accept_bi().await` for the single Lane B stream, runs server-side post-TLS `Handshake` validation (`PROTOCOL_VERSION == 1`, non-empty `rotating_ble_hash`, 32-byte `ephemeral_public_key`, >= 16-byte `nonce`, optional `key_id_fingerprint` matching verified peer cert key! — on version mismatch, sends best-effort `DisconnectNotice(PROTOCOL_MISMATCH)` before returning `Err(TransportError::ProtocolMismatch { .. })`!), derives `EphemeralSessionSecrets` (responder role), spawns background heartbeat/watchdog task, returns `Arc<QuicSession>`.
       - `close(&self)`.
    3. `QuicSession`:
       - `connect(bind_addr: SocketAddr, server_addr: SocketAddr, identity: DeviceIdentity, pins: PeerPinSet) -> Result<Arc<Self>, TransportError>` (connects with `MODORID_SNI = "modorid.local"`, verifies server cert via `PinnedServerCertVerifier`, opens single Lane B bidi stream, sends client `Handshake` immediately so server `accept_bi()` resolves!, reads & validates server `Handshake`, derives `EphemeralSessionSecrets` (initiator role), spawns background heartbeat/watchdog task, returns `Arc<QuicSession>`).
       - Note on `bind_addr`: use `0.0.0.0:0` for IPv4 targets or `[::]:0` for IPv6 targets (helper or caller-supplied `127.0.0.1:0` in tests!).
       - Split Lane A / Lane B runtime:
         - Lane B write half guarded by `tokio::sync::Mutex<quinn::SendStream>` using `modorid_protocol::framing` 5-byte envelope (`0x02` `INPUT`, `0x03` `CONTROL`).
         - Lane B read half guarded by `tokio::sync::Mutex<quinn::RecvStream>` using `tcp::read_frame_async` (reusing exact bounds-checked pre-allocation framing!).
         - Lane A video send: `send_video(frame_bytes)` decodes metadata from unprefixed `VideoFrame` (or raw `send_video_frame_raw(meta, payload)` helper for direct pre-fragmented streaming!) -> `fragment_video_frame` using `conn.max_datagram_size()` -> `conn.send_datagram(Bytes::from(dgram))`!
         - Lane A video receive (`recv_video_reassembled` / `VideoReceiver::recv_video`): reads `conn.read_datagram().await` inside `tokio::select!` with `flush_expired` timer and shutdown signal, feeds into `VideoReassembler`, and whenever `VideoReassembler` requests a keyframe (`Some(last_id)`), spawns/sends `encode_control_keyframe_request(last_id, now_us)` on Lane B immediately!
         - Background Lane B heartbeat task: ticks every `100 ms`; sends `Heartbeat` every `500 ms` (`seq = watchdog.next_outbound_seq()`); checks `watchdog.is_timed_out(now)` — on `>= 2 s` silence, invokes `disconnect(DisconnectReason::HEARTBEAT_TIMEOUT)` immediately!
         - Helper `recv_control_or_input()` (or dedicated `recv_lane_b()` loop updating `watchdog.record_peer(seq, now)` automatically on `Heartbeat` — triggering `disconnect(DisconnectReason::AUTH_FAILED)` on `ReplayDetected`! — forwarding `KeyframeRequest` and `Input` to bounded `tokio::sync::mpsc` channels so `QuicSession` callers never miss heartbeats even if their app task pauses briefly!). **Crucial architectural win:** having a single internal Lane B reader task pump `Heartbeat` directly to `watchdog` + `Input` to an input channel + `KeyframeRequest` to a control channel guarantees heartbeats stay accurate even under video stalls!
         - `teardown_with_reason(reason)`: idempotent (`AtomicBool`), signals shutdown watch channel, sends best-effort `DisconnectNotice(reason)` on Lane B (bounded timeout `250 ms` so dead sockets never delay teardown past `3 s`!), finishes send stream, calls `conn.close(VarInt::from_u32(reason.0 as u32), b"disconnect")`, calls `secrets.lock().unwrap_or_else(|e| e.into_inner()).wipe()` (`zeroize`! poison-safe so teardown still wipes after any panic!), marks closed atomically!
         - **Note for `QuicSession` callers:** expose `recv_input(&self) -> Option<Vec<u8>>`, `recv_control_event(&self) -> Option<Vec<u8>>`, `recv_video_datagram(&self) -> Result<Option<Vec<u8>>, TransportError>`, `max_datagram_payload(&self) -> Result<usize, TransportError>`, `ephemeral_secrets_wiped(&self) -> bool`, `peer_fingerprint(&self) -> [u8; 8]`, `stats(&self) -> QuicSessionStats`, `send_video_frame(meta, payload)`.
         - Implement `InputSender`, `ControlChannel`, `TransportSession` (`security_mode() -> TransportSecurityMode::Tls13Pinned`), and `VideoReceiver`!
         - Note on `VideoReceiver`: `VideoReceiver::recv_video(&mut self)` takes `&mut self` while `TransportSession` methods live on `&self` (`Arc<QuicSession>`). Implement `VideoReceiver` on a thin `QuicVideoReceiver` handle returned by `session.video_receiver()` (or `Arc<QuicSession>` via `take_video_receiver()`) so callers can concurrently run `Arc<QuicSession>` senders AND `VideoReceiver` without mutex deadlock!
         - Expose `#[cfg(any(test, feature = "test-utils"))]` or clean `pub fn send_raw_control_for_test`? Avoid test-only leaks in prod API if possible — tests can use `session.send_control(encode_control_heartbeat(...))` directly via `ControlChannel::send_control` to test replay rejection cleanly!
    4. Export `pub mod datagram;`, `pub mod heartbeat;`, `pub mod quic;` (plus key re-exports) in `desktop-app/crates/modorid-transport/src/lib.rs`.
    5. Run `cargo test -p modorid-transport --lib` and `cargo clippy -p modorid-transport --all-targets -- -D warnings`.

    AVOID: Sharing a single `Mutex` across read and write streams, letting dead-socket `DisconnectNotice` flush block longer than 250 ms, forgetting to wipe `EphemeralSessionSecrets` on `Drop`, or leaving `quic` `max_idle_timeout` shorter than `HEARTBEAT_TIMEOUT`.
    USE: Internal Lane B pump task, `250 ms` bounded best-effort disconnect send, `6 s` QUIC idle timeout vs `2 s` heartbeat timeout, and explicit `zeroize` wipe on teardown & drop.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-transport
    cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-transport --all-targets -- -D warnings
  </verify>
  <done>`modorid-transport` compiles cleanly with zero Clippy warnings, all unit tests (`crypto`, `vault`, `datagram`, `heartbeat`, `tcp`, `adb`) and Phase 1 TCP loopback tests pass.</done>
</task>

## Must-Haves
- [ ] Lane A datagrams drop the 5-byte stream header, fragment within `max_datagram_size()`, drop stale/incomplete frames, and trigger rate-limited `KeyframeRequest` on loss.
- [ ] Lane B reuses the exact 5-byte envelope, enforces `500 ms` heartbeat / `2 s` timeout / monotonic anti-replay, and pumps heartbeats independently of video.
- [ ] `QuicServer` & `QuicSession` enforce mutual pinned Ed25519 TLS 1.3 (`ALPN = modorid/1`), post-TLS `Handshake` validation, X25519 DH + HKDF secrets, zero plaintext fallback, and `zeroize` wipe on teardown/drop.
- [ ] `cargo test -p modorid-transport` and `cargo clippy -p modorid-transport --all-targets -- -D warnings` pass.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Zero Phase 1 regressions
