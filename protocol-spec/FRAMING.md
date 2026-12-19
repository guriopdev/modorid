# Modorid Stream Frame Envelope (`FRAMING.md`)

> **Status:** Locked for Level 1+ (Rust `desktop-app/crates/modorid-protocol` and Java `mirror-helper/`).
> **Schemas:** Unmodified Phase 0 definitions in [video.fbs](video.fbs), [input.fbs](input.fbs), and [control.fbs](control.fbs).
> **Protocol Version:** `PROTOCOL_VERSION = 1` (carried in `Handshake.protocol_version`).

---

## 1. Wire Envelope Layout

Every message carried over a byte stream (Level 1 TCP over USB `adb forward` / dev LAN, and Level 2 Lane B reliable QUIC stream) uses a fixed **5-byte header** followed immediately by an **unprefixed** FlatBuffers root table buffer:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  channel_id   |             payload_len (MSB..                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| ..LSB, 4B BE) |        FlatBuffers payload (payload_len B) ...|
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field | Byte Offset | Size | Type / Byte Order | Description |
|-------|-------------|------|-------------------|-------------|
| `channel_id` | `0` | 1 byte | `u8` (unsigned) | Multiplexed lane selector (`0x01`, `0x02`, or `0x03`). |
| `payload_len` | `1..5` | 4 bytes | `u32` **big-endian** (network byte order) | Exact byte length of the following unprefixed FlatBuffers buffer. |
| `payload` | `5..5+payload_len` | `payload_len` bytes | Unprefixed FlatBuffers root table | Serialized WITHOUT FlatBuffers `--size-prefix`. |

**Cross-language integer note:**
- **Rust:** Encode with `payload_len.to_be_bytes()`; decode with `u32::from_be_bytes(...)`.
- **Java:** Java `int` is signed; read 4 big-endian bytes as `int len` (e.g., `ByteBuffer.order(ByteOrder.BIG_ENDIAN).getInt()` or `DataInputStream.readInt()`), and immediately reject `len <= 0 || len > maxForChannel` (which also rejects unsigned values `>= 0x8000_0000`).

---

## 2. Channel Assignments & Hard Payload Limits

Receivers **MUST** validate `channel_id`, `payload_len > 0`, and `payload_len <= max_payload_len` **before allocating** the payload receive buffer (`T-06`).

| `channel_id` | Name | FlatBuffers Root Table | `file_identifier` (payload bytes `4..8`) | Max Payload (`bytes`) | Notes |
|--------------|------|------------------------|------------------------------------------|-----------------------|-------|
| `0x01` | `VIDEO` | `Modorid.Protocol.VideoFrame` | `"MVID"` (`4D 56 49 44`) | `4_194_304` (4 MiB) | Raw H.264/HEVC NAL units or codec config (`CONFIG` flag). |
| `0x02` | `INPUT` | `Modorid.Protocol.InputPacket` | `"MINP"` (`4D 49 4E 50`) | `63` (strictly `< 64` B) | Fixed 24-byte `InputEvent` struct; standard serialized size is 48 bytes (`NFR-01`, `T-06`). |
| `0x03` | `CONTROL` | `Modorid.Protocol.ControlMessage` | `"MCTL"` (`4D 43 54 4C`) | `4_096` (4 KiB) | Tagged union: `Handshake`, `Heartbeat`, `KeyframeRequest`, `DisconnectNotice`. |

All other `channel_id` values (`0x00`, `0x04..=0xFF`) are reserved and **MUST** be rejected.

---

## 3. Mandatory Receiver Validation Rules (Fail-Closed)

Before accessing any FlatBuffers field, every receiver (Rust and Java) MUST verify and reject:

1. **Truncated header:** Fewer than 5 header bytes available on the stream (clean EOF before byte 0 may signal orderly close; mid-header EOF is an error).
2. **Unknown `channel_id`:** Any value outside `{0x01, 0x02, 0x03}`.
3. **Zero-length payload:** `payload_len == 0`.
4. **Oversized payload:** `payload_len > max_payload_len` for the decoded channel (`VIDEO > 4_194_304`, `INPUT >= 64`, `CONTROL > 4_096`), checked **prior to allocation**.
5. **Truncated payload:** Stream yields fewer than `payload_len` bytes before EOF.
6. **Missing or mismatched `file_identifier`:** Payload length `< 8` bytes, or payload bytes `4..8` do not exactly match `"MVID"` (`VIDEO`), `"MINP"` (`INPUT`), or `"MCTL"` (`CONTROL`).
7. **FlatBuffers structural verification failure:** Out-of-bounds offsets, invalid vtable, missing `(required)` fields (`VideoFrame.payload`, `InputPacket.event`, `ControlMessage.payload`), or `ControlPayload::NONE` discriminant.
8. **Size-prefixed payloads:** Buffers carrying an extra 4-byte FlatBuffers length prefix fail identifier verification and MUST be rejected.

**Logging constraint (`T-08`):** Error messages and diagnostic logs MUST NOT include raw payload bytes, keycodes, keystrokes, or touch coordinates. Only channel ID, byte length, and error kind may be logged.

---

## 4. Phase 2 QUIC Split-Lane Continuity

When Level 2 transitions from the Level 1 stream carrier to `quinn` + `rustls` (TLS 1.3):

- **Lane A (`VIDEO`, unreliable QUIC datagrams):** Drops the 5-byte stream header; each datagram directly carries an unprefixed `VideoFrame` (`file_identifier "MVID"`). MTU splitting uses `VideoFrame.fragment_index` and `VideoFrame.fragment_count`.
- **Lane B (`INPUT` + `CONTROL`, reliable QUIC stream):** Reuses this exact 5-byte `[1B channel_id][4B BE payload_len][payload]` framing unchanged for `0x02` (`INPUT`) and `0x03` (`CONTROL`).

---

## 5. Level 1 Carrier Security Note (`CON-04`)

- Level 1 defaults strictly to loopback binding (`127.0.0.1`) over USB `adb forward` so raw frames and input never traverse an untrusted network.
- Binding to a non-loopback LAN interface is **disallowed by default** in Level 1 and requires an explicit `--insecure-lan-dev-only` developer flag solely for local latency benchmarking until Level 2 replaces the carrier with encrypted, pinned-key `quinn` + `rustls` TLS 1.3 (zero plaintext fallback on LAN or Wi-Fi Direct).
