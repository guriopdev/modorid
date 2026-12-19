#!/usr/bin/env python3
"""Repeatable Level 0 verification harness for Modorid FlatBuffers schemas.

Invokes the real `flatc` binary (stdlib-only, zero pip dependencies, zero repo temp files) to:
1. Compile video.fbs, input.fbs, and control.fbs individually (--schema --binary, --jsonschema)
   and together (--rust) with zero warnings.
2. Serialize worst-case InputPacket fixtures for all 5 InputEventType variants via
   `flatc --binary --strict-json` (unprefixed and --size-prefixed), assert every wire payload
   is strictly < 64 bytes (NFR-01), and verify decode round-trip integrity.
3. Verify serialize + decode round-trip integrity for VideoFrame, Handshake, and Heartbeat.
4. Parse all generated JSON Schemas, confirm all 9 required definitions are present and
   non-empty, and assert zero raw PII/password/credential/static-MAC fields (CON-01, CON-02).
"""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SPEC_DIR = Path(__file__).resolve().parent
SCHEMA_FILES = ["video.fbs", "input.fbs", "control.fbs"]
INPUT_EVENT_TYPES = ["TOUCH_DOWN", "TOUCH_MOVE", "TOUCH_UP", "SCROLL", "KEY"]
ALL_INPUT_MODIFIERS = ["SHIFT", "CTRL", "ALT", "META", "CAPS_LOCK"]
MAX_INPUT_WIRE_BYTES = 64

REQUIRED_DEFINITIONS = [
    "VideoFrame",
    "InputEvent",
    "InputPacket",
    "DeviceCapabilities",
    "Handshake",
    "Heartbeat",
    "KeyframeRequest",
    "DisconnectNotice",
    "ControlMessage",
]

FORBIDDEN_SINGLE_TOKENS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "pin",
        "passcode",
        "secret",
        "email",
        "mail",
        "username",
        "mac",
        "bssid",
        "ssid",
        "imei",
        "imsi",
        "phone",
        "token",
        "oauth",
        "credential",
        "privkey",
        "name",
    }
)

FORBIDDEN_TOKEN_PAIRS = frozenset(
    {
        ("private", "key"),
        ("user", "name"),
        ("display", "name"),
        ("device", "name"),
        ("full", "name"),
        ("mac", "address"),
        ("mac", "addr"),
    }
)


def fail(message: str) -> None:
    print(f"FAIL: {message}", file=sys.stderr)
    raise SystemExit(1)


def run_flatc(flatc: str, args: list[str], cwd: Path) -> str:
    """Run flatc and fail on non-zero exit code or any warning output."""
    proc = subprocess.run(
        [flatc, *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    combined = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0:
        fail(
            f"flatc exited {proc.returncode} for args {args!r}\n"
            f"Output:\n{combined.strip()}"
        )
    if "warning" in combined.lower():
        fail(f"flatc emitted warning for args {args!r}\nOutput:\n{combined.strip()}")
    return combined


def tokenize_identifier(identifier: str) -> list[str]:
    """Split snake_case, kebab-case, and camelCase/PascalCase identifiers into lowercase tokens."""
    step1 = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", identifier)
    step2 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", step1)
    return [tok.lower() for tok in re.split(r"[^A-Za-z0-9]+", step2) if tok]


def find_forbidden_reason(identifier: str) -> str | None:
    """Return reason string if identifier matches a forbidden PII/credential token or pair."""
    tokens = tokenize_identifier(identifier)
    token_set = set(tokens)
    for tok in tokens:
        if tok in FORBIDDEN_SINGLE_TOKENS:
            return f"forbidden token '{tok}'"
    for pair in FORBIDDEN_TOKEN_PAIRS:
        if all(part in token_set for part in pair):
            return f"forbidden token pair {pair}"
    return None


def self_check_pii_detector() -> None:
    """Verify the PII/credential identifier detector flags known-bad and allows known-good."""
    must_flag = [
        "google_password",
        "userEmail",
        "device_mac",
        "pinCode",
        "private_key",
        "oauthToken",
    ]
    must_allow = [
        "ephemeral_public_key",
        "key_id_fingerprint",
        "rotating_ble_hash",
    ]
    for name in must_flag:
        if find_forbidden_reason(name) is None:
            fail(f"PII detector self-check failed to flag '{name}'")
    for name in must_allow:
        reason = find_forbidden_reason(name)
        if reason is not None:
            fail(f"PII detector self-check falsely flagged '{name}': {reason}")
    print("OK: PII detector self-check passed (6 flagged, 3 allowed)")


def normalize_flags(value: Any) -> set[str]:
    """Normalize FlatBuffers bit_flags JSON representation into a set of flag names."""
    if isinstance(value, str):
        return {part for part in value.split() if part}
    if isinstance(value, list) and all(isinstance(x, str) for x in value):
        return set(value)
    fail(f"Unexpected bit_flags value format: {value!r}")
    return set()


def verify_compilation(flatc: str, schema_dir: Path, rust_dir: Path) -> list[Path]:
    """Compile schemas individually (--schema --binary, --jsonschema) and together (--rust)."""
    schema_paths = [SPEC_DIR / name for name in SCHEMA_FILES]
    for path in schema_paths:
        if not path.is_file():
            fail(f"Missing schema file: {path}")

    json_schema_paths: list[Path] = []
    for path in schema_paths:
        run_flatc(flatc, ["--schema", "--binary", "-o", str(schema_dir), str(path)], SPEC_DIR)
        bfbs_path = schema_dir / f"{path.stem}.bfbs"
        if not bfbs_path.is_file() or bfbs_path.stat().st_size == 0:
            fail(f"Expected non-empty binary schema output: {bfbs_path}")

        run_flatc(flatc, ["--jsonschema", "-o", str(schema_dir), str(path)], SPEC_DIR)
        js_path = schema_dir / f"{path.stem}.schema.json"
        if not js_path.is_file() or js_path.stat().st_size == 0:
            fail(f"Expected non-empty JSON schema output: {js_path}")
        json_schema_paths.append(js_path)

    run_flatc(
        flatc,
        ["--rust", "-o", str(rust_dir), *[str(p) for p in schema_paths]],
        SPEC_DIR,
    )
    print("OK: compiled all 3 schemas individually (--schema --binary, --jsonschema) and together (--rust) with zero warnings")
    return json_schema_paths


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def read_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        fail(f"Expected JSON object in {path}, got {type(data).__name__}")
    return data


def round_trip_check(
    flatc: str,
    schema_path: Path,
    name: str,
    payload: dict[str, Any],
    dirs: dict[str, Path],
    size_prefixed: bool = False,
) -> tuple[int, dict[str, Any]]:
    """Serialize payload with flatc --binary, measure bytes, decode with flatc --json."""
    fixture_path = dirs["fixtures"] / f"{name}.json"
    if not fixture_path.exists():
        write_json(fixture_path, payload)

    enc_dir = dirs["encode_prefixed"] if size_prefixed else dirs["encode"]
    dec_dir = dirs["decode_prefixed"] if size_prefixed else dirs["decode"]

    enc_args = ["--binary", "--strict-json"]
    dec_args = ["--json", "--strict-json", "--defaults-json"]
    if size_prefixed:
        enc_args.append("--size-prefixed")
        dec_args.append("--size-prefixed")

    run_flatc(
        flatc,
        [*enc_args, "-o", str(enc_dir), str(schema_path), str(fixture_path)],
        SPEC_DIR,
    )
    bin_path = enc_dir / f"{name}.bin"
    if not bin_path.is_file():
        fail(f"Expected serialized binary output: {bin_path}")
    wire_size = os.path.getsize(bin_path)

    run_flatc(
        flatc,
        [*dec_args, "-o", str(dec_dir), str(schema_path), "--", str(bin_path)],
        SPEC_DIR,
    )
    decoded_path = dec_dir / f"{name}.json"
    if not decoded_path.is_file():
        fail(f"Expected decoded JSON output: {decoded_path}")
    decoded = read_json(decoded_path)
    return wire_size, decoded


def assert_input_event_match(label: str, expected: dict[str, Any], decoded: dict[str, Any]) -> None:
    if "event" not in decoded or not isinstance(decoded["event"], dict):
        fail(f"{label}: decoded InputPacket missing 'event' object: {decoded!r}")
    ev = decoded["event"]
    for field in ("type", "pointer_id", "keycode", "timestamp_us"):
        if ev.get(field) != expected[field]:
            fail(f"{label}: field '{field}' mismatch: expected {expected[field]!r}, got {ev.get(field)!r}")
    expected_mods = normalize_flags(expected["modifiers"])
    actual_mods = normalize_flags(ev.get("modifiers"))
    if actual_mods != expected_mods:
        fail(f"{label}: field 'modifiers' mismatch: expected {sorted(expected_mods)}, got {sorted(actual_mods)}")
    for coord in ("x", "y"):
        exp_val = float(expected[coord])
        act_val = ev.get(coord)
        if not isinstance(act_val, (int, float)) or not math.isclose(
            float(act_val), exp_val, rel_tol=1e-5, abs_tol=1e-6
        ):
            fail(f"{label}: field '{coord}' mismatch: expected {exp_val!r}, got {act_val!r}")


def verify_input_sizes_and_round_trips(flatc: str, dirs: dict[str, Path]) -> None:
    input_schema = SPEC_DIR / "input.fbs"
    print("InputPacket wire sizes (worst-case populated fields, flatc --binary):")
    for ev_type in INPUT_EVENT_TYPES:
        event = {
            "type": ev_type,
            "pointer_id": 9,
            "modifiers": " ".join(ALL_INPUT_MODIFIERS),
            "x": 0.999999,
            "y": 0.999999,
            "keycode": 4294967295,
            "timestamp_us": 18446744073709551615,
        }
        packet = {"event": event}
        stem = f"input_{ev_type.lower()}"

        unprefixed_size, unprefixed_dec = round_trip_check(
            flatc, input_schema, stem, packet, dirs, size_prefixed=False
        )
        prefixed_size, prefixed_dec = round_trip_check(
            flatc, input_schema, stem, packet, dirs, size_prefixed=True
        )

        if not (0 < unprefixed_size < MAX_INPUT_WIRE_BYTES):
            fail(f"{ev_type}: unprefixed size {unprefixed_size} B is not strictly in (0, {MAX_INPUT_WIRE_BYTES})")
        if not (0 < prefixed_size < MAX_INPUT_WIRE_BYTES):
            fail(f"{ev_type}: size-prefixed size {prefixed_size} B is not strictly in (0, {MAX_INPUT_WIRE_BYTES})")
        if prefixed_size < unprefixed_size:
            fail(f"{ev_type}: size-prefixed size {prefixed_size} B < unprefixed size {unprefixed_size} B")

        assert_input_event_match(f"{ev_type} (unprefixed)", event, unprefixed_dec)
        assert_input_event_match(f"{ev_type} (size-prefixed)", event, prefixed_dec)
        print(f"  {ev_type:10s}: unprefixed={unprefixed_size} B, size_prefixed={prefixed_size} B (< {MAX_INPUT_WIRE_BYTES} B)")

    print("OK: all 5 InputEventType variants passed < 64 B wire size and round-trip assertions")


def verify_other_round_trips(flatc: str, dirs: dict[str, Path]) -> None:
    # VideoFrame round-trip
    video_payload = {
        "frame_id": 42,
        "timestamp_us": 123456789,
        "is_keyframe": True,
        "codec_id": "H264",
        "flags": "CONFIG",
        "width": 1920,
        "height": 1080,
        "fragment_index": 0,
        "fragment_count": 1,
        "payload": list(range(16)),
    }
    vf_size, vf_dec = round_trip_check(
        flatc, SPEC_DIR / "video.fbs", "video_frame", video_payload, dirs
    )
    for key in ("frame_id", "timestamp_us", "is_keyframe", "codec_id", "width", "height", "fragment_index", "fragment_count", "payload"):
        if vf_dec.get(key) != video_payload[key]:
            fail(f"VideoFrame field '{key}' mismatch: expected {video_payload[key]!r}, got {vf_dec.get(key)!r}")
    if normalize_flags(vf_dec.get("flags")) != {"CONFIG"}:
        fail(f"VideoFrame field 'flags' mismatch: got {vf_dec.get('flags')!r}")
    print(f"OK: VideoFrame round-trip verified (size={vf_size} B)")

    # ControlMessage(Handshake) round-trip
    handshake_inner = {
        "protocol_version": 1,
        "rotating_ble_hash": [i for i in range(16)],
        "ephemeral_public_key": [(i * 3) % 256 for i in range(32)],
        "key_id_fingerprint": [(i * 7) % 256 for i in range(32)],
        "capabilities": {
            "max_width": 2560,
            "max_height": 1440,
            "max_fps": 60,
            "capabilities": "H264 HEVC DARK_SCREEN BIOMETRIC_REQUIRED",
        },
        "nonce": [255 - i for i in range(16)],
    }
    handshake_msg = {
        "payload_type": "Handshake",
        "payload": handshake_inner,
    }
    hs_size, hs_dec = round_trip_check(
        flatc, SPEC_DIR / "control.fbs", "control_handshake", handshake_msg, dirs
    )
    if hs_dec.get("payload_type") != "Handshake":
        fail(f"Handshake payload_type mismatch: got {hs_dec.get('payload_type')!r}")
    hs_body = hs_dec.get("payload", {})
    for key in ("protocol_version", "rotating_ble_hash", "ephemeral_public_key", "key_id_fingerprint", "nonce"):
        if hs_body.get(key) != handshake_inner[key]:
            fail(f"Handshake field '{key}' mismatch: expected {handshake_inner[key]!r}, got {hs_body.get(key)!r}")
    hs_caps = hs_body.get("capabilities", {})
    exp_caps = handshake_inner["capabilities"]
    for key in ("max_width", "max_height", "max_fps"):
        if hs_caps.get(key) != exp_caps[key]:
            fail(f"Handshake capabilities.{key} mismatch: expected {exp_caps[key]!r}, got {hs_caps.get(key)!r}")
    if normalize_flags(hs_caps.get("capabilities")) != normalize_flags(exp_caps["capabilities"]):
        fail(f"Handshake capabilities.capabilities mismatch: got {hs_caps.get('capabilities')!r}")
    print(f"OK: ControlMessage(Handshake) round-trip verified (size={hs_size} B)")

    # ControlMessage(Heartbeat) round-trip
    heartbeat_inner = {
        "sequence": 99,
        "timestamp_us": 987654321,
        "battery_percent": 87,
        "is_charging": True,
        "screen_state": "DARK_MIRROR",
    }
    heartbeat_msg = {
        "payload_type": "Heartbeat",
        "payload": heartbeat_inner,
    }
    hb_size, hb_dec = round_trip_check(
        flatc, SPEC_DIR / "control.fbs", "control_heartbeat", heartbeat_msg, dirs
    )
    if hb_dec.get("payload_type") != "Heartbeat":
        fail(f"Heartbeat payload_type mismatch: got {hb_dec.get('payload_type')!r}")
    hb_body = hb_dec.get("payload", {})
    for key, val in heartbeat_inner.items():
        if hb_body.get(key) != val:
            fail(f"Heartbeat field '{key}' mismatch: expected {val!r}, got {hb_body.get(key)!r}")
    print(f"OK: ControlMessage(Heartbeat) round-trip verified (size={hb_size} B)")


def extract_definitions(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    defs = doc.get("definitions") or doc.get("$defs") or {}
    if not isinstance(defs, dict):
        fail(f"Unexpected JSON schema definitions type: {type(defs).__name__}")
    return defs


def matches_definition_name(def_key: str, target: str) -> bool:
    return (
        def_key == target
        or def_key.endswith(f"_{target}")
        or def_key.endswith(f".{target}")
    )


def definition_is_non_empty(def_obj: dict[str, Any]) -> bool:
    props = def_obj.get("properties")
    if isinstance(props, dict) and len(props) > 0:
        return True
    for union_key in ("oneOf", "anyOf"):
        branch = def_obj.get(union_key)
        if isinstance(branch, list) and len(branch) > 0:
            return True
    return False


def audit_schemas_for_pii(json_schema_paths: list[Path]) -> None:
    all_defs: dict[str, dict[str, Any]] = {}
    for js_path in json_schema_paths:
        doc = read_json(js_path)
        defs = extract_definitions(doc)
        if not defs:
            fail(f"No definitions found in {js_path.name}")
        for def_key, def_obj in defs.items():
            if not isinstance(def_obj, dict):
                fail(f"Definition '{def_key}' in {js_path.name} is not an object")
            all_defs[def_key] = def_obj

    found_required: dict[str, str] = {}
    for req in REQUIRED_DEFINITIONS:
        matches = [k for k in all_defs if matches_definition_name(k, req)]
        if len(matches) != 1:
            fail(
                f"Expected exactly 1 schema definition for '{req}', found {matches} "
                f"(all definitions: {sorted(all_defs.keys())})"
            )
        def_key = matches[0]
        if not definition_is_non_empty(all_defs[def_key]):
            fail(f"Schema definition '{def_key}' has empty properties/oneOf/anyOf")
        found_required[req] = def_key

    inspected_fields = 0
    violations: list[str] = []
    for def_key, def_obj in sorted(all_defs.items()):
        props = def_obj.get("properties")
        if isinstance(props, dict):
            for prop_name in sorted(props.keys()):
                inspected_fields += 1
                reason = find_forbidden_reason(prop_name)
                if reason is not None:
                    violations.append(f"{def_key}.{prop_name} ({reason})")

    if violations:
        fail("PII/credential fields detected in schemas:\n  - " + "\n  - ".join(violations))

    print(
        f"OK: parsed all {len(REQUIRED_DEFINITIONS)} required definitions "
        f"({len(all_defs)} total definitions, {inspected_fields} fields inspected); zero PII/credential fields"
    )


def main() -> int:
    flatc = shutil.which("flatc")
    if flatc is None:
        fail(
            "flatc not found on PATH. Install Google FlatBuffers (e.g. "
            "`winget install --exact --id Google.FlatBuffers`) and refresh PATH."
        )

    ver_out = run_flatc(flatc, ["--version"], SPEC_DIR).strip()
    print(f"Using {ver_out} at {flatc}")

    self_check_pii_detector()

    with tempfile.TemporaryDirectory(prefix="modorid-verify-") as tmp_root:
        root = Path(tmp_root)
        dirs = {
            "fixtures": root / "fixtures",
            "encode": root / "encode",
            "encode_prefixed": root / "encode_prefixed",
            "decode": root / "decode",
            "decode_prefixed": root / "decode_prefixed",
            "schema": root / "schema",
            "rust": root / "rust",
        }
        for directory in dirs.values():
            directory.mkdir(parents=True, exist_ok=True)

        json_schema_paths = verify_compilation(flatc, dirs["schema"], dirs["rust"])
        verify_input_sizes_and_round_trips(flatc, dirs)
        verify_other_round_trips(flatc, dirs)
        audit_schemas_for_pii(json_schema_paths)

    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
