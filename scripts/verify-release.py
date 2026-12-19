#!/usr/bin/env python3
"""Cross-platform, stdlib-only release verification CLI for Modorid (Level 5).

Subcommands:
  generate-checksums  Emit deterministic SHA-256 manifest (GNU sha256sum format).
  verify-checksums    Verify files against SHA-256 manifest with constant-time compare.
  scan-secrets        Audit Git-tracked/non-ignored files (and optional history) for
                      forbidden filenames and high-confidence secret patterns (redacted).
  lint-workflow       Validate GitHub Actions workflow YAML syntax and supply-chain
                      security policies (least-privilege, SHA pinning, injection checks).

All operations are read-only with respect to Git state and never write temporary
artifacts inside the repository.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

CHUNK_SIZE = 65_536
BINARY_SNIFF_BYTES = 8_192
DEFAULT_MANIFEST_NAME = "SHA256SUMS.txt"

MANIFEST_LINE_RE = re.compile(r"^([0-9a-f]{64})  (.+)$")
WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")

FORBIDDEN_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".jks",
        ".keystore",
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".apk",
        ".aab",
    }
)

FORBIDDEN_BASENAMES: frozenset[str] = frozenset(
    {
        ".env",
        "local.properties",
        "google-services.json",
    }
)

ALLOWED_ENV_EXAMPLES: frozenset[str] = frozenset(
    {
        ".env.example",
        ".env.sample",
    }
)

SIGNING_SECRET_KEYS = (
    "ANDROID_KEYSTORE_PASSWORD",
    "KEYSTORE_PASSWORD",
    "ANDROID_KEY_PASSWORD",
    "KEY_PASSWORD",
    "TAURI_SIGNING_PRIVATE_KEY",
    "TAURI_SIGNING_PRIVATE_KEY_PASSWORD",
    "WINDOWS_CERTIFICATE_PASSWORD",
    "APPLE_PASSWORD",
)

HARDCODED_SECRET_RE = re.compile(
    # Do not treat shell parameter expansions such as ${SECRET:-} as assignments.
    r"(?<![${\w])\b(?P<key>"
    + "|".join(SIGNING_SECRET_KEYS)
    + r")\b\s*[:=]\s*(?P<val>\$\{\{[^}]*\}\}|\$\{[^}]*\}|\"[^\"]*\"|'[^']*'|[^\s#,;)}\"']+)"
)

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pem_private_key", re.compile(r"BEGIN [A-Z0-9 ]*PRIVATE KEY")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"),
    ),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("google_oauth_token", re.compile(r"\bya29\.[0-9A-Za-z\-_]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("stripe_live_key", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b")),
)

GHA_SECRET_EXPR_RE = re.compile(r"^\$\{\{\s*secrets\.[A-Za-z0-9_.-]+\s*\}\}$")
SHELL_BRACED_VAR_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_.:-]*\}$")
PWSH_ENV_RE = re.compile(r"^\$env:[A-Za-z_][A-Za-z0-9_]*$", re.IGNORECASE)
PLACEHOLDER_ANGLE_RE = re.compile(r"^<[^<>]+>$")
MASKED_STARS_RE = re.compile(r"^\*{3,}$")

AUDITED_SYNTHETIC_TEST_FILES: frozenset[str] = frozenset(
    {
        "desktop-app/crates/modorid-logging/tests/log_sanitization.rs",
        "android-app/src/test/java/dev/modorid/app/SecurityUxTest.java",
    }
)

SYNTHETIC_MARKERS: tuple[str, ...] = (
    "FAKE",
    "SYNTH",
    "FakeEd25519KeyBody",
    "SUPER_SECRET",
    "TEST_TOKEN",
    "EXAMPLE",
    "PLACEHOLDER",
    "redaction",
    "SECRETKEYDATA",
    "TRAILING_SECRET_MATERIAL",
    "TRUNCATED_SECRET_BODY",
)

FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SEMVER_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")
DOCKER_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
BLOCK_SCALAR_HEADER_RE = re.compile(r"^[|>][+-]?[1-9]?$|^[|>][1-9]?[+-]?$")
GHA_UNTRUSTED_EVENT_RE = re.compile(r"\$\{\{\s*github\.event\.", re.IGNORECASE)
ECHO_SECRETS_RE = re.compile(r"\becho\b.*secrets\.", re.IGNORECASE)
VERSION_COMMENT_RE = re.compile(r"#\s*v?[0-9]+(?:\.[0-9]+)*")
FORBIDDEN_MUTABLE_REFS: frozenset[str] = frozenset({"main", "master", "head", "latest"})
FORBIDDEN_PERMISSIONS_SCALARS: frozenset[str] = frozenset({"write-all", "read-all"})
REQUIRED_TOP_LEVEL_KEYS: tuple[str, ...] = ("name", "on", "permissions", "jobs")
RAW_USES_LINE_RE = re.compile(r"^\s*(?:-\s+)?uses\s*:\s*(.+)$")


@dataclass(frozen=True)
class Finding:
    severity: str  # "ERROR" | "WARN" | "NOTE"
    rule_id: str
    location: str
    preview: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "severity": self.severity,
            "rule_id": self.rule_id,
            "location": self.location,
            "preview": self.preview,
            "message": self.message,
        }


def redact_secret(value: str) -> str:
    """Redact a matched secret value, keeping at most a 4-char prefix and length."""
    if len(value) <= 4:
        return f"****...{len(value)}chars"
    return f"{value[:4]}...{len(value)}chars"


def sha256_file(path: Path) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of a file using streaming reads."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest().lower()


def _is_within(child: Path, root: Path) -> bool:
    try:
        child.relative_to(root)
        return True
    except ValueError:
        return False


def _iter_safe_files(
    target_dir: Path,
    exclude_abs: set[Path],
    exclude_names: set[str],
) -> list[tuple[str, Path]]:
    """Collect regular files inside target_dir, skipping symlinks that escape target_dir."""
    entries: list[tuple[str, Path]] = []
    root_resolved = target_dir.resolve()

    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dirnames.sort()
        filenames.sort()
        current_dir = Path(dirpath)

        # Skip symlinked directories to prevent cycles or escaping target_dir.
        dirnames[:] = [d for d in dirnames if not (current_dir / d).is_symlink()]

        for filename in filenames:
            if filename in exclude_names:
                continue
            file_path = current_dir / filename
            try:
                if file_path.is_symlink():
                    resolved = file_path.resolve(strict=True)
                    if not _is_within(resolved, root_resolved) or not resolved.is_file():
                        continue
                else:
                    resolved = file_path.resolve(strict=True)
                    if not _is_within(resolved, root_resolved) or not resolved.is_file():
                        continue
            except OSError:
                continue

            if resolved in exclude_abs:
                continue

            rel_posix = file_path.relative_to(root_resolved).as_posix()
            entries.append((rel_posix, resolved))

    entries.sort(key=lambda item: item[0])
    return entries


def generate_checksums(
    target_dir: Path,
    output_path: Path,
    exclude_name: str = DEFAULT_MANIFEST_NAME,
    allow_empty: bool = False,
) -> list[tuple[str, str]]:
    """Generate deterministic GNU sha256sum-compatible manifest atomically."""
    if not target_dir.exists() or not target_dir.is_dir():
        raise ValueError(f"Target directory does not exist or is not a directory: {target_dir}")

    output_abs = output_path.resolve()
    exclude_names = {exclude_name} if exclude_name else set()
    files = _iter_safe_files(target_dir, {output_abs}, exclude_names)

    if not files and not allow_empty:
        raise ValueError(f"No input files found under target directory: {target_dir}")

    records = [(sha256_file(path), rel_posix) for rel_posix, path in files]
    records.sort(key=lambda item: item[1])

    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(output_path.parent),
            prefix=".sha256sums-",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            for digest, rel_posix in records:
                handle.write(f"{digest}  {rel_posix}\n")
        os.replace(tmp_path, output_path)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass

    return records


def _validate_manifest_rel_path(rel_path: str) -> str | None:
    """Return error reason if manifest path is unsafe or non-POSIX, else None."""
    if not rel_path:
        return "empty relative path"
    if "\r" in rel_path or "\x00" in rel_path:
        return "control character in path"
    if rel_path.startswith("/") or rel_path.startswith("\\"):
        return "absolute path is forbidden"
    if WINDOWS_DRIVE_RE.match(rel_path):
        return "Windows drive-prefixed path is forbidden"
    if "\\" in rel_path:
        return "backslash path separator is forbidden (use POSIX '/')"
    parts = rel_path.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            return f"invalid path segment {part!r}"
    return None


def verify_checksums(
    target_dir: Path,
    manifest_path: Path,
    strict: bool = False,
) -> tuple[int, list[str]]:
    """Verify target_dir contents against manifest_path.

    Returns (verified_count, errors). Empty error list + verified_count > 0 means success.
    """
    errors: list[str] = []
    if not target_dir.exists() or not target_dir.is_dir():
        return 0, [f"Target directory does not exist or is not a directory: {target_dir}"]
    if not manifest_path.exists() or not manifest_path.is_file():
        return 0, [f"Manifest file does not exist or is not a file: {manifest_path}"]

    root_resolved = target_dir.resolve()
    manifest_abs = manifest_path.resolve()

    try:
        raw_content = manifest_path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        return 0, [f"Failed to read manifest {manifest_path}: {exc}"]

    # Split keeping \r visible inside lines while stripping trailing line endings.
    parsed_entries: list[tuple[int, str, str]] = []
    seen_paths: set[str] = set()

    for line_no, raw_line in enumerate(raw_content.split("\n"), start=1):
        line = raw_line.rstrip("\r\n")
        if line == "" or line.startswith("#"):
            continue
        match = MANIFEST_LINE_RE.match(line)
        if not match:
            errors.append(f"manifest:{line_no}: malformed line (expected '<64-hex>  <posix-path>')")
            continue
        expected_hash, rel_path = match.group(1), match.group(2)
        path_err = _validate_manifest_rel_path(rel_path)
        if path_err is not None:
            errors.append(f"manifest:{line_no}: unsafe path {rel_path!r}: {path_err}")
            continue
        if rel_path in seen_paths:
            errors.append(f"manifest:{line_no}: duplicate manifest path {rel_path!r}")
            continue
        seen_paths.add(rel_path)
        parsed_entries.append((line_no, expected_hash, rel_path))

    if not parsed_entries and not errors:
        errors.append(f"Manifest contains zero checksum entries: {manifest_path}")
        return 0, errors

    verified_count = 0
    for line_no, expected_hash, rel_path in parsed_entries:
        candidate = root_resolved.joinpath(*rel_path.split("/"))
        try:
            if candidate.is_symlink():
                resolved = candidate.resolve(strict=True)
                if not _is_within(resolved, root_resolved):
                    errors.append(f"manifest:{line_no}: symlink escapes target_dir: {rel_path}")
                    continue
            else:
                resolved = candidate.resolve(strict=True)
                if not _is_within(resolved, root_resolved):
                    errors.append(f"manifest:{line_no}: path escapes target_dir: {rel_path}")
                    continue
        except FileNotFoundError:
            errors.append(f"missing: {rel_path}")
            continue
        except OSError as exc:
            errors.append(f"unreadable: {rel_path} ({exc})")
            continue

        if not resolved.is_file():
            errors.append(f"missing (not a regular file): {rel_path}")
            continue

        actual_hash = sha256_file(resolved)
        if hmac.compare_digest(actual_hash, expected_hash):
            verified_count += 1
        else:
            errors.append(f"mismatch: {rel_path} (expected {expected_hash}, got {actual_hash})")

    if strict:
        actual_files = _iter_safe_files(
            root_resolved,
            exclude_abs={manifest_abs},
            exclude_names={manifest_path.name},
        )
        for rel_posix, _ in actual_files:
            if rel_posix not in seen_paths:
                errors.append(f"unexpected extra file (--strict): {rel_posix}")

    return verified_count, errors


def is_forbidden_filename(rel_posix: str) -> str | None:
    """Return reason string if rel_posix matches a forbidden secret/artifact filename."""
    basename = os.path.basename(rel_posix.replace("\\", "/")).lower()
    if basename in ALLOWED_ENV_EXAMPLES:
        return None
    if basename in FORBIDDEN_BASENAMES:
        return f"forbidden basename '{basename}'"
    if basename.startswith(".env."):
        return f"forbidden dotenv file '{basename}'"
    suffix = Path(basename).suffix.lower()
    if suffix in FORBIDDEN_EXTENSIONS:
        return f"forbidden extension '{suffix}'"
    return None


def _is_placeholder_secret_value(raw_val: str) -> bool:
    """Return True if a signing secret assignment value is a safe reference/placeholder."""
    val = raw_val.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("\"", "'"):
        val = val[1:-1].strip()
    if val == "":
        return True
    if GHA_SECRET_EXPR_RE.match(val):
        return True
    if PWSH_ENV_RE.match(val):
        return True
    if SHELL_BRACED_VAR_RE.match(val):
        return True
    if PLACEHOLDER_ANGLE_RE.match(val):
        return True
    if MASKED_STARS_RE.match(val):
        return True
    upper = val.upper()
    if "YOUR_" in upper or "EXAMPLE" in upper:
        return True
    return False


def _has_synthetic_marker(rel_posix: str, snippet: str) -> bool:
    """Narrow non-blind exception strictly for explicitly audited synthetic test files."""
    normalized = rel_posix.replace("\\", "/")
    if normalized not in AUDITED_SYNTHETIC_TEST_FILES:
        return False
    return any(marker in snippet for marker in SYNTHETIC_MARKERS)


def _record_secret_hit(
    findings: list[Finding],
    rule_id: str,
    rel_posix: str,
    location: str,
    matched_secret: str,
    snippet: str,
    strict: bool,
    detail: str,
) -> None:
    preview = redact_secret(matched_secret)
    if not strict and _has_synthetic_marker(rel_posix, snippet):
        findings.append(
            Finding(
                severity="NOTE",
                rule_id="synthetic-test-fixture",
                location=location,
                preview=preview,
                message=f"Audited synthetic test fixture ({rule_id}); re-run with --strict to flag",
            )
        )
        return
    findings.append(
        Finding(
            severity="ERROR",
            rule_id=rule_id,
            location=location,
            preview=preview,
            message=detail,
        )
    )


def scan_lines_for_secrets(
    lines: Sequence[str],
    rel_posix: str,
    location_prefix: str | None = None,
    line_numbers: Sequence[int | None] | None = None,
    strict: bool = False,
) -> list[Finding]:
    """Scan text lines for high-confidence secret patterns with redacted reporting."""
    findings: list[Finding] = []
    normalized = rel_posix.replace("\\", "/")
    prefix = location_prefix if location_prefix is not None else normalized
    total = len(lines)

    for idx, line in enumerate(lines):
        line_no = line_numbers[idx] if line_numbers is not None else idx + 1
        loc = f"{prefix}:{line_no}" if line_no is not None else prefix

        for rule_id, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(line):
                snippet = line
                if rule_id == "pem_private_key" and idx + 1 < total:
                    # Synthetic PEM blocks put the marker on the base64 body line after BEGIN.
                    snippet = f"{line}\n{lines[idx + 1]}"
                _record_secret_hit(
                    findings=findings,
                    rule_id=rule_id,
                    rel_posix=normalized,
                    location=loc,
                    matched_secret=match.group(0),
                    snippet=snippet,
                    strict=strict,
                    detail=f"Matched secret pattern '{rule_id}'",
                )

        for match in HARDCODED_SECRET_RE.finditer(line):
            raw_val = match.group("val")
            if _is_placeholder_secret_value(raw_val):
                continue
            key_name = match.group("key")
            unquoted = raw_val
            if len(unquoted) >= 2 and unquoted[0] == unquoted[-1] and unquoted[0] in ("\"", "'"):
                unquoted = unquoted[1:-1]
            _record_secret_hit(
                findings=findings,
                rule_id="hardcoded_signing_secret",
                rel_posix=normalized,
                location=loc,
                matched_secret=unquoted,
                snippet=line,
                strict=strict,
                detail=f"Hardcoded value assigned to '{key_name}'",
            )

    return findings


def _is_binary_file(path: Path) -> bool:
    with path.open("rb") as handle:
        sample = handle.read(BINARY_SNIFF_BYTES)
    return b"\x00" in sample


def scan_paths_for_secrets(
    root: Path,
    rel_paths: Iterable[str],
    strict: bool = False,
) -> tuple[int, list[Finding]]:
    """Audit an explicit list of relative POSIX paths beneath root."""
    findings: list[Finding] = []
    scanned = 0
    seen: set[str] = set()

    for raw_rel in rel_paths:
        rel_posix = raw_rel.replace("\\", "/")
        if not rel_posix or rel_posix in seen:
            continue
        seen.add(rel_posix)

        fn_reason = is_forbidden_filename(rel_posix)
        if fn_reason is not None:
            findings.append(
                Finding(
                    severity="ERROR",
                    rule_id="forbidden_filename",
                    location=rel_posix,
                    preview=os.path.basename(rel_posix),
                    message=f"Tracked/unignored {fn_reason}",
                )
            )

        file_path = root.joinpath(*rel_posix.split("/"))
        if not file_path.is_file() or file_path.is_symlink():
            continue

        try:
            if _is_binary_file(file_path):
                continue
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            findings.append(
                Finding(
                    severity="WARN",
                    rule_id="unreadable_file",
                    location=rel_posix,
                    preview="-",
                    message=f"Could not read file during secret scan: {exc}",
                )
            )
            continue

        scanned += 1
        findings.extend(scan_lines_for_secrets(content.splitlines(), rel_posix, strict=strict))

    return scanned, findings


def _list_repo_files(repo_root: Path) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git ls-files failed (exit {proc.returncode}): {err}")
    raw_entries = proc.stdout.split(b"\x00")
    return sorted({entry.decode("utf-8", errors="replace") for entry in raw_entries if entry})


def _unquote_git_path(path_text: str) -> str:
    if len(path_text) >= 2 and path_text[0] == '"' and path_text[-1] == '"':
        inner = path_text[1:-1]
        try:
            return bytes(inner, "utf-8").decode("unicode_escape")
        except UnicodeDecodeError:
            return inner
    return path_text


def scan_git_history_output(diff_text: str, strict: bool = False) -> list[Finding]:
    """Parse `git log --all -p --no-color --diff-filter=AM -U0 --format=commit:%H` output."""
    findings: list[Finding] = []
    current_commit = "unknown"
    current_path: str | None = None
    added_lines: list[str] = []
    flagged_forbidden: set[tuple[str, str]] = set()

    def flush_block() -> None:
        nonlocal added_lines
        if not added_lines or not current_path or current_path == "/dev/null":
            added_lines = []
            return
        loc = f"{current_commit[:12]}:{current_path}"
        findings.extend(
            scan_lines_for_secrets(
                lines=added_lines,
                rel_posix=current_path,
                location_prefix=loc,
                line_numbers=[None] * len(added_lines),
                strict=strict,
            )
        )
        added_lines = []

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("commit:"):
            flush_block()
            current_commit = raw_line[len("commit:") :].strip()
            current_path = None
            continue
        if raw_line.startswith("diff --git "):
            flush_block()
            current_path = None
            continue
        if raw_line.startswith("+++ "):
            flush_block()
            target = raw_line[4:].strip()
            if target == "/dev/null":
                current_path = None
                continue
            unquoted = _unquote_git_path(target)
            if unquoted.startswith("b/"):
                unquoted = unquoted[2:]
            current_path = unquoted.replace("\\", "/")
            key = (current_commit, current_path)
            if key not in flagged_forbidden:
                fn_reason = is_forbidden_filename(current_path)
                if fn_reason is not None:
                    flagged_forbidden.add(key)
                    findings.append(
                        Finding(
                            severity="ERROR",
                            rule_id="forbidden_filename_history",
                            location=f"{current_commit[:12]}:{current_path}",
                            preview=os.path.basename(current_path),
                            message=f"History contains {fn_reason}",
                        )
                    )
            continue
        if raw_line.startswith("@@ "):
            flush_block()
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++ "):
            added_lines.append(raw_line[1:])

    flush_block()
    return findings


def scan_repo_history(repo_root: Path, strict: bool = False) -> list[Finding]:
    """Run read-only git log across all refs and scan added/modified lines."""
    proc = subprocess.run(
        [
            "git",
            "-C",
            str(repo_root),
            "log",
            "--all",
            "-p",
            "--no-color",
            "--diff-filter=AM",
            "-U0",
            "--format=commit:%H",
        ],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git log failed (exit {proc.returncode}): {err}")
    text = proc.stdout.decode("utf-8", errors="replace")
    return scan_git_history_output(text, strict=strict)


def _format_findings(
    findings: Sequence[Finding],
    as_json: bool,
    extra_meta: dict[str, object] | None = None,
) -> int:
    errors = [f for f in findings if f.severity == "ERROR"]
    warnings = [f for f in findings if f.severity == "WARN"]
    notes = [f for f in findings if f.severity == "NOTE"]

    if as_json:
        payload: dict[str, object] = {
            "ok": len(errors) == 0,
            "error_count": len(errors),
            "warning_count": len(warnings),
            "note_count": len(notes),
            "findings": [f.to_dict() for f in findings],
        }
        if extra_meta:
            payload.update(extra_meta)
        print(json.dumps(payload, indent=2))
    else:
        for item in findings:
            stream = sys.stderr if item.severity == "ERROR" else sys.stdout
            print(
                f"{item.severity} [{item.rule_id}] {item.location} "
                f"({item.preview}): {item.message}",
                file=stream,
            )
        summary = (
            f"Summary: {len(errors)} error(s), {len(warnings)} warning(s), {len(notes)} note(s)"
        )
        if extra_meta and "files_scanned" in extra_meta:
            summary += f", {extra_meta['files_scanned']} file(s) scanned"
        if extra_meta and extra_meta.get("history_scanned"):
            summary += " (history included)"
        print(summary, file=sys.stderr if errors else sys.stdout)

    return 1 if errors else 0


def _strip_yaml_comment(text: str) -> tuple[str, str]:
    """Split a YAML scalar line into (value_without_comment, inline_comment)."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(text):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "#" and (idx == 0 or text[idx - 1].isspace()):
                return text[:idx].rstrip(), text[idx:].strip()
    return text.rstrip(), ""


def _check_balanced_yaml_quotes(value: str) -> bool:
    """Return False if a single/double-quoted YAML scalar is unclosed."""
    stripped = value.strip()
    if not stripped:
        return True
    if stripped[0] == '"':
        escaped = False
        closed_at = -1
        for idx in range(1, len(stripped)):
            ch = stripped[idx]
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                closed_at = idx
                break
        if closed_at == -1:
            return False
        trailing = stripped[closed_at + 1 :].strip()
        return trailing == ""
    if stripped[0] == "'":
        idx = 1
        while idx < len(stripped):
            if stripped[idx] == "'":
                if idx + 1 < len(stripped) and stripped[idx + 1] == "'":
                    idx += 2
                    continue
                trailing = stripped[idx + 1 :].strip()
                return trailing == ""
            idx += 1
        return False
    return True


def _unquote_yaml_scalar(raw: str) -> Any:
    val = raw.strip()
    if val == "" or val in ("null", "Null", "NULL", "~"):
        return None
    if val == "{}":
        return {}
    if val == "[]":
        return []
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        inner = val[1:-1]
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_unquote_yaml_scalar(part) for part in inner.split(",")]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        result: dict[str, Any] = {}
        for part in inner.split(","):
            if ":" not in part:
                return val
            k, v = part.split(":", 1)
            result[k.strip()] = _unquote_yaml_scalar(v)
        return result
    if val.lower() == "true":
        return True
    if val.lower() == "false":
        return False
    if re.fullmatch(r"-?[0-9]+", val):
        return int(val)
    return val


def _split_yaml_mapping_kv(content: str) -> tuple[str, str] | None:
    """Split 'key: value' respecting quoted keys; return None if not a mapping entry."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(content):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == ":" and (idx + 1 == len(content) or content[idx + 1].isspace()):
                key = content[:idx].strip()
                if len(key) >= 2 and key[0] == key[-1] and key[0] in ("'", '"'):
                    key = key[1:-1]
                rest = content[idx + 1 :].strip()
                return key, rest
    return None


def _leading_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _parse_yaml_stdlib(text: str, location: str) -> tuple[dict[str, Any] | None, list[Finding]]:
    """Strict stdlib structural YAML parser/validator tailored to GitHub Actions workflows."""
    findings: list[Finding] = []
    raw_lines = text.splitlines()

    if "\x00" in text:
        findings.append(
            Finding("ERROR", "yaml_syntax", location, "NUL", "Workflow contains NUL byte")
        )
        return None, findings

    # Build a clean stream of structural entries while consuming block scalars intact.
    tokens: list[tuple[int, int, str, str | None]] = []  # (line_no, indent, text, block_body)
    idx = 0
    total = len(raw_lines)
    prev_indent = 0
    in_flow_depth = 0
    # Track expected max child indent stack: (container_indent, can_have_children)
    indent_stack: list[int] = [0]

    while idx < total:
        raw_line = raw_lines[idx]
        line_no = idx + 1
        idx += 1

        if "\r" in raw_line:
            raw_line = raw_line.rstrip("\r")

        stripped_all = raw_line.strip()
        if not stripped_all or stripped_all.startswith("#"):
            continue

        # Leading whitespace checks (outside block scalars).
        leading_ws_len = len(raw_line) - len(raw_line.lstrip(" \t"))
        leading_ws = raw_line[:leading_ws_len]
        if "\t" in leading_ws:
            findings.append(
                Finding(
                    "ERROR",
                    "yaml_tab_indent",
                    f"{location}:{line_no}",
                    "\\t",
                    "Tab character used in YAML indentation (use 2-space indentation)",
                )
            )
            return None, findings

        indent = len(leading_ws)
        if indent % 2 != 0:
            findings.append(
                Finding(
                    "ERROR",
                    "yaml_indent",
                    f"{location}:{line_no}",
                    f"indent={indent}",
                    f"Odd indentation ({indent} spaces); expected 2-space block indentation",
                )
            )
            return None, findings

        if in_flow_depth == 0:
            if indent > indent_stack[-1] + 2:
                findings.append(
                    Finding(
                        "ERROR",
                        "yaml_indent",
                        f"{location}:{line_no}",
                        f"indent={indent}",
                        f"Unexpected indentation jump from {indent_stack[-1]} to {indent} spaces",
                    )
                )
                return None, findings

            no_comment, _ = _strip_yaml_comment(raw_line[indent:])
            if not _check_balanced_yaml_quotes(
                _split_yaml_mapping_kv(no_comment)[1]
                if _split_yaml_mapping_kv(no_comment) is not None
                else no_comment
            ):
                findings.append(
                    Finding(
                        "ERROR",
                        "yaml_unclosed_quote",
                        f"{location}:{line_no}",
                        "quote",
                        "Unclosed single or double quote in YAML scalar",
                    )
                )
                return None, findings

            # Update indent stack.
            while len(indent_stack) > 1 and indent < indent_stack[-1]:
                indent_stack.pop()
            if indent > indent_stack[-1]:
                indent_stack.append(indent)

            content = no_comment.strip()
            block_body: str | None = None

            # Check if this mapping entry or list entry opens a block scalar.
            after_dash = content[2:].strip() if content.startswith("- ") else content
            kv = _split_yaml_mapping_kv(after_dash)
            if kv is not None and BLOCK_SCALAR_HEADER_RE.match(kv[1]):
                body_lines: list[str] = []
                min_body_indent: int | None = None
                parent_indent = indent + (2 if content.startswith("- ") else 0)
                while idx < total:
                    next_raw = raw_lines[idx].rstrip("\r")
                    if next_raw.strip() == "":
                        body_lines.append("")
                        idx += 1
                        continue
                    next_indent = _leading_indent(next_raw)
                    # Note: allow leading tab inside shell body only if indented past parent?
                    # Check spaces first.
                    if next_indent <= parent_indent and not next_raw.startswith("\t"):
                        break
                    if min_body_indent is None or next_indent < min_body_indent:
                        min_body_indent = next_indent
                    body_lines.append(next_raw)
                    idx += 1
                trim_at = min_body_indent if min_body_indent is not None else parent_indent + 2
                cleaned = [bl[trim_at:] if len(bl) >= trim_at else "" for bl in body_lines]
                block_body = "\n".join(cleaned)
                # Ensure child indent inside sequence item allows sibling keys.
                if content.startswith("- ") and (indent + 2) > indent_stack[-1]:
                    indent_stack.append(indent + 2)
            elif content.startswith("- ") and (indent + 2) > indent_stack[-1]:
                indent_stack.append(indent + 2)

            tokens.append((line_no, indent, content, block_body))
            prev_indent = indent
            _ = prev_indent

    # Recursive descent over (line_no, indent, content, block_body).
    pos = 0

    def parse_block(expected_indent: int) -> Any:
        nonlocal pos
        if pos >= len(tokens):
            return None
        _, first_indent, first_content, _ = tokens[pos]
        if first_indent < expected_indent:
            return None
        if first_content == "-" or first_content.startswith("- "):
            return parse_seq(first_indent)
        return parse_map(first_indent)

    def parse_seq(seq_indent: int) -> list[Any]:
        nonlocal pos
        items: list[Any] = []
        while pos < len(tokens):
            line_no, indent, content, block_body = tokens[pos]
            if indent < seq_indent:
                break
            if indent > seq_indent:
                findings.append(
                    Finding(
                        "ERROR",
                        "yaml_indent",
                        f"{location}:{line_no}",
                        f"indent={indent}",
                        f"Misaligned sequence entry at indent {indent} (expected {seq_indent})",
                    )
                )
                pos += 1
                continue
            if not (content == "-" or content.startswith("- ")):
                break
            pos += 1
            after = "" if content == "-" else content[2:].strip()
            if after == "":
                if pos < len(tokens) and tokens[pos][1] > seq_indent:
                    items.append(parse_block(tokens[pos][1]))
                else:
                    items.append(None)
                continue
            kv = _split_yaml_mapping_kv(after)
            if kv is not None:
                key, rest = kv
                item_map: dict[str, Any] = {}
                if block_body is not None:
                    item_map[key] = block_body
                elif rest == "":
                    if pos < len(tokens) and tokens[pos][1] > seq_indent:
                        item_map[key] = parse_block(tokens[pos][1])
                    else:
                        item_map[key] = None
                else:
                    item_map[key] = _unquote_yaml_scalar(rest)
                # Parse sibling keys belonging to this list-item mapping.
                item_key_indent = seq_indent + 2
                if pos < len(tokens) and tokens[pos][1] == item_key_indent:
                    first_next = tokens[pos][2]
                    if not (first_next == "-" or first_next.startswith("- ")):
                        extra = parse_map(item_key_indent)
                        for ek, ev in extra.items():
                            if ek in item_map:
                                findings.append(
                                    Finding(
                                        "ERROR",
                                        "yaml_duplicate_key",
                                        f"{location}:{line_no}",
                                        ek,
                                        f"Duplicate mapping key '{ek}' inside sequence item",
                                    )
                                )
                            item_map[ek] = ev
                items.append(item_map)
            else:
                items.append(_unquote_yaml_scalar(after))
        return items

    def parse_map(map_indent: int) -> dict[str, Any]:
        nonlocal pos
        mapping: dict[str, Any] = {}
        while pos < len(tokens):
            line_no, indent, content, block_body = tokens[pos]
            if indent < map_indent:
                break
            if indent > map_indent:
                findings.append(
                    Finding(
                        "ERROR",
                        "yaml_indent",
                        f"{location}:{line_no}",
                        f"indent={indent}",
                        f"Unexpected indentation {indent} inside mapping at indent {map_indent}",
                    )
                )
                pos += 1
                continue
            if content == "-" or content.startswith("- "):
                break
            kv = _split_yaml_mapping_kv(content)
            if kv is None:
                findings.append(
                    Finding(
                        "ERROR",
                        "yaml_syntax",
                        f"{location}:{line_no}",
                        content[:24],
                        "Expected 'key: value' mapping entry",
                    )
                )
                pos += 1
                continue
            key, rest = kv
            pos += 1
            if key in mapping:
                findings.append(
                    Finding(
                        "ERROR",
                        "yaml_duplicate_key",
                        f"{location}:{line_no}",
                        key,
                        f"Duplicate YAML mapping key '{key}'",
                    )
                )
            if block_body is not None:
                mapping[key] = block_body
            elif rest == "":
                if pos < len(tokens) and tokens[pos][1] > map_indent:
                    mapping[key] = parse_block(tokens[pos][1])
                else:
                    mapping[key] = None
            else:
                mapping[key] = _unquote_yaml_scalar(rest)
        return mapping

    parsed = parse_block(0) if tokens else None
    if any(f.severity == "ERROR" for f in findings):
        return None, findings
    if not isinstance(parsed, dict):
        findings.append(
            Finding(
                "ERROR",
                "yaml_root_type",
                location,
                type(parsed).__name__,
                "Workflow root YAML document must be a mapping",
            )
        )
        return None, findings
    return parsed, findings


def _parse_yaml_with_pyyaml(text: str, location: str) -> tuple[dict[str, Any] | None, list[Finding], bool]:
    """Attempt full YAML parsing with duplicate-key detection via PyYAML if installed."""
    try:
        import yaml  # type: ignore[import-not-found]
    except ImportError:
        return None, [], False

    class UniqueKeySafeLoader(yaml.SafeLoader):
        pass

    def _construct_mapping(loader: Any, node: Any, deep: bool = False) -> dict[Any, Any]:
        loader.flatten_mapping(node)
        mapping: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            # Normalize YAML 1.1 boolean key `on` only inside string comparison check.
            norm_key = "on" if key is True else key
            if norm_key in mapping:
                line = key_node.start_mark.line + 1
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"duplicate key '{norm_key}' at line {line}",
                    key_node.start_mark,
                )
            mapping[norm_key] = loader.construct_object(value_node, deep=deep)
        return mapping

    UniqueKeySafeLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
        _construct_mapping,
    )

    try:
        loaded = yaml.load(text, Loader=UniqueKeySafeLoader)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line_suffix = f":{mark.line + 1}" if mark is not None else ""
        return (
            None,
            [
                Finding(
                    "ERROR",
                    "yaml_syntax",
                    f"{location}{line_suffix}",
                    "yaml",
                    f"PyYAML syntax error: {exc}",
                )
            ],
            True,
        )

    if not isinstance(loaded, dict):
        return (
            None,
            [
                Finding(
                    "ERROR",
                    "yaml_root_type",
                    location,
                    type(loaded).__name__,
                    "Workflow root YAML document must be a mapping",
                )
            ],
            True,
        )
    return loaded, [], True


def _extract_raw_uses_comments(text: str) -> dict[str, list[tuple[int, str]]]:
    """Map normalized uses target strings to (line_no, inline_comment) outside block scalars."""
    info: dict[str, list[tuple[int, str]]] = {}
    lines = text.splitlines()
    idx = 0
    total = len(lines)
    while idx < total:
        raw_line = lines[idx].rstrip("\r")
        line_no = idx + 1
        idx += 1
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = _leading_indent(raw_line)
        no_comment, comment = _strip_yaml_comment(stripped)
        after_dash = no_comment[2:].strip() if no_comment.startswith("- ") else no_comment
        kv = _split_yaml_mapping_kv(after_dash)
        if kv is not None and BLOCK_SCALAR_HEADER_RE.match(kv[1]):
            parent_indent = indent + (2 if no_comment.startswith("- ") else 0)
            while idx < total:
                nxt = lines[idx].rstrip("\r")
                if nxt.strip() == "":
                    idx += 1
                    continue
                if _leading_indent(nxt) <= parent_indent and not nxt.startswith("\t"):
                    break
                idx += 1
            continue
        match = RAW_USES_LINE_RE.match(no_comment)
        if match:
            val = _unquote_yaml_scalar(match.group(1))
            if isinstance(val, str):
                info.setdefault(val.strip(), []).append((line_no, comment))
    return info


def _validate_permissions(value: Any, scope_label: str, location: str) -> list[Finding]:
    findings: list[Finding] = []
    if value is None:
        findings.append(
            Finding(
                "ERROR",
                "missing_permissions",
                location,
                scope_label,
                f"Missing explicit 'permissions:' declaration at {scope_label}",
            )
        )
        return findings
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in FORBIDDEN_PERMISSIONS_SCALARS:
            findings.append(
                Finding(
                    "ERROR",
                    "broad_permissions",
                    location,
                    norm,
                    f"Forbidden broad permission '{norm}' at {scope_label}",
                )
            )
        else:
            findings.append(
                Finding(
                    "ERROR",
                    "invalid_permissions",
                    location,
                    value,
                    f"Invalid scalar permissions value '{value}' at {scope_label}",
                )
            )
        return findings
    if not isinstance(value, dict):
        findings.append(
            Finding(
                "ERROR",
                "invalid_permissions",
                location,
                type(value).__name__,
                f"'permissions:' at {scope_label} must be a mapping (e.g. {{}} or contents: read)",
            )
        )
    return findings


def _validate_uses_ref(
    uses_ref: str,
    location: str,
    inline_comment: str,
    allow_unpinned_tags: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    ref_str = uses_ref.strip()
    if ref_str.startswith("./"):
        return findings

    if ref_str.startswith("docker://"):
        image = ref_str[len("docker://") :]
        if DOCKER_DIGEST_RE.search(image):
            findings.append(
                Finding(
                    "NOTE",
                    "docker_digest_ref",
                    location,
                    ref_str[:32],
                    "Digest-pinned docker:// action reference",
                )
            )
            return findings
        if image.lower().endswith(":latest") or ":" not in image.rsplit("/", 1)[-1]:
            findings.append(
                Finding(
                    "ERROR",
                    "unpinned_docker_ref",
                    location,
                    ref_str,
                    "Unpinned docker:// reference (must not use :latest or omit tag/digest)",
                )
            )
            return findings
        findings.append(
            Finding(
                "NOTE",
                "docker_tag_ref",
                location,
                ref_str[:32],
                "Tagged docker:// action reference (prefer @sha256 digest pinning)",
            )
        )
        return findings

    if "@" not in ref_str:
        findings.append(
            Finding(
                "ERROR",
                "unpinned_action",
                location,
                ref_str,
                "Action reference is missing '@<40-hex-sha>' pin",
            )
        )
        return findings

    action_name, ref_part = ref_str.rsplit("@", 1)
    if not action_name:
        findings.append(
            Finding(
                "ERROR",
                "unpinned_action",
                location,
                ref_str,
                "Malformed action reference (empty action name before '@')",
            )
        )
        return findings

    if FULL_SHA_RE.match(ref_part):
        if not VERSION_COMMENT_RE.search(inline_comment):
            findings.append(
                Finding(
                    "WARN",
                    "missing_sha_comment",
                    location,
                    f"{action_name}@{ref_part[:8]}",
                    "Pinned SHA action is missing recommended '# vX.Y.Z' version comment",
                )
            )
        return findings

    if ref_part.lower() in FORBIDDEN_MUTABLE_REFS:
        findings.append(
            Finding(
                "ERROR",
                "mutable_action_ref",
                location,
                ref_str,
                f"Mutable action ref '@{ref_part}' is forbidden even with --allow-unpinned-tags",
            )
        )
        return findings

    if allow_unpinned_tags and SEMVER_TAG_RE.match(ref_part):
        findings.append(
            Finding(
                "WARN",
                "unpinned-tag-allowed",
                location,
                ref_str,
                f"Allowed unpinned semver tag '@{ref_part}' (--allow-unpinned-tags); pin 40-hex SHA for release CI",
            )
        )
        return findings

    findings.append(
        Finding(
            "ERROR",
            "unpinned_action",
            location,
            ref_str,
            f"Action ref '@{ref_part}' must be pinned to a full 40-char lowercase commit SHA",
        )
    )
    return findings


def _detect_needs_cycles(job_needs: dict[str, list[str]], location: str) -> list[Finding]:
    findings: list[Finding] = []
    # 0 = unvisited, 1 = visiting, 2 = visited
    state: dict[str, int] = {job_id: 0 for job_id in job_needs}
    stack: list[str] = []

    def dfs(node: str) -> None:
        state[node] = 1
        stack.append(node)
        for dep in job_needs.get(node, []):
            if dep not in state:
                continue
            if state[dep] == 1:
                cycle_start = stack.index(dep)
                cycle = " -> ".join(stack[cycle_start:] + [dep])
                findings.append(
                    Finding(
                        "ERROR",
                        "needs_cycle",
                        f"{location}#jobs.{node}",
                        cycle,
                        f"Dependency cycle detected in job 'needs': {cycle}",
                    )
                )
            elif state[dep] == 0:
                dfs(dep)
        stack.pop()
        state[node] = 2

    for job_id in sorted(job_needs):
        if state[job_id] == 0:
            dfs(job_id)

    return findings


def lint_workflow(
    workflow_path: Path,
    allow_unpinned_tags: bool = False,
) -> tuple[str, list[Finding]]:
    """Validate GitHub Actions workflow syntax and security policies.

    Returns (parser_name, findings).
    """
    location = workflow_path.as_posix()
    findings: list[Finding] = []

    if not workflow_path.exists() or not workflow_path.is_file():
        return "none", [
            Finding("ERROR", "missing_workflow", location, "-", f"Workflow file not found: {workflow_path}")
        ]

    try:
        raw_bytes = workflow_path.read_bytes()
        text = raw_bytes.decode("utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        return "none", [
            Finding("ERROR", "unreadable_workflow", location, "-", f"Failed to read UTF-8 workflow: {exc}")
        ]

    doc, py_findings, used_pyyaml = _parse_yaml_with_pyyaml(text, location)
    if used_pyyaml:
        parser_name = "pyyaml"
        findings.extend(py_findings)
    else:
        parser_name = "stdlib-structural"
        doc, std_findings = _parse_yaml_stdlib(text, location)
        findings.extend(std_findings)

    if doc is None:
        return parser_name, findings

    # Raw text secret audit (reuses scan-secrets rules with redaction).
    findings.extend(scan_lines_for_secrets(text.splitlines(), location, strict=True))

    # Required top-level keys.
    for req_key in REQUIRED_TOP_LEVEL_KEYS:
        if req_key not in doc:
            findings.append(
                Finding(
                    "ERROR",
                    "missing_top_level_key",
                    location,
                    req_key,
                    f"Missing required top-level key '{req_key}'",
                )
            )

    if "name" in doc and (not isinstance(doc["name"], str) or not doc["name"].strip()):
        findings.append(
            Finding("ERROR", "empty_top_level_key", location, "name", "Top-level 'name:' must be non-empty")
        )
    if "on" in doc and (doc["on"] is None or doc["on"] == {} or doc["on"] == []):
        findings.append(
            Finding("ERROR", "empty_top_level_key", location, "on", "Top-level 'on:' triggers must be non-empty")
        )
    if "permissions" in doc:
        findings.extend(_validate_permissions(doc["permissions"], "top-level", location))

    jobs = doc.get("jobs")
    if "jobs" in doc and (not isinstance(jobs, dict) or len(jobs) == 0):
        findings.append(
            Finding("ERROR", "empty_jobs", location, "jobs", "Top-level 'jobs:' must be a non-empty mapping")
        )
        return parser_name, findings
    if not isinstance(jobs, dict):
        return parser_name, findings

    raw_uses_comments = _extract_raw_uses_comments(text)
    raw_uses_cursors: dict[str, int] = {}

    def next_uses_meta(ref: str) -> tuple[str, str]:
        hits = raw_uses_comments.get(ref.strip(), [])
        idx = raw_uses_cursors.get(ref.strip(), 0)
        if idx < len(hits):
            raw_uses_cursors[ref.strip()] = idx + 1
            return f"{location}:{hits[idx][0]}", hits[idx][1]
        return location, ""

    job_needs: dict[str, list[str]] = {}
    job_ids = set(jobs.keys())

    for job_id, job_def in jobs.items():
        job_loc = f"{location}#jobs.{job_id}"
        if not isinstance(job_def, dict):
            findings.append(
                Finding("ERROR", "invalid_job", job_loc, job_id, f"Job '{job_id}' must be a mapping")
            )
            continue

        findings.extend(_validate_permissions(job_def.get("permissions"), f"jobs.{job_id}", job_loc))

        # Collect needs for existence & cycle checks.
        raw_needs = job_def.get("needs")
        deps: list[str] = []
        if isinstance(raw_needs, str) and raw_needs.strip():
            deps = [raw_needs.strip()]
        elif isinstance(raw_needs, list):
            for entry in raw_needs:
                if isinstance(entry, str) and entry.strip():
                    deps.append(entry.strip())
                else:
                    findings.append(
                        Finding(
                            "ERROR",
                            "invalid_needs",
                            job_loc,
                            str(entry),
                            f"Job '{job_id}' has non-string entry in 'needs'",
                        )
                    )
        elif raw_needs is not None:
            findings.append(
                Finding(
                    "ERROR",
                    "invalid_needs",
                    job_loc,
                    type(raw_needs).__name__,
                    f"Job '{job_id}' 'needs' must be a job ID string or list",
                )
            )
        job_needs[job_id] = deps
        for dep in deps:
            if dep not in job_ids:
                findings.append(
                    Finding(
                        "ERROR",
                        "unknown_needs_target",
                        job_loc,
                        dep,
                        f"Job '{job_id}' references unknown job '{dep}' in 'needs'",
                    )
                )

        # Reusable workflow job.
        if "uses" in job_def:
            reusable_ref = job_def.get("uses")
            if isinstance(reusable_ref, str):
                ref_loc, ref_comment = next_uses_meta(reusable_ref)
                findings.extend(
                    _validate_uses_ref(reusable_ref, ref_loc, ref_comment, allow_unpinned_tags)
                )
            else:
                findings.append(
                    Finding(
                        "ERROR",
                        "invalid_uses",
                        job_loc,
                        type(reusable_ref).__name__,
                        f"Job '{job_id}' 'uses' must be a string",
                    )
                )
            continue

        runs_on = job_def.get("runs-on")
        if runs_on is None or runs_on == "" or runs_on == []:
            findings.append(
                Finding(
                    "ERROR",
                    "missing_runs_on",
                    job_loc,
                    job_id,
                    f"Job '{job_id}' is missing required 'runs-on'",
                )
            )

        timeout = job_def.get("timeout-minutes")
        if not isinstance(timeout, int) or isinstance(timeout, bool) or timeout <= 0:
            findings.append(
                Finding(
                    "ERROR",
                    "missing_timeout",
                    job_loc,
                    str(timeout),
                    f"Job '{job_id}' must declare a positive integer 'timeout-minutes'",
                )
            )

        steps = job_def.get("steps")
        if not isinstance(steps, list) or len(steps) == 0:
            findings.append(
                Finding(
                    "ERROR",
                    "missing_steps",
                    job_loc,
                    job_id,
                    f"Job '{job_id}' must declare a non-empty 'steps' list",
                )
            )
            continue

        for step_idx, step in enumerate(steps, start=1):
            step_loc = f"{job_loc}.steps[{step_idx}]"
            if not isinstance(step, dict):
                findings.append(
                    Finding("ERROR", "invalid_step", step_loc, "-", "Workflow step must be a mapping")
                )
                continue

            if "uses" in step:
                uses_val = step.get("uses")
                if not isinstance(uses_val, str) or not uses_val.strip():
                    findings.append(
                        Finding(
                            "ERROR",
                            "invalid_uses",
                            step_loc,
                            str(uses_val),
                            "Step 'uses:' must be a non-empty string",
                        )
                    )
                else:
                    ref_loc, ref_comment = next_uses_meta(uses_val)
                    findings.extend(
                        _validate_uses_ref(uses_val, ref_loc, ref_comment, allow_unpinned_tags)
                    )
                    if uses_val.strip().lower().startswith("actions/checkout@"):
                        with_map = step.get("with")
                        persist = with_map.get("persist-credentials") if isinstance(with_map, dict) else None
                        is_false = persist is False or (
                            isinstance(persist, str) and persist.strip().lower() == "false"
                        )
                        if not is_false:
                            findings.append(
                                Finding(
                                    "ERROR",
                                    "checkout_persist_credentials",
                                    ref_loc,
                                    "actions/checkout",
                                    "actions/checkout step must set 'with: persist-credentials: false'",
                                )
                            )

            if "run" in step:
                run_val = step.get("run")
                if isinstance(run_val, str):
                    if GHA_UNTRUSTED_EVENT_RE.search(run_val):
                        findings.append(
                            Finding(
                                "ERROR",
                                "script_injection",
                                step_loc,
                                "github.event.*",
                                "Untrusted '${{ github.event.* }}' interpolated directly in 'run:' block (pass via 'env:')",
                            )
                        )
                    for run_line in run_val.splitlines():
                        if ECHO_SECRETS_RE.search(run_line):
                            findings.append(
                                Finding(
                                    "ERROR",
                                    "secret_echo",
                                    step_loc,
                                    "echo secrets.*",
                                    "Potential secret echoed directly inside 'run:' block",
                                )
                            )

    findings.extend(_detect_needs_cycles(job_needs, location))
    return parser_name, findings


def cmd_generate_checksums(args: argparse.Namespace) -> int:
    target_dir = Path(args.target_dir)
    output_path = Path(args.output)
    try:
        records = generate_checksums(
            target_dir=target_dir,
            output_path=output_path,
            exclude_name=args.exclude_name,
            allow_empty=args.allow_empty,
        )
    except ValueError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print(f"OK: wrote {len(records)} SHA-256 entry/entries to {output_path}")
    return 0


def cmd_verify_checksums(args: argparse.Namespace) -> int:
    target_dir = Path(args.target_dir)
    manifest_path = Path(args.manifest)
    verified, errors = verify_checksums(
        target_dir=target_dir,
        manifest_path=manifest_path,
        strict=args.strict,
    )
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        print(
            f"FAIL: checksum verification failed ({verified} verified, {len(errors)} error(s))",
            file=sys.stderr,
        )
        return 1
    print(f"OK: verified {verified} SHA-256 entry/entries from {manifest_path}")
    return 0


def cmd_scan_secrets(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    try:
        rel_paths = _list_repo_files(repo_root)
        files_scanned, findings = scan_paths_for_secrets(repo_root, rel_paths, strict=args.strict)
        if args.include_history:
            findings.extend(scan_repo_history(repo_root, strict=args.strict))
    except RuntimeError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    return _format_findings(
        findings,
        as_json=args.json,
        extra_meta={
            "files_scanned": files_scanned,
            "history_scanned": bool(args.include_history),
        },
    )


def cmd_lint_workflow(args: argparse.Namespace) -> int:
    workflow_path = Path(args.workflow_path)
    parser_name, findings = lint_workflow(
        workflow_path=workflow_path,
        allow_unpinned_tags=bool(args.allow_unpinned_tags),
    )
    if not args.json and parser_name == "stdlib-structural":
        print("NOTE: PyYAML not installed; validated with stdlib structural YAML checker")
    return _format_findings(
        findings,
        as_json=bool(args.json),
        extra_meta={
            "parser": parser_name,
            "allow_unpinned_tags": bool(args.allow_unpinned_tags),
        },
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verify-release.py",
        description="Stdlib-only Modorid release checksum and secret verification CLI.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    gen_parser = subparsers.add_parser(
        "generate-checksums",
        help="Generate deterministic SHA256SUMS.txt manifest for a directory.",
    )
    gen_parser.add_argument("target_dir", help="Directory containing release artifacts.")
    gen_parser.add_argument("--output", required=True, help="Output manifest path.")
    gen_parser.add_argument(
        "--exclude-name",
        default=DEFAULT_MANIFEST_NAME,
        help=f"Filename to exclude (default: {DEFAULT_MANIFEST_NAME}).",
    )
    gen_parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Allow generating an empty manifest if target_dir has zero files.",
    )
    gen_parser.set_defaults(func=cmd_generate_checksums)

    ver_parser = subparsers.add_parser(
        "verify-checksums",
        help="Verify directory contents against a SHA256SUMS.txt manifest.",
    )
    ver_parser.add_argument("target_dir", help="Directory containing release artifacts.")
    ver_parser.add_argument("--manifest", required=True, help="Manifest path to verify against.")
    ver_parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail if unexpected extra files exist inside target_dir.",
    )
    ver_parser.set_defaults(func=cmd_verify_checksums)

    sec_parser = subparsers.add_parser(
        "scan-secrets",
        help="Scan Git-tracked/unignored files (and optional history) for secrets.",
    )
    sec_parser.add_argument("--repo-root", default=".", help="Repository root path (default: .).")
    sec_parser.add_argument(
        "--include-history",
        action="store_true",
        help="Also scan git log --all added/modified lines for leaked secrets.",
    )
    sec_parser.add_argument(
        "--strict",
        action="store_true",
        help="Disable audited synthetic test-fixture notes (fail on every pattern match).",
    )
    sec_parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    sec_parser.set_defaults(func=cmd_scan_secrets)

    lint_parser = subparsers.add_parser(
        "lint-workflow",
        help="Validate GitHub Actions workflow YAML syntax and security policies.",
    )
    lint_parser.add_argument("workflow_path", help="Path to GitHub Actions YAML workflow.")
    lint_parser.add_argument(
        "--allow-unpinned-tags",
        action="store_true",
        help="Warn instead of fail on immutable-looking @vX.Y.Z tags (still forbids @main/@master/@HEAD/@latest).",
    )
    lint_parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    lint_parser.set_defaults(func=cmd_lint_workflow)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
