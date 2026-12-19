#!/usr/bin/env python3
"""Offline unit tests for scripts/verify-release.py (Level 5).

All synthetic secret sentinels are assembled dynamically at runtime so this test
file contains zero committed secret literals and passes scan-secrets cleanly.
Never mutates the repository's .git directory.
"""

from __future__ import annotations

import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

SCRIPT_PATH = Path(__file__).resolve().parent / "verify-release.py"


def _load_module() -> Any:
    spec = importlib.util.spec_from_file_location("verify_release", SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to load module spec from {SCRIPT_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


vr = _load_module()


def _synthetic_secrets() -> dict[str, str]:
    """Assemble synthetic secret-shaped sentinels dynamically at runtime."""
    dashes = "-" * 5
    return {
        "pem": "".join([dashes, "BEGIN ", "PRIVATE ", "KEY", dashes]),
        "aws": "".join(["AK", "IA", "IOSF", "ODNN", "7EXP", "9999"]),
        "github": "".join(["gh", "p_", "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2"]),
        "google_api": "".join(["AI", "za", "SyD9x", "0" * 30]),
        "google_oauth": "".join(["ya", "29", ".", "A0ARrdaM_", "z" * 24]),
        "slack": "".join(["xo", "xb", "-", "1234567890", "-", "abcdefghij"]),
        "stripe": "".join(["sk", "_live_", "9Z8y7X6w5V4u3T2s1R0q"]),
        "signing_pw": "".join(["Super", "Real", "Keystore", "Pass99!"]),
    }


def _hardened_workflow(
    *,
    top_permissions: str | None = "permissions: {}",
    job_permissions: str | None = "    permissions:\n      contents: read",
    checkout_uses: str = "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2",
    checkout_with: str | None = "        with:\n          persist-credentials: false",
    run_block: str = "        run: |\n          echo ok",
    needs_line: str = "    needs: check",
    extra_jobs: str = "",
    indent_prefix: str = "",
) -> str:
    lines = [
        "name: Hardened CI",
        "on:",
        "  push:",
        '    tags: ["v*"]',
    ]
    if top_permissions is not None:
        lines.append(top_permissions)
    lines.append("jobs:")
    lines.append("  check:")
    lines.append(f"{indent_prefix}    runs-on: ubuntu-latest")
    lines.append("    timeout-minutes: 15")
    if job_permissions is not None:
        lines.append(job_permissions)
    lines.append("    steps:")
    lines.append("      - name: Checkout")
    lines.append(f"        uses: {checkout_uses}")
    if checkout_with is not None:
        lines.append(checkout_with)
    lines.append("      - name: Verify")
    lines.append(run_block)
    lines.append("  package:")
    lines.append("    runs-on: ubuntu-latest")
    lines.append("    timeout-minutes: 20")
    lines.append("    permissions:")
    lines.append("      contents: read")
    if needs_line:
        lines.append(needs_line)
    lines.append("    steps:")
    lines.append("      - name: Build")
    lines.append("        run: echo build")
    if extra_jobs:
        lines.append(extra_jobs)
    return "\n".join(lines) + "\n"


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


class TestChecksums(unittest.TestCase):
    def test_checksums_generate_verify_roundtrip_and_determinism(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist = root / "dist"
            (dist / "a").mkdir(parents=True)
            (dist / "a" / "one.bin").write_bytes(b"\x00\x01\x02modorid")
            (dist / "b.txt").write_text("hello release\n", encoding="utf-8")
            (dist / "windows.msi").write_bytes(b"MZ-fake-msi-bytes" * 100)

            manifest1 = dist / "SHA256SUMS.txt"
            manifest2 = root / "SHA256SUMS-copy.txt"

            res1 = _run_cli("generate-checksums", str(dist), "--output", str(manifest1))
            self.assertEqual(res1.returncode, 0, res1.stderr)
            res2 = _run_cli(
                "generate-checksums",
                str(dist),
                "--output",
                str(manifest2),
                "--exclude-name",
                "SHA256SUMS.txt",
            )
            self.assertEqual(res2.returncode, 0, res2.stderr)

            raw1 = manifest1.read_bytes()
            raw2 = manifest2.read_bytes()
            self.assertEqual(raw1, raw2)
            self.assertNotIn(b"\r\n", raw1)

            lines = raw1.decode("utf-8").splitlines()
            self.assertEqual(len(lines), 3)
            rel_paths = [line.split("  ", 1)[1] for line in lines]
            self.assertEqual(rel_paths, ["a/one.bin", "b.txt", "windows.msi"])
            for line in lines:
                digest, path_part = line.split("  ", 1)
                self.assertEqual(len(digest), 64)
                self.assertEqual(digest, digest.lower())
                self.assertNotIn("\\", path_part)

            ver = _run_cli("verify-checksums", str(dist), "--manifest", str(manifest1), "--strict")
            self.assertEqual(ver.returncode, 0, ver.stderr)

    def test_checksums_detect_tamper_missing_extra_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist = root / "dist"
            dist.mkdir()
            target_a = dist / "app.apk"
            target_b = dist / "notes.txt"
            target_a.write_bytes(b"apk-content-v1")
            target_b.write_text("release notes", encoding="utf-8")
            manifest = dist / "SHA256SUMS.txt"

            res = _run_cli("generate-checksums", str(dist), "--output", str(manifest))
            self.assertEqual(res.returncode, 0, res.stderr)
            original_manifest = manifest.read_text(encoding="utf-8")

            # 1-byte tamper
            target_a.write_bytes(b"apk-content-v2")
            tamper = _run_cli("verify-checksums", str(dist), "--manifest", str(manifest))
            self.assertNotEqual(tamper.returncode, 0)
            self.assertIn("mismatch", tamper.stderr)
            target_a.write_bytes(b"apk-content-v1")

            # Missing file
            target_b.unlink()
            missing = _run_cli("verify-checksums", str(dist), "--manifest", str(manifest))
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("missing", missing.stderr)
            target_b.write_text("release notes", encoding="utf-8")

            # Extra unlisted file: allowed non-strict, rejected --strict
            (dist / "extra.tmp").write_text("surprise", encoding="utf-8")
            non_strict = _run_cli("verify-checksums", str(dist), "--manifest", str(manifest))
            self.assertEqual(non_strict.returncode, 0, non_strict.stderr)
            strict = _run_cli("verify-checksums", str(dist), "--manifest", str(manifest), "--strict")
            self.assertNotEqual(strict.returncode, 0)
            self.assertIn("unexpected extra file", strict.stderr)
            (dist / "extra.tmp").unlink()

            # Path traversal entry
            traversal_manifest = root / "bad-traversal.txt"
            traversal_manifest.write_text(("a" * 64) + "  ../evil.bin\n", encoding="utf-8")
            trav = _run_cli("verify-checksums", str(dist), "--manifest", str(traversal_manifest))
            self.assertNotEqual(trav.returncode, 0)
            self.assertIn("unsafe path", trav.stderr)

            # Uppercase / short hash
            bad_hash_manifest = root / "bad-hash.txt"
            bad_hash_manifest.write_text(
                ("A" * 64) + "  app.apk\n" + ("b" * 16) + "  notes.txt\n",
                encoding="utf-8",
            )
            bad_hash = _run_cli("verify-checksums", str(dist), "--manifest", str(bad_hash_manifest))
            self.assertNotEqual(bad_hash.returncode, 0)
            self.assertIn("malformed line", bad_hash.stderr)

            # Duplicate entry
            dup_manifest = root / "dup.txt"
            dup_manifest.write_text(original_manifest + original_manifest.splitlines()[0] + "\n", encoding="utf-8")
            dup = _run_cli("verify-checksums", str(dist), "--manifest", str(dup_manifest))
            self.assertNotEqual(dup.returncode, 0)
            self.assertIn("duplicate", dup.stderr)


class TestSecretScanning(unittest.TestCase):
    def test_secret_scan_catches_forbidden_filenames_and_patterns(self) -> None:
        secrets = _synthetic_secrets()
        forbidden_names = [
            "keys/release.jks",
            "keys/upload.keystore",
            "certs/server.pem",
            "certs/id.key",
            "certs/app.p12",
            "certs/win.pfx",
            ".env",
            ".env.production",
            "local.properties",
            "android-app/google-services.json",
            "out/modorid.apk",
            "out/modorid.aab",
        ]
        allowed_names = [".env.example", ".env.sample"]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in forbidden_names + allowed_names:
                fp = root / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text("benign\n", encoding="utf-8")

            secret_file = root / "config.txt"
            secret_file.write_text(
                "\n".join(
                    [
                        secrets["pem"],
                        f"aws={secrets['aws']}",
                        f"gh={secrets['github']}",
                        f"gapi={secrets['google_api']}",
                        f"goauth={secrets['google_oauth']}",
                        f"slack={secrets['slack']}",
                        f"stripe={secrets['stripe']}",
                        f"{'ANDROID_KEYSTORE'}_PASSWORD: \"{secrets['signing_pw']}\"",
                        # Safe placeholder references must NOT trigger:
                        "KEYSTORE_PASSWORD: ${{ secrets.ANDROID_KEYSTORE_PASSWORD }}",
                        "KEY_PASSWORD=$env:ANDROID_KEY_PASSWORD",
                        "TAURI_SIGNING_PRIVATE_KEY=${TAURI_SIGNING_PRIVATE_KEY}",
                        "".join(("APPLE", "_PASSWORD=${", "APPLE", "_PASSWORD:-}")),
                        "APPLE_PASSWORD=<placeholder>",
                        "WINDOWS_CERTIFICATE_PASSWORD=***",
                        "ANDROID_KEY_PASSWORD=YOUR_KEY_PASSWORD_HERE",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            all_paths = forbidden_names + allowed_names + ["config.txt"]
            scanned, findings = vr.scan_paths_for_secrets(root, all_paths, strict=False)
            self.assertEqual(scanned, len(all_paths))

            fn_hits = {f.location for f in findings if f.rule_id == "forbidden_filename"}
            self.assertEqual(fn_hits, set(forbidden_names))
            for ok_name in allowed_names:
                self.assertNotIn(ok_name, fn_hits)

            rule_hits = {f.rule_id for f in findings if f.severity == "ERROR" and f.location.startswith("config.txt:")}
            expected_rules = {
                "pem_private_key",
                "aws_access_key",
                "github_token",
                "google_api_key",
                "google_oauth_token",
                "slack_token",
                "stripe_live_key",
                "hardcoded_signing_secret",
            }
            self.assertEqual(rule_hits, expected_rules)
            # Exactly 8 content errors (placeholders excluded).
            config_errors = [f for f in findings if f.severity == "ERROR" and f.location.startswith("config.txt:")]
            self.assertEqual(len(config_errors), 8)

            # Verify formatted output (text and JSON) NEVER leaks any raw secret sentinel.
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                code = vr._format_findings(findings, as_json=False)
            self.assertEqual(code, 1)
            combined_text = buf_out.getvalue() + buf_err.getvalue()
            for name, sentinel in secrets.items():
                self.assertNotIn(sentinel, combined_text, f"Raw {name} secret leaked in text output!")

            buf_json = io.StringIO()
            with redirect_stdout(buf_json):
                code_json = vr._format_findings(findings, as_json=True)
            self.assertEqual(code_json, 1)
            parsed = json.loads(buf_json.getvalue())
            self.assertFalse(parsed["ok"])
            for name, sentinel in secrets.items():
                self.assertNotIn(sentinel, buf_json.getvalue(), f"Raw {name} secret leaked in JSON output!")

    def test_synthetic_fixture_rule_never_hides_real_looking_secret(self) -> None:
        secrets = _synthetic_secrets()
        audited_path = "desktop-app/crates/modorid-logging/tests/log_sanitization.rs"

        # Token WITHOUT synthetic marker in an audited test path MUST still fail!
        real_looking = vr.scan_lines_for_secrets(
            [f'let tok = "{secrets["github"]}";'],
            rel_posix=audited_path,
            strict=False,
        )
        self.assertEqual(len(real_looking), 1)
        self.assertEqual(real_looking[0].severity, "ERROR")
        self.assertEqual(real_looking[0].rule_id, "github_token")

        # Marked synthetic PEM redaction fixture passes non-strict with NOTE, fails --strict!
        pem_lines = [
            secrets["pem"],
            "MC4CAQAwBQYDK2VwBCIEIHFakeEd25519KeyBody123456",
        ]
        non_strict = vr.scan_lines_for_secrets(pem_lines, rel_posix=audited_path, strict=False)
        self.assertEqual(len(non_strict), 1)
        self.assertEqual(non_strict[0].severity, "NOTE")
        self.assertEqual(non_strict[0].rule_id, "synthetic-test-fixture")

        strict_hits = vr.scan_lines_for_secrets(pem_lines, rel_posix=audited_path, strict=True)
        self.assertEqual(len(strict_hits), 1)
        self.assertEqual(strict_hits[0].severity, "ERROR")
        self.assertEqual(strict_hits[0].rule_id, "pem_private_key")

        # History diff parser detects leaked secret and redacts it.
        fake_diff = "\n".join(
            [
                "commit:deadbeef1234567890abcdef1234567890abcdef",
                "diff --git a/secrets.txt b/secrets.txt",
                "+++ b/secrets.txt",
                "@@ -0,0 +1 @@",
                f"+token={secrets['slack']}",
                "diff --git a/certs/leak.pem b/certs/leak.pem",
                "+++ b/certs/leak.pem",
                "@@ -0,0 +1 @@",
                "+data",
            ]
        )
        hist_findings = vr.scan_git_history_output(fake_diff, strict=False)
        hist_rules = {f.rule_id for f in hist_findings if f.severity == "ERROR"}
        self.assertIn("slack_token", hist_rules)
        self.assertIn("forbidden_filename_history", hist_rules)
        serialized = json.dumps([f.to_dict() for f in hist_findings])
        self.assertNotIn(secrets["slack"], serialized)


class TestWorkflowLint(unittest.TestCase):
    def _lint_temp(self, content: str, *extra_args: str) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / "ci.yml"
            wf.write_text(content, encoding="utf-8")
            return _run_cli("lint-workflow", str(wf), *extra_args)

    def test_workflow_lint_accepts_hardened_fixture(self) -> None:
        wf = _hardened_workflow()
        res = self._lint_temp(wf, "--json")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["error_count"], 0)
        self.assertIn(payload["parser"], ("pyyaml", "stdlib-structural"))

    def test_workflow_lint_rejects_security_violations(self) -> None:
        secrets = _synthetic_secrets()

        cases: list[tuple[str, str, tuple[str, ...]]] = [
            ("tab_indent", _hardened_workflow().replace("    runs-on:", "\truns-on:", 1), ()),
            (
                "duplicate_job_id",
                _hardened_workflow(
                    extra_jobs=(
                        "  package:\n"
                        "    runs-on: ubuntu-latest\n"
                        "    timeout-minutes: 5\n"
                        "    permissions: {}\n"
                        "    steps:\n"
                        "      - run: echo dup"
                    )
                ),
                (),
            ),
            ("write_all_top", _hardened_workflow(top_permissions="permissions: write-all"), ()),
            ("write_all_job", _hardened_workflow(job_permissions="    permissions: write-all"), ()),
            ("missing_top_permissions", _hardened_workflow(top_permissions=None), ()),
            ("missing_job_permissions", _hardened_workflow(job_permissions=None), ()),
            ("unpinned_v4", _hardened_workflow(checkout_uses="actions/checkout@v4"), ()),
            (
                "unpinned_v4_even_with_allow",
                _hardened_workflow(checkout_uses="actions/checkout@v4"),
                ("--allow-unpinned-tags",),
            ),
            (
                "mutable_main_even_with_allow",
                _hardened_workflow(checkout_uses="actions/checkout@main"),
                ("--allow-unpinned-tags",),
            ),
            ("missing_persist_credentials", _hardened_workflow(checkout_with=None), ()),
            (
                "persist_credentials_true",
                _hardened_workflow(checkout_with="        with:\n          persist-credentials: true"),
                (),
            ),
            (
                "script_injection",
                _hardened_workflow(run_block="        run: echo ${{ github.event.pull_request.title }}"),
                (),
            ),
            (
                "secret_echo",
                _hardened_workflow(run_block="        run: echo ${{ secrets.DEMO_SECRET }}"),
                (),
            ),
            (
                "hardcoded_signing_password",
                _hardened_workflow(
                    run_block=(
                        "        env:\n"
                        f"          {'ANDROID_KEYSTORE'}_PASSWORD: {secrets['signing_pw']}\n"
                        "        run: echo done"
                    )
                ),
                (),
            ),
            ("unknown_needs_target", _hardened_workflow(needs_line="    needs: ghost"), ()),
            (
                "cyclic_needs",
                _hardened_workflow(
                    needs_line="    needs: check",
                    extra_jobs="",
                ).replace(
                    "  check:\n    runs-on: ubuntu-latest",
                    "  check:\n    needs: package\n    runs-on: ubuntu-latest",
                    1,
                ),
                (),
            ),
            (
                "unpinned_docker_latest",
                _hardened_workflow(checkout_uses="docker://alpine:latest", checkout_with=None),
                (),
            ),
        ]

        for label, content, flags in cases:
            with self.subTest(case=label):
                res = self._lint_temp(content, *flags)
                self.assertNotEqual(res.returncode, 0, f"Case {label} unexpectedly passed!\n{res.stdout}")
                if label == "hardcoded_signing_password":
                    self.assertNotIn(secrets["signing_pw"], res.stdout + res.stderr)

    def test_workflow_lint_allow_unpinned_semver_warns_loudly(self) -> None:
        wf = _hardened_workflow(checkout_uses="actions/checkout@v4.2.2")
        # Default fails closed.
        default_res = self._lint_temp(wf)
        self.assertNotEqual(default_res.returncode, 0)
        # With explicit --allow-unpinned-tags, semver tag warns loudly and exits 0.
        allow_res = self._lint_temp(wf, "--allow-unpinned-tags")
        self.assertEqual(allow_res.returncode, 0, allow_res.stderr)
        self.assertIn("unpinned-tag-allowed", allow_res.stdout)


if __name__ == "__main__":
    unittest.main()
