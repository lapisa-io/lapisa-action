"""Unit tests for canonical schema validation, digest computation, and symlink refusal."""

from __future__ import annotations

import copy
import json
import os
import tempfile
import unittest
from pathlib import Path

from lapisa_extract.schema import (
    DISALLOWED_SOURCE_KEYS,
    MAX_PAYLOAD_BYTES,
    SCHEMA_VERSION,
    UsageFaceValidationError,
    build_usage_face_v1,
    compute_content_digest,
    dump_usage_face_v1,
    ensure_safe_out_dir,
    validate_git_sha,
    validate_usage_face_v1,
    write_usage_face_file,
)


def _sample_python_face() -> dict:
    return build_usage_face_v1(
        ecosystem="python",
        target={
            "package": "requests",
            "manifest_path": "pyproject.toml",
            "from_version": "2.31.0",
            "to_version": "2.32.3",
        },
        repo={"head_sha": "a" * 40, "root_scope": "."},
        usage={
            "imported_modules": ["requests"],
            "symbol_uses": [
                {
                    "symbol": "requests.get",
                    "file": "app/client.py",
                    "line": 12,
                    "use_kind": "code",
                }
            ],
            "dynamic_sites": [],
            "opaque_files": [],
            "truncated": False,
            "files_scanned": 1,
        },
        coverage={"complete": True, "blind_spots": [], "scan_budget_hit": False},
    )


class SchemaValidationTests(unittest.TestCase):
    def test_valid_payload_round_trip_and_digest(self) -> None:
        face = _sample_python_face()
        self.assertEqual(face["schema_version"], SCHEMA_VERSION)
        self.assertTrue(face["content_digest"].startswith("sha256:"))
        self.assertEqual(len(face["content_digest"]), 7 + 64)
        self.assertEqual(face["content_digest"], compute_content_digest(face))

        dumped = dump_usage_face_v1(face)
        validated = validate_usage_face_v1(dumped)
        self.assertEqual(validated["content_digest"], face["content_digest"])

    def test_rejects_disallowed_source_keys_anywhere(self) -> None:
        for bad_key in DISALLOWED_SOURCE_KEYS:
            with self.subTest(bad_key=bad_key):
                face = copy.deepcopy(_sample_python_face())
                face["usage"]["symbol_uses"][0][bad_key] = "secret = 'hunter2'"
                face["content_digest"] = compute_content_digest(face)
                with self.assertRaises(UsageFaceValidationError):
                    validate_usage_face_v1(face)

    def test_rejects_absolute_and_traversal_paths(self) -> None:
        for bad_path in (
            "/etc/passwd",
            "../escape.py",
            "app/../../secret.py",
            "~/home.py",
            "C:\\Users\\dev\\a.py",
            "app\\win.py",
        ):
            with self.subTest(bad_path=bad_path):
                face = copy.deepcopy(_sample_python_face())
                face["usage"]["symbol_uses"][0]["file"] = bad_path
                face["content_digest"] = compute_content_digest(face)
                with self.assertRaises(UsageFaceValidationError):
                    validate_usage_face_v1(face)

    def test_rejects_oversized_payload(self) -> None:
        oversized = b'{"x":"' + (b"a" * (MAX_PAYLOAD_BYTES + 10)) + b'"}'
        with self.assertRaises(UsageFaceValidationError):
            validate_usage_face_v1(oversized)

    def test_rejects_invalid_blind_spot_tags(self) -> None:
        for bad_tag in ("FREE TEXT ERROR", "python:", "python:UpperCase", "bad/path"):
            with self.subTest(bad_tag=bad_tag):
                face = copy.deepcopy(_sample_python_face())
                face["coverage"]["complete"] = False
                face["coverage"]["blind_spots"] = [bad_tag]
                face["content_digest"] = compute_content_digest(face)
                with self.assertRaises(UsageFaceValidationError):
                    validate_usage_face_v1(face)

    def test_rejects_complete_true_with_blind_spots_or_opaque_files(self) -> None:
        face = copy.deepcopy(_sample_python_face())
        face["coverage"]["blind_spots"] = ["python:dynamic-sites"]
        face["content_digest"] = compute_content_digest(face)
        with self.assertRaises(UsageFaceValidationError):
            validate_usage_face_v1(face)

        face2 = copy.deepcopy(_sample_python_face())
        face2["usage"]["opaque_files"] = ["app/bad.py"]
        face2["content_digest"] = compute_content_digest(face2)
        with self.assertRaises(UsageFaceValidationError):
            validate_usage_face_v1(face2)

    def test_rejects_tampered_digest(self) -> None:
        face = copy.deepcopy(_sample_python_face())
        face["usage"]["files_scanned"] = 999
        with self.assertRaises(UsageFaceValidationError):
            validate_usage_face_v1(face)

    def test_rejects_invalid_python_imported_modules(self) -> None:
        for bad_mod in (
            "",
            "bad\nsecret",
            "requests.foo\n",
            "requests.foo bar",
            "123invalid",
            "requests..adapters",
            ".requests",
            "requests.",
            "requests/adapters",
            "requests-extra",
            "a" * 257,
            "requésts",
        ):
            with self.subTest(bad_mod=bad_mod):
                face = copy.deepcopy(_sample_python_face())
                face["usage"]["imported_modules"] = [bad_mod]
                face["content_digest"] = compute_content_digest(face)
                with self.assertRaises(UsageFaceValidationError):
                    validate_usage_face_v1(face)

        # Valid strict dotted identifiers up to 256 chars are accepted
        face_ok = copy.deepcopy(_sample_python_face())
        face_ok["usage"]["imported_modules"] = [
            "requests",
            "requests.adapters",
            "_internal.mod_2",
            "a" * 256,
        ]
        face_ok["content_digest"] = compute_content_digest(face_ok)
        validated = validate_usage_face_v1(face_ok)
        self.assertEqual(len(validated["usage"]["imported_modules"]), 4)

    def test_rejects_duplicate_json_keys(self) -> None:
        raw = '{"schema_version":"lapisa.usage-face/v1","schema_version":"lapisa.usage-face/v1"}'
        with self.assertRaises(UsageFaceValidationError):
            validate_usage_face_v1(raw)

    def test_validate_git_sha_blocks_flag_injection(self) -> None:
        for bad in ("--output=/tmp/pwn", "-x", "abc", "g" * 40, "a" * 41, "dead beef"):
            with self.subTest(bad=bad):
                with self.assertRaises(UsageFaceValidationError):
                    validate_git_sha(bad, field_name="base_sha")
        self.assertEqual(validate_git_sha("ABCDEF1234", field_name="sha"), "abcdef1234")
        with self.assertRaises(UsageFaceValidationError):
            validate_git_sha("abcdef1", field_name="head_sha", require_full_40=True)

    def test_write_usage_face_file_refuses_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_target = root / "real.json"
            real_target.write_text("original", encoding="utf-8")
            link_file = root / "link.json"
            os.symlink(real_target, link_file)

            with self.assertRaises(UsageFaceValidationError):
                write_usage_face_file(link_file, "{}")
            self.assertEqual(real_target.read_text(encoding="utf-8"), "original")

            real_dir = root / "real_dir"
            real_dir.mkdir()
            link_dir = root / "link_dir"
            os.symlink(real_dir, link_dir)

            with self.assertRaises(UsageFaceValidationError):
                write_usage_face_file(link_dir / "face.json", "{}")
            with self.assertRaises(UsageFaceValidationError):
                ensure_safe_out_dir(link_dir)

            ok_file = root / "sub" / "ok.json"
            write_usage_face_file(ok_file, json.dumps({"ok": True}))
            self.assertEqual(json.loads(ok_file.read_text(encoding="utf-8")), {"ok": True})


if __name__ == "__main__":
    unittest.main()
