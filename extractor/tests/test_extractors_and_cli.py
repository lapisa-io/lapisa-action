"""End-to-end tests for Python, npm, Go extractors, CLI subcommands, and security pins."""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from lapisa_extract.cli import extract_usage_face, main as cli_main, read_git_pr_diff
from lapisa_extract.go_scan import scan_go_usage
from lapisa_extract.npm_scan import scan_npm_usage
from lapisa_extract.py_scan import _PYPI_IMPORT_ALIASES, resolve_import_names, scan_python_usage
from lapisa_extract.schema import (
    BATCH_SCHEMA_VERSION,
    SCHEMA_VERSION,
    DiffSizeLimitExceededError,
    compute_content_digest,
    dump_usage_face_v1,
    validate_usage_face_v1,
)

HEAD_SHA = "a" * 40
BASE_SHA = "b" * 40
SECRET_MARKER = "SUPER_SECRET_API_KEY_DO_NOT_EGRESS_987654321"


def _git(repo: Path, *args: str) -> str:
    env = dict(os.environ)
    env.update(
        {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
    )
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    return proc.stdout.strip()


class ExtractorTests(unittest.TestCase):
    def test_python_static_extraction_and_zero_leakage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "app").mkdir()
            (repo / "pyproject.toml").write_text('[project]\nname = "demo"\n', encoding="utf-8")
            (repo / "app" / "client.py").write_text(
                f'''\
import requests as req
from yaml import safe_load

TOKEN = "{SECRET_MARKER}"

def fetch(url: str):
    sess = req.Session()
    return sess.get(url, headers={{"Authorization": TOKEN}})
''',
                encoding="utf-8",
            )

            face = extract_usage_face(
                repo,
                "python",
                "requests",
                manifest_path="pyproject.toml",
                from_version="2.31.0",
                to_version="2.32.3",
                head_sha=HEAD_SHA,
            )
            raw_json = dump_usage_face_v1(face)
            validate_usage_face_v1(raw_json)

            self.assertEqual(face["usage"]["imported_modules"], ["requests"])
            symbols = {u["symbol"] for u in face["usage"]["symbol_uses"]}
            self.assertIn("requests.Session", symbols)
            self.assertIn("requests.Session.get", symbols)
            self.assertTrue(face["coverage"]["complete"])
            self.assertEqual(face["coverage"]["blind_spots"], [])
            # Zero secret or absolute path leakage
            self.assertNotIn(SECRET_MARKER, raw_json)
            self.assertNotIn(str(repo), raw_json)

            # Curated alias PyYAML -> yaml
            yaml_face = extract_usage_face(repo, "python", "PyYAML", head_sha=HEAD_SHA)
            self.assertEqual(yaml_face["usage"]["imported_modules"], ["yaml"])
            self.assertIn(
                "yaml.safe_load",
                {u["symbol"] for u in yaml_face["usage"]["symbol_uses"]},
            )

    def test_python_fails_closed_on_dynamic_and_syntax_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "dyn.py").write_text(
                "import importlib\nimport requests\n"
                "m = importlib.import_module(name)\n"
                "fn = getattr(requests, op)\n",
                encoding="utf-8",
            )
            (repo / "broken.py").write_text("def nope(:\n", encoding="utf-8")

            face = extract_usage_face(repo, "python", "requests", head_sha=HEAD_SHA)
            validate_usage_face_v1(face)
            self.assertFalse(face["coverage"]["complete"])
            self.assertIn("python:dynamic-sites", face["coverage"]["blind_spots"])
            self.assertIn("python:unparseable-files", face["coverage"]["blind_spots"])
            self.assertIn("broken.py", face["usage"]["opaque_files"])
            kinds = {d["kind"] for d in face["usage"]["dynamic_sites"]}
            self.assertIn("import_module", kinds)
            self.assertIn("getattr", kinds)

    def test_python_two_pass_late_import_and_shadowing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "late.py").write_text(
                """\
def early_caller():
    return req.get("https://example.com")

def shadowed_param(req):
    return req.param_should_not_appear()

def shadowed_local():
    req = object()
    return req.local_should_not_appear()

def shadowed_comp(items):
    return [req.comp_should_not_appear() for req in items]

import requests as req
""",
                encoding="utf-8",
            )

            face = extract_usage_face(repo, "python", "requests", head_sha=HEAD_SHA)
            validate_usage_face_v1(face)
            self.assertTrue(face["coverage"]["complete"])
            self.assertEqual(face["usage"]["imported_modules"], ["requests"])
            symbols = {u["symbol"] for u in face["usage"]["symbol_uses"]}
            self.assertIn("requests.get", symbols)
            self.assertNotIn("requests.param_should_not_appear", symbols)
            self.assertNotIn("requests.local_should_not_appear", symbols)
            self.assertNotIn("requests.comp_should_not_appear", symbols)

    def test_python_blocks_non_identifier_dynamic_import_and_detects_builtins_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "bad_mod.py").write_text(
                """\
import importlib
importlib.import_module("bad\\nsecret")
importlib.import_module("requests.leak\\nsecret")
__import__("requests.not valid!")
""",
                encoding="utf-8",
            )
            face = extract_usage_face(repo, "python", "requests", head_sha=HEAD_SHA)
            raw = dump_usage_face_v1(face)
            validate_usage_face_v1(raw)
            self.assertEqual(face["usage"]["imported_modules"], [])
            self.assertNotIn("secret", raw)
            self.assertNotIn("not valid!", raw)
            self.assertFalse(face["coverage"]["complete"])
            kinds = {d["kind"] for d in face["usage"]["dynamic_sites"]}
            self.assertIn("import_module", kinds)
            self.assertIn("dunder_import", kinds)

        # Qualified and aliased builtins.getattr / builtins.__import__ / aliased import_module
        cases = [
            (
                "builtins_getattr",
                'import builtins\nimport requests\nbuiltins.getattr(requests, "get")\n',
                "getattr",
            ),
            (
                "aliased_b_getattr",
                'import builtins as b\nimport requests\nb.getattr(requests, "post")\n',
                "getattr",
            ),
            (
                "from_builtins_getattr_as_g",
                'from builtins import getattr as g\nimport requests\ng(requests, "put")\n',
                "getattr",
            ),
            (
                "builtins_dunder_import",
                'import builtins\nbuiltins.__import__("requests")\n',
                "dunder_import",
            ),
            (
                "aliased_b_dunder_import",
                'import builtins as b\nb.__import__(mod_name)\n',
                "dunder_import",
            ),
            (
                "aliased_import_module",
                'from importlib import import_module as im\nim("requests")\n',
                "import_module",
            ),
        ]
        for label, code, expected_kind in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "evasion.py").write_text(code, encoding="utf-8")
                face = extract_usage_face(repo, "python", "requests", head_sha=HEAD_SHA)
                validate_usage_face_v1(face)
                self.assertFalse(face["coverage"]["complete"])
                self.assertIn("python:dynamic-sites", face["coverage"]["blind_spots"])
                self.assertIn(expected_kind, {d["kind"] for d in face["usage"]["dynamic_sites"]})

    def test_npm_js_escapes_compact_esm_and_template_literal_expressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "app.js").write_text(
                r'''const lodash = require("\x6codash");
import{get,merge as m}from"\u006codash";
import*as ns from"\u{6c}odash";
export{chunk}from"lodash";
const msg = `hello ${lodash.get(x, "a")} and ${ns.pick({ k: "}" }, `inner ${lodash.merge(a, b)}`)} static lodash.fakeInTemplate()`;
''',
                encoding="utf-8",
            )
            face = extract_usage_face(repo, "npm", "lodash", head_sha=HEAD_SHA)
            validate_usage_face_v1(face)
            self.assertTrue(face["coverage"]["complete"])
            self.assertEqual(face["usage"]["imported_specifiers"], ["lodash"])
            named = {(n["name"], n["kind"]) for n in face["usage"]["named_imports"]}
            self.assertIn(("get", "import"), named)
            self.assertIn(("merge", "import"), named)
            self.assertIn(("chunk", "export_from"), named)
            members = {m["member"] for m in face["usage"]["member_accesses"]}
            self.assertIn("get", members)
            self.assertIn("pick", members)
            self.assertIn("merge", members)
            self.assertNotIn("fakeInTemplate", members)

            # Unrecognized non-standard JS escape fails closed
            (repo / "bad_escape.js").write_text(
                r'const x = require("\lodash");' + "\n", encoding="utf-8"
            )
            esc_face = extract_usage_face(repo, "npm", "lodash", head_sha=HEAD_SHA)
            validate_usage_face_v1(esc_face)
            self.assertFalse(esc_face["coverage"]["complete"])
            self.assertIn("npm:escaped-specifier", esc_face["coverage"]["blind_spots"])
            self.assertGreaterEqual(esc_face["usage"]["opaque_dynamic_count"], 1)

    def test_go_raw_string_grouped_opening_line_crossline_selectors_and_monorepo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "a").mkdir()
            (repo / "b").mkdir()
            (repo / "a" / "go.mod").write_text(
                "module example.com/a\n\ngo 1.22\n\nrequire github.com/pkg/errors v0.9.1\n",
                encoding="utf-8",
            )
            (repo / "a" / "raw.go").write_text(
                "package a\n\n"
                "import `github.com/pkg/errors`\n\n"
                "func f(err error) error {\n"
                "    return errors.\n"
                "        Wrap(err, \"boom\")\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "b" / "go.mod").write_text(
                "module example.com/b\n\ngo 1.22\n\nrequire github.com/pkg/errors v0.9.1\n",
                encoding="utf-8",
            )
            (repo / "b" / "grouped.go").write_text(
                "package b\n\n"
                'import ( "github.com/pkg/errors"\n'
                '    "fmt"\n'
                ")\n\n"
                "func g() error {\n"
                '    _ = fmt.Sprint("ok")\n'
                '    return errors . New("fail")\n'
                "}\n",
                encoding="utf-8",
            )

            face_a = extract_usage_face(
                repo, "go", "github.com/pkg/errors", manifest_path="a/go.mod", head_sha=HEAD_SHA
            )
            validate_usage_face_v1(face_a)
            self.assertEqual(face_a["repo"]["root_scope"], "a")
            self.assertTrue(face_a["coverage"]["complete"])
            self.assertEqual(face_a["usage"]["imported_packages"], ["github.com/pkg/errors"])
            self.assertEqual(
                {(g["pkg"], g["name"]) for g in face_a["usage"]["used_grains"]},
                {("github.com/pkg/errors", "Wrap")},
            )

            face_b = extract_usage_face(
                repo, "go", "github.com/pkg/errors", manifest_path="b/go.mod", head_sha=HEAD_SHA
            )
            validate_usage_face_v1(face_b)
            self.assertEqual(face_b["repo"]["root_scope"], "b")
            self.assertTrue(face_b["coverage"]["complete"])
            self.assertEqual(face_b["usage"]["imported_packages"], ["github.com/pkg/errors"])
            self.assertEqual(
                {(g["pkg"], g["name"]) for g in face_b["usage"]["used_grains"]},
                {("github.com/pkg/errors", "New")},
            )

            # End-to-end PR diff with both nested go.mod files produces 2 independent faces
            diff_file = repo / "monorepo.diff"
            diff_file.write_text(
                """\
diff --git a/a/go.mod b/a/go.mod
--- a/a/go.mod
+++ b/a/go.mod
@@ -4,1 +4,1 @@
-require github.com/pkg/errors v0.8.1
+require github.com/pkg/errors v0.9.1
diff --git a/b/go.mod b/b/go.mod
--- a/b/go.mod
+++ b/b/go.mod
@@ -4,1 +4,1 @@
-require github.com/pkg/errors v0.8.0
+require github.com/pkg/errors v0.9.1
""",
                encoding="utf-8",
            )
            out_dir = repo / "out-mono"
            rc = cli_main(
                [
                    "pr",
                    "--repo",
                    str(repo),
                    "--diff-file",
                    str(diff_file),
                    "--head-sha",
                    HEAD_SHA,
                    "--out-dir",
                    str(out_dir),
                ]
            )
            self.assertEqual(rc, 0)
            manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["extracted"], 2)
            self.assertEqual(
                {f["manifest_path"] for f in manifest["faces"]},
                {"a/go.mod", "b/go.mod"},
            )

    def test_npm_static_extraction_comments_strings_and_dynamic_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "src").mkdir()
            (repo / "package.json").write_text(
                json.dumps({"name": "web", "scripts": {"lint": "eslint ."}}),
                encoding="utf-8",
            )
            (repo / "src" / "index.ts").write_text(
                f'''\
// import {{ fakeFromComment }} from "lodash";
/* require("lodash").fakeBlock */
import _, {{ debounce as deb, throttle }} from "lodash";
import get from "lodash/get";
export {{ merge }} from "lodash";
const {{ cloneDeep, pick: pickFn }} = require("lodash");

const secret = "{SECRET_MARKER}";
const msg = "_.notARealAccess()";
const out = _.chunk([1, 2, 3], 2);
const val = get({{ a: 1 }}, "a");
''',
                encoding="utf-8",
            )

            face = extract_usage_face(
                repo,
                "npm",
                "lodash",
                manifest_path="package.json",
                from_version="4.17.20",
                to_version="4.17.21",
                head_sha=HEAD_SHA,
            )
            raw_json = dump_usage_face_v1(face)
            validate_usage_face_v1(raw_json)

            self.assertEqual(face["usage"]["imported_specifiers"], ["lodash", "lodash/get"])
            named = {(n["name"], n["kind"]) for n in face["usage"]["named_imports"]}
            self.assertIn(("debounce", "import"), named)
            self.assertIn(("throttle", "import"), named)
            self.assertIn(("merge", "export_from"), named)
            self.assertIn(("cloneDeep", "cjs_require"), named)
            self.assertIn(("pick", "cjs_require"), named)
            self.assertNotIn(("fakeFromComment", "import"), named)

            members = {m["member"] for m in face["usage"]["member_accesses"]}
            self.assertIn("chunk", members)
            self.assertNotIn("notARealAccess", members)
            self.assertNotIn("fakeBlock", members)
            self.assertTrue(face["coverage"]["complete"])
            self.assertNotIn(SECRET_MARKER, raw_json)
            self.assertNotIn(str(repo), raw_json)

            # Dynamic require fails closed
            (repo / "src" / "dyn.js").write_text(
                "const mod = require(dynamicName);\nconst p = import(`./plugins/${x}`);\n",
                encoding="utf-8",
            )
            dyn_face = extract_usage_face(repo, "npm", "lodash", head_sha=HEAD_SHA)
            validate_usage_face_v1(dyn_face)
            self.assertFalse(dyn_face["coverage"]["complete"])
            self.assertGreaterEqual(dyn_face["usage"]["opaque_dynamic_count"], 2)
            self.assertIn("npm:dynamic-require", dyn_face["coverage"]["blind_spots"])
            self.assertIn("npm:dynamic-import", dyn_face["coverage"]["blind_spots"])

    def test_go_static_extraction_and_dot_import_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "go.mod").write_text(
                "module example.com/demo\n\ngo 1.22\n\n"
                "require github.com/stretchr/testify v1.9.0\n",
                encoding="utf-8",
            )
            (repo / "main.go").write_text(
                f'''\
package main

// import "github.com/stretchr/testify/mock"
import (
	"testing"
	asrt "github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const secret = "{SECRET_MARKER}"
const fake = "asrt.FakeInString()"

func Check(t *testing.T) {{
	asrt.Equal(t, 1, 1)
	require.NoError(t, nil)
}}
''',
                encoding="utf-8",
            )

            face = extract_usage_face(
                repo,
                "go",
                "github.com/stretchr/testify",
                manifest_path="go.mod",
                from_version="v1.8.4",
                to_version="v1.9.0",
                head_sha=HEAD_SHA,
            )
            raw_json = dump_usage_face_v1(face)
            validate_usage_face_v1(raw_json)

            self.assertEqual(
                face["usage"]["imported_packages"],
                [
                    "github.com/stretchr/testify/assert",
                    "github.com/stretchr/testify/require",
                ],
            )
            grains = {(g["pkg"], g["name"]) for g in face["usage"]["used_grains"]}
            self.assertIn(("github.com/stretchr/testify/assert", "Equal"), grains)
            self.assertIn(("github.com/stretchr/testify/require", "NoError"), grains)
            self.assertNotIn(("github.com/stretchr/testify/assert", "FakeInString"), grains)
            self.assertTrue(face["coverage"]["complete"])
            self.assertNotIn(SECRET_MARKER, raw_json)
            self.assertNotIn(str(repo), raw_json)

            # Dot import fails closed
            (repo / "dot_test.go").write_text(
                'package main\nimport . "github.com/stretchr/testify/assert"\n',
                encoding="utf-8",
            )
            dot_face = extract_usage_face(
                repo, "go", "github.com/stretchr/testify", manifest_path="go.mod", head_sha=HEAD_SHA
            )
            validate_usage_face_v1(dot_face)
            self.assertFalse(dot_face["coverage"]["complete"])
            self.assertIn("go:dot-imports", dot_face["coverage"]["blind_spots"])
            self.assertEqual(len(dot_face["usage"]["dot_imports"]), 1)

    def test_escaping_symlink_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as tmp:
            outside_file = Path(outer) / "secret.py"
            outside_file.write_text(f"import requests\nX = '{SECRET_MARKER}'\n", encoding="utf-8")
            repo = Path(tmp)
            os.symlink(outside_file, repo / "escaped.py")

            face = extract_usage_face(repo, "python", "requests", head_sha=HEAD_SHA)
            raw = dump_usage_face_v1(face)
            validate_usage_face_v1(raw)
            self.assertFalse(face["coverage"]["complete"])
            self.assertIn("python:symlink-gap", face["coverage"]["blind_spots"])
            self.assertIn("escaped.py", face["usage"]["opaque_files"])
            self.assertEqual(face["usage"]["imported_modules"], [])
            self.assertNotIn(SECRET_MARKER, raw)

    def test_python_resolve_import_names_pep503_canonical_aliases(self) -> None:
        # All alias keys must be PEP 503 canonical (lowercase, [-_.]+ -> -)
        for key in _PYPI_IMPORT_ALIASES:
            self.assertEqual(key, re.sub(r"[-_.]+", "-", key).lower())

        for variant in ("ruamel.yaml", "ruamel-yaml", "Ruamel_YAML", "ruamel..yaml"):
            with self.subTest(package=variant):
                self.assertIn("ruamel", resolve_import_names(variant))
        self.assertIn("dateutil", resolve_import_names("python_dateutil"))
        self.assertIn("sklearn", resolve_import_names("scikit_learn"))

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "cfg.py").write_text(
                "from ruamel.yaml import YAML\n"
                "def parse(raw):\n"
                "    y = YAML()\n"
                "    return y.load(raw)\n",
                encoding="utf-8",
            )
            for pkg in ("ruamel.yaml", "ruamel-yaml"):
                with self.subTest(extract_pkg=pkg):
                    face = extract_usage_face(repo, "python", pkg, head_sha=HEAD_SHA)
                    validate_usage_face_v1(face)
                    self.assertTrue(face["coverage"]["complete"])
                    self.assertEqual(face["usage"]["imported_modules"], ["ruamel.yaml"])
                    symbols = {u["symbol"] for u in face["usage"]["symbol_uses"]}
                    self.assertIn("ruamel.yaml.YAML", symbols)
                    self.assertIn("ruamel.yaml.YAML.load", symbols)

    def test_go_implicit_pkg_name_mismatch_fails_closed_but_blank_import_stays_complete(
        self,
    ) -> None:
        # Implicit default identifier ("go") has zero selector matches because the
        # package actually declares `package jsoniter` -> must fail closed.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "go.mod").write_text(
                "module example.com/app\n\ngo 1.22\n\n"
                "require github.com/json-iterator/go v1.1.12\n",
                encoding="utf-8",
            )
            (repo / "main.go").write_text(
                'package main\n\n'
                'import "github.com/json-iterator/go"\n\n'
                "func encode(v any) ([]byte, error) {\n"
                "    return jsoniter.Marshal(v)\n"
                "}\n",
                encoding="utf-8",
            )
            face = extract_usage_face(
                repo,
                "go",
                "github.com/json-iterator/go",
                manifest_path="go.mod",
                head_sha=HEAD_SHA,
            )
            validate_usage_face_v1(face)
            self.assertEqual(
                face["usage"]["imported_packages"], ["github.com/json-iterator/go"]
            )
            self.assertFalse(face["coverage"]["complete"])
            self.assertIn("go:implicit-pkg-name", face["coverage"]["blind_spots"])

        # Blank `_` import MUST NOT trigger go:implicit-pkg-name
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "go.mod").write_text(
                "module example.com/app\n\ngo 1.22\n\n"
                "require github.com/json-iterator/go v1.1.12\n",
                encoding="utf-8",
            )
            (repo / "init.go").write_text(
                'package main\n\nimport _ "github.com/json-iterator/go"\n',
                encoding="utf-8",
            )
            blank_face = extract_usage_face(
                repo,
                "go",
                "github.com/json-iterator/go",
                manifest_path="go.mod",
                head_sha=HEAD_SHA,
            )
            validate_usage_face_v1(blank_face)
            self.assertTrue(blank_face["coverage"]["complete"])
            self.assertNotIn("go:implicit-pkg-name", blank_face["coverage"]["blind_spots"])

        # Explicit alias resolves selectors cleanly and stays complete
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "go.mod").write_text(
                "module example.com/app\n\ngo 1.22\n\n"
                "require github.com/json-iterator/go v1.1.12\n",
                encoding="utf-8",
            )
            (repo / "aliased.go").write_text(
                'package main\n\n'
                'import jsoniter "github.com/json-iterator/go"\n\n'
                "func encode(v any) ([]byte, error) {\n"
                "    return jsoniter.Marshal(v)\n"
                "}\n",
                encoding="utf-8",
            )
            aliased_face = extract_usage_face(
                repo,
                "go",
                "github.com/json-iterator/go",
                manifest_path="go.mod",
                head_sha=HEAD_SHA,
            )
            validate_usage_face_v1(aliased_face)
            self.assertTrue(aliased_face["coverage"]["complete"])
            self.assertEqual(
                {(g["pkg"], g["name"]) for g in aliased_face["usage"]["used_grains"]},
                {("github.com/json-iterator/go", "Marshal")},
            )


class CliAndSecurityTests(unittest.TestCase):
    def test_read_git_pr_diff_uses_merge_base_on_diverged_branches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            _git(repo, "init")
            (repo / "requirements.txt").write_text(
                "requests==2.31.0\nPyYAML==6.0.0\n", encoding="utf-8"
            )
            (repo / "app.py").write_text(
                "import requests\nrequests.get('https://example.com')\n", encoding="utf-8"
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "common ancestor")
            ancestor_sha = _git(repo, "rev-parse", "HEAD")

            # Advance base branch with an unrelated PyYAML bump after PR branched off
            (repo / "requirements.txt").write_text(
                "requests==2.31.0\nPyYAML==6.0.2\n", encoding="utf-8"
            )
            _git(repo, "add", "requirements.txt")
            _git(repo, "commit", "-m", "base advances pyyaml")
            base_sha = _git(repo, "rev-parse", "HEAD")

            # Create PR branch from common ancestor and bump only requests
            _git(repo, "checkout", "-b", "pr-branch", ancestor_sha)
            (repo / "requirements.txt").write_text(
                "requests==2.32.3\nPyYAML==6.0.0\n", encoding="utf-8"
            )
            _git(repo, "add", "requirements.txt")
            _git(repo, "commit", "-m", "pr bumps requests")
            head_sha = _git(repo, "rev-parse", "HEAD")

            diff_text = read_git_pr_diff(repo, base_sha, head_sha)
            self.assertIn("requests==2.32.3", diff_text)
            self.assertNotIn("PyYAML==6.0.2", diff_text)

            out_dir = root / "out-diverged"
            rc = cli_main(
                [
                    "pr",
                    "--repo",
                    str(repo),
                    "--base-sha",
                    base_sha,
                    "--head-sha",
                    head_sha,
                    "--out-dir",
                    str(out_dir),
                ]
            )
            self.assertEqual(rc, 0)
            manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["extracted"], 1)
            self.assertEqual(
                [(f["package"], f["from_version"], f["to_version"]) for f in manifest["faces"]],
                [("requests", "2.31.0", "2.32.3")],
            )
    def test_cli_pr_multi_ecosystem_and_code_only_noop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            _git(repo, "init")
            (repo / "pyproject.toml").write_text(
                '[project]\nname = "demo"\ndependencies = [\n  "requests==2.31.0",\n]\n',
                encoding="utf-8",
            )
            (repo / "package.json").write_text(
                '{\n  "name": "demo",\n  "dependencies": {\n    "lodash": "4.17.20"\n  }\n}\n',
                encoding="utf-8",
            )
            (repo / "go.mod").write_text(
                "module example.com/demo\n\ngo 1.22\n\n"
                "require (\n\tgithub.com/stretchr/testify v1.8.4\n)\n",
                encoding="utf-8",
            )
            (repo / "app.py").write_text("import requests\nrequests.get('https://example.com')\n", encoding="utf-8")
            (repo / "index.js").write_text('import { debounce } from "lodash";\n', encoding="utf-8")
            (repo / "main.go").write_text(
                'package main\nimport "github.com/stretchr/testify/assert"\nfunc f(){ assert.True(nil, true) }\n',
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")

            # Commit 1: code-only change -> extracted == 0, exit 0
            (repo / "app.py").write_text(
                "import requests\nrequests.post('https://example.com')\n", encoding="utf-8"
            )
            _git(repo, "add", "app.py")
            _git(repo, "commit", "-m", "code only")
            code_only_sha = _git(repo, "rev-parse", "HEAD")

            out_noop = root / "out-noop"
            rc = cli_main(
                [
                    "pr",
                    "--repo",
                    str(repo),
                    "--base-sha",
                    base_sha,
                    "--head-sha",
                    code_only_sha,
                    "--out-dir",
                    str(out_noop),
                ]
            )
            self.assertEqual(rc, 0)
            manifest_noop = json.loads((out_noop / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest_noop["schema_version"], BATCH_SCHEMA_VERSION)
            self.assertEqual(manifest_noop["extracted"], 0)
            self.assertEqual(manifest_noop["faces"], [])

            # Commit 2: multi-ecosystem dependency bumps
            (repo / "pyproject.toml").write_text(
                '[project]\nname = "demo"\ndependencies = [\n  "requests==2.32.3",\n]\n',
                encoding="utf-8",
            )
            (repo / "package.json").write_text(
                '{\n  "name": "demo",\n  "dependencies": {\n    "lodash": "4.17.21"\n  }\n}\n',
                encoding="utf-8",
            )
            (repo / "go.mod").write_text(
                "module example.com/demo\n\ngo 1.22\n\n"
                "require (\n\tgithub.com/stretchr/testify v1.9.0\n)\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "bump deps")
            head_sha = _git(repo, "rev-parse", "HEAD")

            out_pr = root / "out-pr"
            rc2 = cli_main(
                [
                    "pr",
                    "--repo",
                    str(repo),
                    "--base-sha",
                    base_sha,
                    "--head-sha",
                    head_sha,
                    "--out-dir",
                    str(out_pr),
                ]
            )
            self.assertEqual(rc2, 0)
            manifest = json.loads((out_pr / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["extracted"], 3)
            self.assertEqual(manifest["total_detected"], 3)
            self.assertFalse(manifest["truncated"])
            ecos = {f["ecosystem"] for f in manifest["faces"]}
            self.assertEqual(ecos, {"python", "npm", "go"})
            for entry in manifest["faces"]:
                face_data = json.loads((out_pr / entry["file"]).read_text(encoding="utf-8"))
                validate_usage_face_v1(face_data)
                self.assertEqual(face_data["schema_version"], SCHEMA_VERSION)
                self.assertEqual(face_data["content_digest"], entry["content_digest"])
                self.assertEqual(face_data["content_digest"], compute_content_digest(face_data))

    def test_cli_single_and_security_pins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "a.py").write_text("import requests\nrequests.get('x')\n", encoding="utf-8")

            # Single target happy path
            out_file = root / "face.json"
            rc = cli_main(
                [
                    "single",
                    "python",
                    "requests",
                    "--repo",
                    str(repo),
                    "--head-sha",
                    HEAD_SHA,
                    "--out",
                    str(out_file),
                ]
            )
            self.assertEqual(rc, 0)
            validate_usage_face_v1(out_file.read_text(encoding="utf-8"))

            # Security pin 1: flag injection in --base-sha
            rc_flag = cli_main(
                [
                    "pr",
                    "--repo",
                    str(repo),
                    "--base-sha=--output=/tmp/pwn",
                    "--head-sha",
                    HEAD_SHA,
                    "--out-dir",
                    str(root / "out1"),
                ]
            )
            self.assertNotEqual(rc_flag, 0)

            # Security pin 2: symlink --out-dir refused
            real_dir = root / "real_out"
            real_dir.mkdir()
            sym_dir = root / "sym_out"
            os.symlink(real_dir, sym_dir)
            diff_file = root / "empty.diff"
            diff_file.write_text("", encoding="utf-8")
            rc_sym_dir = cli_main(
                [
                    "pr",
                    "--repo",
                    str(repo),
                    "--diff-file",
                    str(diff_file),
                    "--head-sha",
                    HEAD_SHA,
                    "--out-dir",
                    str(sym_dir),
                ]
            )
            self.assertNotEqual(rc_sym_dir, 0)

            # Security pin 3: symlink --out refused
            real_file = root / "real_face.json"
            real_file.write_text("keep", encoding="utf-8")
            sym_file = root / "sym_face.json"
            os.symlink(real_file, sym_file)
            rc_sym_file = cli_main(
                [
                    "single",
                    "python",
                    "requests",
                    "--repo",
                    str(repo),
                    "--head-sha",
                    HEAD_SHA,
                    "--out",
                    str(sym_file),
                ]
            )
            self.assertNotEqual(rc_sym_file, 0)
            self.assertEqual(real_file.read_text(encoding="utf-8"), "keep")

    def test_streaming_git_diff_cap_terminates_and_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            _git(repo, "init")
            (repo / "big.txt").write_text("base\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")

            # Commit ~256 KiB diff
            (repo / "big.txt").write_text(("x" * 1024 + "\n") * 256, encoding="utf-8")
            _git(repo, "add", "big.txt")
            _git(repo, "commit", "-m", "big")
            head_sha = _git(repo, "rev-parse", "HEAD")

            with self.assertRaises(DiffSizeLimitExceededError):
                read_git_pr_diff(repo, base_sha, head_sha, max_bytes=1024)

            # CLI returns exit code 2 cleanly on DiffSizeLimitExceededError
            with mock.patch("lapisa_extract.cli.MAX_GIT_DIFF_BYTES", 1024):
                with mock.patch(
                    "lapisa_extract.cli.read_git_pr_diff",
                    side_effect=lambda r, b, h: read_git_pr_diff(r, b, h, max_bytes=1024),
                ):
                    rc = cli_main(
                        [
                            "pr",
                            "--repo",
                            str(repo),
                            "--base-sha",
                            base_sha,
                            "--head-sha",
                            head_sha,
                            "--out-dir",
                            str(root / "out-cap"),
                        ]
                    )
                    self.assertEqual(rc, 2)

    def test_early_file_count_budget_stops_os_walk_lazily(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            # Create 10 directories with 1 file of each language in each directory
            for i in range(10):
                sub = repo / f"d{i:02d}"
                sub.mkdir()
                (sub / "mod.py").write_text("import requests\n", encoding="utf-8")
                (sub / "mod.js").write_text('import _ from "lodash";\n', encoding="utf-8")
                (sub / "mod.go").write_text(
                    'package p\nimport "github.com/pkg/errors"\n', encoding="utf-8"
                )

            real_walk = os.walk

            for label, fn, pkg, tag in (
                ("python", scan_python_usage, "requests", "python:scan-budget-exhausted"),
                ("npm", scan_npm_usage, "lodash", "npm:scan-budget-exhausted"),
                ("go", scan_go_usage, "github.com/pkg/errors", "go:scan-budget-exhausted"),
            ):
                walked_dirs: list[str] = []

                def _counting_walk(*args, **kwargs):
                    for item in real_walk(*args, **kwargs):
                        walked_dirs.append(item[0])
                        yield item

                with self.subTest(scanner=label):
                    # Patch os.walk inside each scanner's module
                    target_mod = {
                        "python": "lapisa_extract.py_scan.os.walk",
                        "npm": "lapisa_extract.npm_scan.os.walk",
                        "go": "lapisa_extract.go_scan.os.walk",
                    }[label]
                    with mock.patch(target_mod, side_effect=_counting_walk):
                        # For npm, patch _scan_tool_face_hits so we only count the source walk
                        if label == "npm":
                            with mock.patch(
                                "lapisa_extract.npm_scan._scan_tool_face_hits",
                                return_value=0,
                            ):
                                usage, coverage, _ = fn(repo, pkg, max_files=2)
                        else:
                            usage, coverage, _ = fn(repo, pkg, max_files=2)

                    self.assertEqual(usage["files_scanned"], 2)
                    self.assertTrue(coverage["scan_budget_hit"])
                    self.assertFalse(coverage["complete"])
                    self.assertIn(tag, coverage["blind_spots"])
                    # Must have stopped early without walking all 10 subdirectories!
                    self.assertLess(len(walked_dirs), 6)

    def test_workflows_oidc_sha_resolution_and_immutable_pinning(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        workflows = [
            repo_root / ".github" / "workflows" / "review.yml",
            repo_root / ".github" / "workflows" / "extract-face.yml",
        ]
        expected_sha = "0123456789abcdef0123456789abcdef01234567"

        def _fake_jwt(claims: dict) -> str:
            hdr = base64.urlsafe_b64encode(b'{"alg":"RS256"}').decode().rstrip("=")
            body = (
                base64.urlsafe_b64encode(json.dumps(claims).encode("utf-8"))
                .decode()
                .rstrip("=")
            )
            return f"{hdr}.{body}.sig"

        for wf_path in workflows:
            with self.subTest(workflow=wf_path.name):
                text = wf_path.read_text(encoding="utf-8")
                # Must NOT contain broken piped-heredoc or mutable main fallback
                self.assertNotIn("| python3 -I - <<'PY'", text)
                self.assertNotIn('lapisa_ref="main"', text)
                # Must enforce job timeout and support explicit 40-hex action-ref fallback
                self.assertIn("timeout-minutes: 5", text)
                self.assertIn("action-ref:", text)
                # Every curl invocation must enforce explicit connect & max timeouts
                curl_calls = re.findall(r"curl\b(?:[^\n]*\\\n)*[^\n]*", text)
                self.assertGreaterEqual(len(curl_calls), 3)
                for call in curl_calls:
                    self.assertIn("--connect-timeout 10", call)
                    self.assertIn("--max-time 30", call)
                if wf_path.name == "review.yml":
                    self.assertIn("merge-base", text)
                    self.assertIn("--filter=blob:none --no-tags", text)

                # Extract the actual REF_OIDC_TOK python3 -I -c '...' snippet and execute it
                m = re.search(
                    r"REF_OIDC_TOK=\"\$\{ref_oidc_tok\}\" python3 -I -c '(?P<code>.*?)'\)\"",
                    text,
                    re.DOTALL,
                )
                self.assertIsNotNone(m, f"missing REF_OIDC_TOK python3 -I -c block in {wf_path.name}")
                assert m is not None
                # Unindent YAML block scalar base indent (10 spaces)
                py_code = "\n".join(
                    line[10:] if line.startswith(" " * 10) else line
                    for line in m.group("code").splitlines()
                )

                good_tok = _fake_jwt(
                    {
                        "job_workflow_ref": (
                            f"lapisa-io/lapisa-action/.github/workflows/{wf_path.name}@{expected_sha}"
                        )
                    }
                )
                proc_ok = subprocess.run(
                    ["python3", "-I", "-c", py_code],
                    env={**os.environ, "REF_OIDC_TOK": good_tok},
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(proc_ok.stdout.strip(), expected_sha)

                # Mutable @main ref in OIDC claim MUST yield empty string
                main_tok = _fake_jwt(
                    {
                        "job_workflow_ref": (
                            f"lapisa-io/lapisa-action/.github/workflows/{wf_path.name}@main"
                        )
                    }
                )
                proc_main = subprocess.run(
                    ["python3", "-I", "-c", py_code],
                    env={**os.environ, "REF_OIDC_TOK": main_tok},
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(proc_main.stdout.strip(), "")

                # Malformed token MUST yield empty string cleanly
                proc_bad = subprocess.run(
                    ["python3", "-I", "-c", py_code],
                    env={**os.environ, "REF_OIDC_TOK": "not-a-jwt"},
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(proc_bad.stdout.strip(), "")


if __name__ == "__main__":
    unittest.main()
