"""Unit tests for pure-stdlib PR unified-diff manifest target detection."""

from __future__ import annotations

import unittest

from lapisa_extract.manifest_diff import ManifestDiffTarget, parse_pr_diff_targets


class ManifestDiffTests(unittest.TestCase):
    def test_multi_ecosystem_diff_auto_detection(self) -> None:
        diff = """\
diff --git a/pyproject.toml b/pyproject.toml
index 1111111..2222222 100644
--- a/pyproject.toml
+++ b/pyproject.toml
@@ -4,7 +4,7 @@ name = "demo"
 version = "0.1.0"
 dependencies = [
-    "requests==2.31.0",
+    "requests==2.32.3",
 ]
diff --git a/requirements.txt b/requirements.txt
index 1111111..2222222 100644
--- a/requirements.txt
+++ b/requirements.txt
@@ -1,3 +1,3 @@
-PyYAML==6.0.1 ; python_version >= "3.10"
+PyYAML==6.0.2 ; python_version >= "3.10"
 # comment
diff --git a/package.json b/package.json
index 1111111..2222222 100644
--- a/package.json
+++ b/package.json
@@ -3,5 +3,5 @@
   "dependencies": {
-    "lodash": "4.17.20",
+    "lodash": "4.17.21",
-    "react": "^18.2.0"
+    "react": "^19.0.0"
   }
diff --git a/go.mod b/go.mod
index 1111111..2222222 100644
--- a/go.mod
+++ b/go.mod
@@ -4,5 +4,5 @@ go 1.22
 require (
-	github.com/stretchr/testify v1.8.4
+	github.com/stretchr/testify v1.9.0
 )
"""
        targets = parse_pr_diff_targets(diff)
        self.assertEqual(
            set(targets),
            {
                ManifestDiffTarget("python", "requests", "pyproject.toml", "2.31.0", "2.32.3"),
                ManifestDiffTarget("python", "pyyaml", "requirements.txt", "6.0.1", "6.0.2"),
                ManifestDiffTarget("npm", "lodash", "package.json", "4.17.20", "4.17.21"),
                ManifestDiffTarget(
                    "go", "github.com/stretchr/testify", "go.mod", "v1.8.4", "v1.9.0"
                ),
            },
        )
        # Unpinned npm semver range (^18.2.0 -> ^19.0.0) MUST NOT be emitted
        self.assertNotIn("react", {t.package for t in targets})

    def test_python_lockfile_precedence_and_pixi(self) -> None:
        diff = """\
diff --git a/pyproject.toml b/pyproject.toml
index 1111111..2222222 100644
--- a/pyproject.toml
+++ b/pyproject.toml
@@ -1,4 +1,4 @@
 [tool.poetry.dependencies]
 python = "^3.12"
-httpx = "^0.26.0"
+httpx = "^0.27.0"
diff --git a/uv.lock b/uv.lock
index 1111111..2222222 100644
--- a/uv.lock
+++ b/uv.lock
@@ -10,5 +10,5 @@
 [[package]]
 name = "httpx"
-version = "0.26.0"
+version = "0.27.2"
diff --git a/pixi.lock b/pixi.lock
index 1111111..2222222 100644
--- a/pixi.lock
+++ b/pixi.lock
@@ -1,6 +1,6 @@
 - pypi: https://files.pythonhosted.org/packages/ruff.whl
   name: ruff
-  version: 0.5.0
+  version: 0.6.1
 - conda: https://conda.anaconda.org/conda-forge/python.conda
   name: python
-  version: 3.12.0
+  version: 3.12.1
"""
        targets = parse_pr_diff_targets(diff)
        self.assertEqual(
            set(targets),
            {
                ManifestDiffTarget("python", "httpx", "uv.lock", "0.26.0", "0.27.2"),
                ManifestDiffTarget("python", "ruff", "pixi.lock", "0.5.0", "0.6.1"),
            },
        )

    def test_npm_lockfiles_when_standalone(self) -> None:
        pkglock_diff = """\
diff --git a/package-lock.json b/package-lock.json
index 1111111..2222222 100644
--- a/package-lock.json
+++ b/package-lock.json
@@ -10,4 +10,4 @@
     "node_modules/chalk": {
-      "version": "5.2.0",
+      "version": "5.3.0",
     }
"""
        self.assertEqual(
            parse_pr_diff_targets(pkglock_diff),
            (ManifestDiffTarget("npm", "chalk", "package-lock.json", "5.2.0", "5.3.0"),),
        )

        yarn_diff = """\
diff --git a/yarn.lock b/yarn.lock
index 1111111..2222222 100644
--- a/yarn.lock
+++ b/yarn.lock
@@ -1,4 +1,4 @@
 "zod@^3.22.0":
-  version "3.22.4"
+  version "3.23.8"
"""
        self.assertEqual(
            parse_pr_diff_targets(yarn_diff),
            (ManifestDiffTarget("npm", "zod", "yarn.lock", "3.22.4", "3.23.8"),),
        )

        pnpm_diff = """\
diff --git a/pnpm-lock.yaml b/pnpm-lock.yaml
index 1111111..2222222 100644
--- a/pnpm-lock.yaml
+++ b/pnpm-lock.yaml
@@ -4,5 +4,5 @@ importers:
     dependencies:
       axios:
         specifier: 1.6.0
-        version: 1.6.0
+        version: 1.7.2
"""
        self.assertEqual(
            parse_pr_diff_targets(pnpm_diff),
            (ManifestDiffTarget("npm", "axios", "pnpm-lock.yaml", "1.6.0", "1.7.2"),),
        )

    def test_go_mod_ignores_replace_and_go_sum(self) -> None:
        diff = """\
diff --git a/services/api/go.mod b/services/api/go.mod
index 1111111..2222222 100644
--- a/services/api/go.mod
+++ b/services/api/go.mod
@@ -4,9 +4,9 @@ go 1.22
 require (
-	golang.org/x/net v0.20.0
+	golang.org/x/net v0.24.0
 )
 replace (
-	golang.org/x/sys v0.15.0 => golang.org/x/sys v0.16.0
+	golang.org/x/sys v0.15.0 => golang.org/x/sys v0.18.0
 )
diff --git a/services/api/go.sum b/services/api/go.sum
index 1111111..2222222 100644
--- a/services/api/go.sum
+++ b/services/api/go.sum
@@ -1,2 +1,2 @@
-golang.org/x/net v0.20.0 h1:abc=
+golang.org/x/net v0.24.0 h1:def=
"""
        self.assertEqual(
            parse_pr_diff_targets(diff),
            (
                ManifestDiffTarget(
                    "go", "golang.org/x/net", "services/api/go.mod", "v0.20.0", "v0.24.0"
                ),
            ),
        )

    def test_npm_lockfile_not_suppressed_by_ranged_or_unrelated_package_json(self) -> None:
        # Case 1: package.json uses semver range (^4.17.20 -> ^4.17.21) + package-lock.json exact bump
        ranged_diff = """\
diff --git a/package.json b/package.json
index 1111111..2222222 100644
--- a/package.json
+++ b/package.json
@@ -3,5 +3,5 @@
   "dependencies": {
-    "lodash": "^4.17.20"
+    "lodash": "^4.17.21"
   }
diff --git a/package-lock.json b/package-lock.json
index 1111111..2222222 100644
--- a/package-lock.json
+++ b/package-lock.json
@@ -10,4 +10,4 @@
     "node_modules/lodash": {
-      "version": "4.17.20",
+      "version": "4.17.21",
     }
"""
        self.assertEqual(
            parse_pr_diff_targets(ranged_diff),
            (ManifestDiffTarget("npm", "lodash", "package-lock.json", "4.17.20", "4.17.21"),),
        )

        # Case 2: unrelated package.json edit (description) + package-lock.json upgrade
        unrelated_diff = """\
diff --git a/package.json b/package.json
index 1111111..2222222 100644
--- a/package.json
+++ b/package.json
@@ -1,4 +1,4 @@
 {
   "name": "web",
-  "description": "old",
+  "description": "new",
 }
diff --git a/package-lock.json b/package-lock.json
index 1111111..2222222 100644
--- a/package-lock.json
+++ b/package-lock.json
@@ -10,4 +10,4 @@
     "node_modules/lodash": {
-      "version": "4.17.20",
+      "version": "4.17.21",
     }
"""
        self.assertEqual(
            parse_pr_diff_targets(unrelated_diff),
            (ManifestDiffTarget("npm", "lodash", "package-lock.json", "4.17.20", "4.17.21"),),
        )

        # Case 3: exact package.json pin + lockfile exact version -> deduplicated, lockfile wins
        both_exact_diff = """\
diff --git a/apps/web/package.json b/apps/web/package.json
index 1111111..2222222 100644
--- a/apps/web/package.json
+++ b/apps/web/package.json
@@ -3,5 +3,5 @@
   "dependencies": {
-    "lodash": "4.17.20",
+    "lodash": "4.17.21",
-    "chalk": "5.2.0"
+    "chalk": "5.3.0"
   }
diff --git a/apps/web/package-lock.json b/apps/web/package-lock.json
index 1111111..2222222 100644
--- a/apps/web/package-lock.json
+++ b/apps/web/package-lock.json
@@ -10,4 +10,4 @@
     "node_modules/lodash": {
-      "version": "4.17.20",
+      "version": "4.17.21",
     }
"""
        self.assertEqual(
            set(parse_pr_diff_targets(both_exact_diff)),
            {
                ManifestDiffTarget(
                    "npm", "lodash", "apps/web/package-lock.json", "4.17.20", "4.17.21"
                ),
                ManifestDiffTarget(
                    "npm", "chalk", "apps/web/package.json", "5.2.0", "5.3.0"
                ),
            },
        )

    def test_go_monorepo_preserves_independent_manifest_paths(self) -> None:
        diff = """\
diff --git a/a/go.mod b/a/go.mod
index 1111111..2222222 100644
--- a/a/go.mod
+++ b/a/go.mod
@@ -4,5 +4,5 @@ go 1.22
 require (
-	github.com/pkg/errors v0.8.1
+	github.com/pkg/errors v0.9.1
 )
diff --git a/b/go.mod b/b/go.mod
index 1111111..2222222 100644
--- a/b/go.mod
+++ b/b/go.mod
@@ -4,5 +4,5 @@ go 1.22
 require (
-	github.com/pkg/errors v0.8.0
+	github.com/pkg/errors v0.9.1
 )
"""
        self.assertEqual(
            set(parse_pr_diff_targets(diff)),
            {
                ManifestDiffTarget("go", "github.com/pkg/errors", "a/go.mod", "v0.8.1", "v0.9.1"),
                ManifestDiffTarget("go", "github.com/pkg/errors", "b/go.mod", "v0.8.0", "v0.9.1"),
            },
        )

    def test_yarn_berry_quoted_protocol_descriptors(self) -> None:
        diff = """\
diff --git a/yarn.lock b/yarn.lock
index 1111111..2222222 100644
--- a/yarn.lock
+++ b/yarn.lock
@@ -1,15 +1,15 @@
 "lodash@npm:^4.17.0":
-  version: 4.17.20
+  version: 4.17.21
   resolution: "lodash@npm:4.17.21"

 "@scope/pkg@npm:^1.0.0", "@scope/pkg@npm:^1.1.0":
-  version: 1.0.5
+  version: 1.1.2
   resolution: "@scope/pkg@npm:1.1.2"

 "@acme/ui@npm:^2.0.0, @acme/ui@npm:^2.1.0":
-  version: 2.0.1
+  version: 2.1.4
   resolution: "@acme/ui@npm:2.1.4"
"""
        self.assertEqual(
            set(parse_pr_diff_targets(diff)),
            {
                ManifestDiffTarget("npm", "lodash", "yarn.lock", "4.17.20", "4.17.21"),
                ManifestDiffTarget("npm", "@scope/pkg", "yarn.lock", "1.0.5", "1.1.2"),
                ManifestDiffTarget("npm", "@acme/ui", "yarn.lock", "2.0.1", "2.1.4"),
            },
        )

    def test_python_monorepo_scopes_dedup_and_lockfile_precedence_per_project_dir(self) -> None:
        req_diff = """\
diff --git a/api/requirements.txt b/api/requirements.txt
index 1111111..2222222 100644
--- a/api/requirements.txt
+++ b/api/requirements.txt
@@ -1,2 +1,2 @@
-requests==2.31.0
+requests==2.32.3
diff --git a/worker/requirements.txt b/worker/requirements.txt
index 1111111..2222222 100644
--- a/worker/requirements.txt
+++ b/worker/requirements.txt
@@ -1,2 +1,2 @@
-requests==2.30.0
+requests==2.32.3
"""
        self.assertEqual(
            set(parse_pr_diff_targets(req_diff)),
            {
                ManifestDiffTarget("python", "requests", "api/requirements.txt", "2.31.0", "2.32.3"),
                ManifestDiffTarget(
                    "python", "requests", "worker/requirements.txt", "2.30.0", "2.32.3"
                ),
            },
        )

        # Lockfile precedence in api/ overrides api/pyproject.toml without clobbering worker/
        mixed_diff = """\
diff --git a/api/pyproject.toml b/api/pyproject.toml
index 1111111..2222222 100644
--- a/api/pyproject.toml
+++ b/api/pyproject.toml
@@ -1,4 +1,4 @@
 [project]
 name = "api"
 dependencies = [
-  "requests==2.31.0",
+  "requests==2.32.0",
 ]
diff --git a/api/uv.lock b/api/uv.lock
index 1111111..2222222 100644
--- a/api/uv.lock
+++ b/api/uv.lock
@@ -10,4 +10,4 @@
 [[package]]
 name = "requests"
-version = "2.31.0"
+version = "2.32.3"
diff --git a/worker/requirements.txt b/worker/requirements.txt
index 1111111..2222222 100644
--- a/worker/requirements.txt
+++ b/worker/requirements.txt
@@ -1,2 +1,2 @@
-requests==2.30.0
+requests==2.31.0
"""
        self.assertEqual(
            set(parse_pr_diff_targets(mixed_diff)),
            {
                ManifestDiffTarget("python", "requests", "api/uv.lock", "2.31.0", "2.32.3"),
                ManifestDiffTarget(
                    "python", "requests", "worker/requirements.txt", "2.30.0", "2.31.0"
                ),
            },
        )

    def test_code_only_diff_returns_empty(self) -> None:
        diff = """\
diff --git a/app/main.py b/app/main.py
index 1111111..2222222 100644
--- a/app/main.py
+++ b/app/main.py
@@ -1,2 +1,2 @@
-print("hello")
+print("world")
"""
        self.assertEqual(parse_pr_diff_targets(diff), ())


if __name__ == "__main__":
    unittest.main()
