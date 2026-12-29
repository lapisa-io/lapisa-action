# lapisa-io/lapisa-action

Official open-source reusable GitHub Actions workflows and zero-dependency static extractor (`lapisa-extract`) for **Lapisa Mode B (Zero-Source-Code-Egress)** dependency review.

## How it works

1. Your repository calls `.github/workflows/review.yml` on `pull_request` inside your own GitHub Actions runner (requiring only `contents: read` and `id-token: write`).
2. The workflow runs the auditable, zero-dependency Python 3.12+ stdlib extractor (`extractor/src/lapisa_extract`) directly from the pinned `lapisa-action` checkout — **zero `pip install`**, **zero PyPI downloads**, ~1s startup.
3. It auto-detects dependency version changes across Python (`pyproject.toml`, `requirements*.txt`, `uv.lock`, `poetry.lock`, `pixi.lock`), npm (`package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`), and Go (`go.mod`) from the PR diff. Code-only PRs exit `0` cleanly with no upload.
4. For each detected dependency change, it extracts only a canonical `lapisa.usage-face/v1` symbol summary offline and authenticates via GitHub OIDC (`audience: https://oracle.lapisa.io`) to submit the JSON face to `https://oracle.lapisa.io/v1/oracle/usage-face` (`HTTP 202 Accepted`), returning immediately without burning Actions minutes waiting for analysis.
5. The `lapisa-io[bot]` GitHub App evaluates asynchronously and posts the native Check Run and sticky PR verdict comment according to your policy in [app.lapisa.io](https://app.lapisa.io/).

## Workflows

### 1. Auto-Detecting PR Review (Recommended): `.github/workflows/review.yml`

Zero hardcoded package names or ecosystems. See [`examples/lapisa-mode-b.yml`](examples/lapisa-mode-b.yml) (always pin to an approved 40-character commit SHA):

```yaml
name: Lapisa Mode B

on:
  pull_request:

permissions:
  contents: read
  id-token: write

jobs:
  lapisa:
    uses: lapisa-io/lapisa-action/.github/workflows/review.yml@<40-hex-commit-sha>
```

Optional inputs:
- `dry-run` (`boolean`, default `false`): extract `usage-face-v1.json` payloads and print canonical SHA-256 digests without uploading.
- `max-targets` (`number`, default `20`, cap `50`): maximum dependency targets extracted per PR.
- `action-ref` (`string`, optional): explicit 40-hex commit SHA of `lapisa-io/lapisa-action` used only as a fallback for local/dry-run testing when `github.workflow_ref` and OIDC `job_workflow_ref` are unavailable. Both workflows require an immutable 40-hex commit SHA in all modes (no mutable branch/tag fallback) and enforce `timeout-minutes: 5`.

### 2. Single-Target Extraction: `.github/workflows/extract-face.yml`

For explicit single-package extraction (`ecosystem`, `package`, optional `manifest`, `from-version`, `to-version`, `dry-run`, `action-ref`), also powered by the same zero-dependency `extractor/src/lapisa_extract`.

## Security Controls & Static-Analysis Scope (`lapisa.usage-face/v1`)

The entire extractor lives in [`extractor/`](extractor/) and uses **Python `>=3.12` standard library only** (`dependencies = []`), making it straightforward for security teams to audit line-by-line:

- **Pure static extraction**: zero third-party runtime dependencies, zero package-manager installs, zero execution of repository code, and zero network calls during extraction.
- **Strict allowlisted payload fields**: payloads are restricted by schema validation to relative POSIX file paths, line numbers, strict dotted-identifier Python module names (`<= 256` chars), validated npm specifiers / Go module paths, symbol/member names, enumerated dynamic-site kinds, and closed machine-safe `blind_spots` tags. Disallowed keys (`source`, `snippet`, `code`, `content`, `raw_line`), absolute or `..` traversal paths, escaping symlinks, payloads over 5 MiB, and SHA-256 `content_digest` mismatches are rejected fail-closed.
- **Bounded resource usage**: `git diff` output is streamed with a hard byte cap (terminating the child process immediately on overflow), file-count budgets stop `os.walk` traversal lazily before buffering the repo file list, and workflow jobs enforce `timeout-minutes: 5`.
- **Conservative static coverage (not a formal runtime proof)**: recognized dynamic imports/requires, `getattr`/`builtins.getattr`/`builtins.__import__`, star-imports, unrecognized JS escapes, Go dot-imports, syntax/parse errors, escaping symlinks, and scan-budget caps set `coverage.complete = false` with explicit `blind_spots` tags. `coverage.complete = true` indicates that static AST/lexical extraction completed within budget without encountering a recognized blind spot — it does not formally certify absence of usage under arbitrary runtime metaprogramming or obfuscation.

## Local CLI & Self-Tests

Run directly without installing any dependencies:

```bash
# Auto-detect PR dependency changes and extract usage faces
PYTHONPATH=extractor/src python3 -m lapisa_extract pr \
  --repo /path/to/repo \
  --base-sha <base-sha> \
  --head-sha <head-sha> \
  --out-dir /tmp/lapisa-faces

# Extract a single package usage face
PYTHONPATH=extractor/src python3 -m lapisa_extract single python requests \
  --repo /path/to/repo \
  --head-sha <head-sha> \
  --manifest pyproject.toml \
  --from-version 2.31.0 \
  --to-version 2.32.3 \
  --out /tmp/requests.usage-face-v1.json

# Run self-test suite (zero external test dependencies)
PYTHONPATH=extractor/src python3 -m unittest discover -s extractor/tests -v
```
