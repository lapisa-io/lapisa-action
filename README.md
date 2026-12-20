# lapisa-io/lapisa-action

Official reusable GitHub Actions workflow for **Lapisa Mode B (Zero-Source-Code-Egress)** dependency review.

## How it works

1. Your repository runs `.github/workflows/extract-face.yml` inside your own GitHub Actions runner.
2. The workflow extracts only a minimal static `usage-face-v1.json` symbol summary offline (zero repository source code leaves your runner).
3. It authenticates via GitHub OIDC (`id-token: write`) and submits the JSON face to `https://oracle.lapisa.io/v1/evaluate` (`HTTP 202 Accepted`), returning immediately without burning Actions minutes waiting for analysis.
4. The `lapisa-io[bot]` GitHub App completes evaluation asynchronously and posts the native Check Run and sticky PR verdict comment according to your policy in [app.lapisa.io](https://app.lapisa.io/).

See [`examples/lapisa-mode-b.yml`](examples/lapisa-mode-b.yml) for the caller workflow snippet (always pin to a full 40-character commit SHA).
