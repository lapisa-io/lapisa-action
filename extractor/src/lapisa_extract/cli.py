"""Command-line interface and orchestration for ``lapisa-extract``.

Supports two subcommands:
  - ``pr``: auto-detect dependency changes from a PR git diff (or ``--diff-file``)
    and emit ``manifest.json`` + per-target ``usage-face-v1.json`` files.
  - ``single``: extract a single target's ``usage-face-v1.json``.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import selectors
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Final

from lapisa_extract.go_scan import scan_go_usage
from lapisa_extract.manifest_diff import parse_pr_diff_targets
from lapisa_extract.npm_scan import scan_npm_usage
from lapisa_extract.py_scan import scan_python_usage
from lapisa_extract.schema import (
    BATCH_SCHEMA_VERSION,
    DEFAULT_MAX_PR_TARGETS,
    ECOSYSTEMS,
    MAX_GIT_DIFF_BYTES,
    MAX_PR_TARGETS_CAP,
    DiffSizeLimitExceededError,
    UsageFaceValidationError,
    _is_safe_os_root_symlink,
    build_usage_face_v1,
    dump_usage_face_v1,
    ensure_safe_out_dir,
    normalize_rel_path,
    validate_git_sha,
    validate_head_sha,
    validate_package_for_ecosystem,
    validate_version_str,
    write_json_file_atomic_safe,
    write_usage_face_file,
)

DEFAULT_GIT_DIFF_TIMEOUT_S: Final[float] = 30.0
_MAX_SLUG_LEN: Final[int] = 80
_MAX_GIT_ERR_CHARS: Final[int] = 300
_DIFF_READ_CHUNK_BYTES: Final[int] = 65536
_MAX_GIT_STDERR_BYTES: Final[int] = 8192
_SLUG_UNSAFE_RE: Final = re.compile(r"[^a-zA-Z0-9._-]+")


def _terminate_process(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    with contextlib.suppress(OSError):
        proc.terminate()
    try:
        proc.wait(timeout=0.5)
        return
    except subprocess.TimeoutExpired:
        pass
    with contextlib.suppress(OSError):
        proc.kill()
    with contextlib.suppress(subprocess.TimeoutExpired, OSError):
        proc.wait(timeout=1.0)


def _safe_target_slug(package: str) -> str:
    """Convert a package/module identifier into a deterministic safe filename slug."""
    slug = _SLUG_UNSAFE_RE.sub("-", package.lower())
    while ".." in slug:
        slug = slug.replace("..", "-")
    slug = re.sub(r"-{2,}", "-", slug).strip(".-_")
    if not slug:
        return "pkg"
    if len(slug) > _MAX_SLUG_LEN:
        suffix = hashlib.sha256(package.encode("utf-8")).hexdigest()[:8]
        prefix = slug[: _MAX_SLUG_LEN - 9].rstrip(".-_")
        return f"{prefix}-{suffix}" if prefix else suffix
    return slug


def extract_usage_face(
    repo_path: Path,
    ecosystem: str,
    package: str,
    *,
    manifest_path: str | None = None,
    from_version: str | None = None,
    to_version: str | None = None,
    head_sha: str = "",
) -> dict[str, Any]:
    """Extract a validated, zero-source-egress ``lapisa.usage-face/v1`` dict."""
    repo_dir = Path(repo_path)
    if not repo_dir.is_dir():
        raise UsageFaceValidationError(f"repository directory does not exist: {repo_dir}")

    if not isinstance(ecosystem, str):
        raise UsageFaceValidationError("ecosystem must be a string")
    eco = ecosystem.strip().lower()
    if eco not in ECOSYSTEMS:
        raise UsageFaceValidationError(
            f"unsupported ecosystem {ecosystem!r}; expected one of: python, npm, go"
        )

    if not isinstance(package, str):
        raise UsageFaceValidationError("package must be a string")
    pkg = package.strip()
    try:
        pkg = validate_package_for_ecosystem(eco, pkg, field_name="target.package")
        norm_from = validate_version_str(from_version, field_name="target.from_version")
        norm_to = validate_version_str(to_version, field_name="target.to_version")
    except ValueError as exc:
        raise UsageFaceValidationError(str(exc)) from exc

    norm_manifest: str | None = None
    if manifest_path is not None and manifest_path != "":
        norm_manifest = normalize_rel_path(manifest_path, repo_dir, allow_dot=False)

    if not isinstance(head_sha, str):
        raise UsageFaceValidationError("head_sha must be a string")
    try:
        norm_sha = validate_head_sha(head_sha.strip().lower())
    except ValueError as exc:
        raise UsageFaceValidationError(str(exc)) from exc

    if eco == "python":
        usage, coverage, root_scope = scan_python_usage(repo_dir, pkg)
    elif eco == "npm":
        usage, coverage, root_scope = scan_npm_usage(repo_dir, pkg)
    else:
        usage, coverage, root_scope = scan_go_usage(
            repo_dir, pkg, manifest_path=norm_manifest
        )

    return build_usage_face_v1(
        ecosystem=eco,
        target={
            "package": pkg,
            "manifest_path": norm_manifest,
            "from_version": norm_from,
            "to_version": norm_to,
        },
        repo={
            "head_sha": norm_sha,
            "root_scope": root_scope,
        },
        usage=usage,
        coverage=coverage,
    )


def read_git_pr_diff(
    repo_path: Path,
    base_sha: str,
    head_sha: str,
    *,
    timeout_s: float = DEFAULT_GIT_DIFF_TIMEOUT_S,
    max_bytes: int = MAX_GIT_DIFF_BYTES,
) -> str:
    """Safely run ``git diff`` between two strictly validated hex SHAs."""
    repo_dir = Path(repo_path)
    if not repo_dir.is_dir():
        raise UsageFaceValidationError(f"repository directory does not exist: {repo_dir}")
    if max_bytes < 1:
        raise UsageFaceValidationError("max_bytes must be positive")
    if timeout_s <= 0:
        raise UsageFaceValidationError("timeout_s must be positive")

    norm_base = validate_git_sha(base_sha, field_name="base_sha")
    norm_head = validate_git_sha(head_sha, field_name="head_sha")

    git_bin = shutil.which("git")
    if not git_bin:
        raise UsageFaceValidationError("git executable not found on PATH")

    abs_repo = os.path.abspath(str(repo_dir))
    deadline = time.monotonic() + timeout_s

    # Compute the merge-base (three-dot PR diff semantics) so unrelated commits
    # landed on base after branching are excluded from the PR diff.
    diff_base = norm_base
    mb_cmd = [git_bin, "-C", abs_repo, "merge-base", norm_base, norm_head]
    try:
        mb_proc = subprocess.run(
            mb_cmd,
            capture_output=True,
            timeout=max(0.1, deadline - time.monotonic()),
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise UsageFaceValidationError(
            f"git merge-base timed out after {timeout_s}s"
        ) from exc
    except OSError as exc:
        raise UsageFaceValidationError(
            f"failed to execute git merge-base: {exc}"
        ) from exc

    if mb_proc.returncode == 0:
        mb_lines = mb_proc.stdout.decode("utf-8", errors="replace").strip().splitlines()
        if mb_lines:
            diff_base = validate_git_sha(mb_lines[0].strip(), field_name="merge_base")
    elif mb_proc.returncode != 1:
        err_detail = mb_proc.stderr.decode("utf-8", errors="replace").strip()
        if len(err_detail) > _MAX_GIT_ERR_CHARS:
            err_detail = err_detail[:_MAX_GIT_ERR_CHARS] + "..."
        detail = err_detail or "unknown error"
        raise UsageFaceValidationError(
            f"git merge-base failed (exit {mb_proc.returncode}): {detail}"
        )

    cmd = [
        git_bin,
        "-C",
        abs_repo,
        "diff",
        "--no-ext-diff",
        "--no-color",
        "--unified=3",
        diff_base,
        norm_head,
        "--",
    ]
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
        )
    except OSError as exc:
        raise UsageFaceValidationError(f"failed to execute git diff: {exc}") from exc

    assert proc.stdout is not None and proc.stderr is not None
    stdout_chunks: list[bytes] = []
    stdout_len = 0
    stderr_chunks: list[bytes] = []
    stderr_len = 0
    sel = selectors.DefaultSelector()

    try:
        sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_process(proc)
                raise UsageFaceValidationError(f"git diff timed out after {timeout_s}s")

            events = sel.select(timeout=remaining)
            if not events:
                _terminate_process(proc)
                raise UsageFaceValidationError(f"git diff timed out after {timeout_s}s")

            for key, _ in events:
                if key.data == "stdout":
                    to_read = min(_DIFF_READ_CHUNK_BYTES, (max_bytes + 1) - stdout_len)
                    chunk = os.read(key.fd, max(1, to_read))
                    if not chunk:
                        sel.unregister(key.fileobj)
                        continue
                    stdout_len += len(chunk)
                    if stdout_len > max_bytes:
                        _terminate_process(proc)
                        raise DiffSizeLimitExceededError(
                            f"git diff output exceeds maximum allowed size of {max_bytes} bytes"
                        )
                    stdout_chunks.append(chunk)
                else:
                    chunk = os.read(key.fd, 4096)
                    if not chunk:
                        sel.unregister(key.fileobj)
                        continue
                    if stderr_len < _MAX_GIT_STDERR_BYTES:
                        take = chunk[: _MAX_GIT_STDERR_BYTES - stderr_len]
                        stderr_chunks.append(take)
                        stderr_len += len(take)

        wait_remaining = max(0.1, deadline - time.monotonic())
        try:
            returncode = proc.wait(timeout=wait_remaining)
        except subprocess.TimeoutExpired as exc:
            _terminate_process(proc)
            raise UsageFaceValidationError(
                f"git diff timed out after {timeout_s}s"
            ) from exc
    finally:
        sel.close()
        with contextlib.suppress(OSError):
            proc.stdout.close()
        with contextlib.suppress(OSError):
            proc.stderr.close()
        _terminate_process(proc)

    if returncode != 0:
        err_detail = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
        if len(err_detail) > _MAX_GIT_ERR_CHARS:
            err_detail = err_detail[:_MAX_GIT_ERR_CHARS] + "..."
        detail = err_detail or "unknown error"
        raise UsageFaceValidationError(f"git diff failed (exit {returncode}): {detail}")

    return b"".join(stdout_chunks).decode("utf-8", errors="replace")


def read_diff_file(
    diff_file: Path,
    *,
    max_bytes: int = MAX_GIT_DIFF_BYTES,
) -> str:
    """Safely read a bounded unified diff file (refusing symlinks & special files)."""
    diff_path = Path(diff_file)
    abs_diff = Path(os.path.abspath(str(diff_path)))
    if diff_path.is_symlink() or abs_diff.is_symlink():
        raise UsageFaceValidationError(f"refusing to read diff through symlink: {diff_path}")
    for anc in abs_diff.parents:
        if anc.is_symlink() and not _is_safe_os_root_symlink(anc):
            raise UsageFaceValidationError(
                f"refusing to read diff through symlinked parent directory: {anc}"
            )
    if not abs_diff.is_file():
        raise UsageFaceValidationError(
            f"diff file does not exist or is not a regular file: {diff_path}"
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(abs_diff), flags)
    except OSError as exc:
        raise UsageFaceValidationError(f"failed to open diff file {diff_path}: {exc}") from exc

    with os.fdopen(fd, "rb") as handle:
        st = os.fstat(handle.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise UsageFaceValidationError(f"diff file is not a regular file: {diff_path}")
        raw = handle.read(max_bytes + 1)

    if len(raw) > max_bytes:
        raise DiffSizeLimitExceededError(
            f"diff file exceeds maximum allowed size of {max_bytes} bytes"
        )
    return raw.decode("utf-8", errors="replace")


def extract_pr_usage_faces(
    repo: Path,
    diff_text: str,
    *,
    head_sha: str,
    out_dir: Path,
    max_targets: int = DEFAULT_MAX_PR_TARGETS,
) -> dict[str, Any]:
    """Auto-detect PR dependency targets from *diff_text* and extract usage faces."""
    repo_dir = Path(repo)
    if not repo_dir.is_dir():
        raise UsageFaceValidationError(f"repository directory does not exist: {repo_dir}")
    if not isinstance(diff_text, str):
        raise UsageFaceValidationError("diff_text must be a string")
    if not isinstance(max_targets, int) or isinstance(max_targets, bool):
        raise UsageFaceValidationError("max_targets must be an integer")

    norm_head_sha = validate_git_sha(head_sha, field_name="head_sha")
    effective_max = max(1, min(MAX_PR_TARGETS_CAP, max_targets))
    safe_out_dir = ensure_safe_out_dir(out_dir)

    raw_targets = parse_pr_diff_targets(diff_text)
    ordered_targets = sorted(
        raw_targets,
        key=lambda t: (
            t.ecosystem or "",
            t.package or "",
            t.manifest_path or "",
            t.from_version or "",
            t.to_version or "",
        ),
    )

    total_detected = len(ordered_targets)
    selected_targets = ordered_targets[:effective_max]
    truncated = total_detected > effective_max

    faces_entries: list[dict[str, Any]] = []
    for idx, target in enumerate(selected_targets, start=1):
        face = extract_usage_face(
            repo_dir,
            target.ecosystem,
            target.package,
            manifest_path=target.manifest_path or None,
            from_version=target.from_version or None,
            to_version=target.to_version or None,
            head_sha=norm_head_sha,
        )
        payload = dump_usage_face_v1(face)
        slug = _safe_target_slug(face["target"]["package"])
        filename = f"{idx:02d}-{face['ecosystem']}-{slug}.usage-face-v1.json"
        write_usage_face_file(safe_out_dir / filename, payload + "\n")
        faces_entries.append(
            {
                "ecosystem": face["ecosystem"],
                "package": face["target"]["package"],
                "manifest_path": face["target"]["manifest_path"],
                "from_version": face["target"]["from_version"],
                "to_version": face["target"]["to_version"],
                "file": filename,
                "content_digest": face["content_digest"],
            }
        )

    summary: dict[str, Any] = {
        "schema_version": BATCH_SCHEMA_VERSION,
        "head_sha": norm_head_sha,
        "total_detected": total_detected,
        "extracted": len(faces_entries),
        "truncated": truncated,
        "faces": faces_entries,
    }
    manifest_text = (
        json.dumps(
            summary,
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    )
    write_json_file_atomic_safe(safe_out_dir / "manifest.json", manifest_text)
    return summary


def run_pr_command(
    *,
    repo: Path,
    out_dir: Path,
    head_sha: str,
    base_sha: str | None = None,
    diff_file: Path | None = None,
    max_targets: int = DEFAULT_MAX_PR_TARGETS,
    allow_short_sha: bool = False,
) -> dict[str, Any]:
    """Execute the ``pr`` batch extraction workflow."""
    repo_dir = Path(repo)
    if not repo_dir.is_dir():
        raise UsageFaceValidationError(
            f"repository path does not exist or is not a directory: {repo_dir}"
        )

    norm_head = validate_git_sha(
        head_sha,
        field_name="head_sha",
        require_full_40=not allow_short_sha,
    )
    norm_base: str | None = None
    if base_sha is not None:
        norm_base = validate_git_sha(base_sha, field_name="base_sha")

    if diff_file is not None and norm_base is not None:
        raise UsageFaceValidationError("--base-sha and --diff-file are mutually exclusive")
    if diff_file is None and norm_base is None:
        raise UsageFaceValidationError("either --base-sha or --diff-file must be provided")

    clamped_max = max(1, min(MAX_PR_TARGETS_CAP, max_targets))
    if diff_file is not None:
        diff_text = read_diff_file(diff_file)
    else:
        assert norm_base is not None
        diff_text = read_git_pr_diff(repo_dir, norm_base, norm_head)

    return extract_pr_usage_faces(
        repo_dir,
        diff_text,
        head_sha=norm_head,
        out_dir=out_dir,
        max_targets=clamped_max,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lapisa-extract",
        description="Zero-dependency pure-static usage-face-v1 extractor for Lapisa Mode B.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # `pr` subcommand
    pr_p = sub.add_parser(
        "pr",
        help="Auto-detect dependency changes in a PR diff and extract usage-face-v1 payloads.",
    )
    pr_p.add_argument("--repo", required=True, type=Path, help="Path to repository checkout.")
    pr_p.add_argument("--base-sha", default=None, help="PR base commit SHA (hex).")
    pr_p.add_argument("--head-sha", required=True, help="PR head commit SHA (40-hex unless --allow-short-sha).")
    pr_p.add_argument("--out-dir", required=True, type=Path, help="Directory for manifest.json and usage-face files.")
    pr_p.add_argument("--diff-file", default=None, type=Path, help="Optional precomputed unified diff file.")
    pr_p.add_argument(
        "--max-targets",
        type=int,
        default=DEFAULT_MAX_PR_TARGETS,
        help=f"Maximum dependency targets to extract (default {DEFAULT_MAX_PR_TARGETS}, cap {MAX_PR_TARGETS_CAP}).",
    )
    pr_p.add_argument(
        "--allow-short-sha",
        action="store_true",
        help="Allow 7..40 char hex SHAs for offline testing.",
    )

    # `single` subcommand
    single_p = sub.add_parser(
        "single",
        help="Extract a single target's usage-face-v1.json.",
    )
    single_p.add_argument("ecosystem", choices=["python", "npm", "go"], help="Target ecosystem.")
    single_p.add_argument("package", help="Target package or Go module path.")
    single_p.add_argument("--repo", required=True, type=Path, help="Path to repository checkout.")
    single_p.add_argument("--head-sha", default="", help="PR head commit SHA.")
    single_p.add_argument("--out", required=True, type=Path, help="Output file path for usage-face-v1.json.")
    single_p.add_argument("--manifest", default=None, help="Optional repo-relative manifest path.")
    single_p.add_argument("--from-version", default=None, help="Optional current version.")
    single_p.add_argument("--to-version", default=None, help="Optional target version.")
    single_p.add_argument(
        "--allow-short-sha",
        action="store_true",
        help="Allow 7..40 char hex SHAs for offline testing.",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "pr":
            summary = run_pr_command(
                repo=args.repo,
                out_dir=args.out_dir,
                head_sha=args.head_sha,
                base_sha=args.base_sha,
                diff_file=args.diff_file,
                max_targets=args.max_targets,
                allow_short_sha=args.allow_short_sha,
            )
            print(
                f"lapisa-extract pr: detected={summary['total_detected']} "
                f"extracted={summary['extracted']} truncated={summary['truncated']}"
            )
            return 0

        if args.command == "single":
            norm_sha = ""
            if args.head_sha:
                norm_sha = validate_git_sha(
                    args.head_sha,
                    field_name="head_sha",
                    require_full_40=not args.allow_short_sha,
                )
            face = extract_usage_face(
                args.repo,
                args.ecosystem,
                args.package,
                manifest_path=args.manifest or None,
                from_version=args.from_version or None,
                to_version=args.to_version or None,
                head_sha=norm_sha,
            )
            content = dump_usage_face_v1(face) + "\n"
            write_usage_face_file(args.out, content)
            print(
                f"lapisa-extract single: ecosystem={face['ecosystem']} "
                f"package={face['target']['package']} digest={face['content_digest']}"
            )
            return 0

        parser.error(f"unknown command: {args.command}")
        return 2
    except DiffSizeLimitExceededError as exc:
        print(f"lapisa-extract error: {exc}", file=sys.stderr)
        return 2
    except UsageFaceValidationError as exc:
        print(f"lapisa-extract error: {exc}", file=sys.stderr)
        return 1
