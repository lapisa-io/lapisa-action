"""Pure-stdlib Go static import & qualified selector extractor.

Produces exact ``GoUsageFace`` + ``UsageFaceCoverage`` structures matching
``lapisa.usage-face/v1`` with zero third-party dependencies and zero ``go``
toolchain execution. Fails closed (``coverage.complete = False``) on dot
imports, unclosed comment/string syntax errors, escaping symlinks, oversize
or unreadable files, or scan-budget exhaustion.
"""

from __future__ import annotations

import bisect
import errno
import os
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final

from lapisa_extract.schema import (
    UsageFaceValidationError,
    normalize_rel_path,
    validate_go_module_path,
    validate_lexical_rel_path,
    validate_relative_path,
)

DEFAULT_MAX_FILES: Final[int] = 5000
DEFAULT_MAX_TOTAL_BYTES: Final[int] = 50 * 1024 * 1024  # 50 MiB
DEFAULT_MAX_FILE_BYTES: Final[int] = 2 * 1024 * 1024  # 2 MiB

_GO_SKIP_DIRS: Final[frozenset[str]] = frozenset(
    {"vendor", "testdata", ".git", ".hg", ".svn", "node_modules"}
)
_GO_IMPORT_PATH_GROUP: Final[str] = r'(?:(?:"(?P<dq>[^"\n]+)")|(?:`(?P<rq>[^`\n]+)`))'
_GO_IMPORT_SINGLE_RE: Final = re.compile(
    r"^\s*import\s+(?:(?P<alias>\.|_|[A-Za-z_]\w*)\s+)?" + _GO_IMPORT_PATH_GROUP
)
_GO_IMPORT_BLOCK_START_RE: Final = re.compile(r"^\s*import\s*\(")
_GO_IMPORT_SPEC_RE: Final = re.compile(
    r"^\s*(?:(?P<alias>\.|_|[A-Za-z_]\w*)\s+)?" + _GO_IMPORT_PATH_GROUP
)
_GO_TOP_LEVEL_DECL_RE: Final = re.compile(r"^\s*(?:func|type|var|const)(?:\s|\()")
_GO_MAJOR_SUFFIX_RE: Final = re.compile(r"^v\d+\Z")


def _find_unquoted_char(text: str, target: str) -> int:
    """Return index of first *target* outside double-quoted or backtick Go strings, or -1."""
    i = 0
    n = len(text)
    in_dq = False
    in_raw = False
    while i < n:
        ch = text[i]
        if in_raw:
            if ch == "`":
                in_raw = False
        elif in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
        else:
            if ch == "`":
                in_raw = True
            elif ch == '"':
                in_dq = True
            elif ch == target:
                return i
        i += 1
    return -1


def _split_unquoted_semicolons(text: str) -> list[str]:
    """Split *text* on `;` outside double-quoted or backtick Go strings."""
    parts: list[str] = []
    start = 0
    i = 0
    n = len(text)
    in_dq = False
    in_raw = False
    while i < n:
        ch = text[i]
        if in_raw:
            if ch == "`":
                in_raw = False
        elif in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
        else:
            if ch == "`":
                in_raw = True
            elif ch == '"':
                in_dq = True
            elif ch == ";":
                parts.append(text[start:i])
                start = i + 1
        i += 1
    parts.append(text[start:])
    return parts


def _line_starts(text: str) -> list[int]:
    starts = [0]
    pos = text.find("\n")
    while pos != -1:
        starts.append(pos + 1)
        pos = text.find("\n", pos + 1)
    return starts


def _go_default_import_name(import_path: str) -> str:
    parts = [p for p in import_path.split("/") if p]
    if not parts:
        return ""
    last = parts[-1]
    if len(parts) >= 2 and _GO_MAJOR_SUFFIX_RE.fullmatch(last):
        last = parts[-2]
    if "." in last and len(parts) >= 2 and parts[0] == "gopkg.in":
        last = last.split(".", 1)[0]
    if "-" in last:
        last = last.rsplit("-", 1)[-1]
    return last


def _go_pkg_hits(target_module: str, import_path: str) -> bool:
    return import_path == target_module or import_path.startswith(target_module + "/")


def _is_safe_go_path(value: str) -> bool:
    try:
        validate_go_module_path(value, field_name="go.path")
        return True
    except ValueError:
        return False


def _strip_go_comments_preserve_lines(
    text: str, *, strip_literals: bool = False
) -> tuple[str, bool]:
    """Strip Go comments (``//``, ``/* */``), preserving exact line numbers.

    When *strip_literals* is True, also blanks interpreted string (``"..."``),
    raw string (`` `...` ``), and rune (``'...'``) literal bodies. Returns
    ``(cleaned, had_unclosed_syntax_error)``.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    in_dq = False
    in_raw = False
    in_rune = False
    had_error = False

    while i < n:
        ch = text[i]
        if in_raw:
            if ch == "`":
                in_raw = False
                out.append(ch)
            elif ch == "\n":
                out.append("\n")
            elif not strip_literals:
                out.append(ch)
            else:
                out.append(" ")
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                if not strip_literals:
                    out.append(ch)
                    out.append(text[i + 1])
                else:
                    out.append(" ")
                    out.append("\n" if text[i + 1] == "\n" else " ")
                i += 2
                continue
            if ch == '"':
                in_dq = False
                out.append(ch)
            elif ch == "\n":
                in_dq = False
                had_error = True
                out.append("\n")
            elif not strip_literals:
                out.append(ch)
            else:
                out.append(" ")
            i += 1
            continue
        if in_rune:
            if ch == "\\" and i + 1 < n:
                if not strip_literals:
                    out.append(ch)
                    out.append(text[i + 1])
                else:
                    out.append(" ")
                    out.append("\n" if text[i + 1] == "\n" else " ")
                i += 2
                continue
            if ch == "'":
                in_rune = False
                out.append(ch)
            elif ch == "\n":
                in_rune = False
                had_error = True
                out.append("\n")
            elif not strip_literals:
                out.append(ch)
            else:
                out.append(" ")
            i += 1
            continue
        if ch == "`":
            in_raw = True
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            in_dq = True
            out.append(ch)
            i += 1
            continue
        if ch == "'":
            in_rune = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            closed = False
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            if not closed:
                had_error = True
            continue
        out.append(ch)
        i += 1

    if in_dq or in_raw or in_rune:
        had_error = True

    return "".join(out), had_error


def _resolve_module_scope(
    repo_path: Path, resolved_root: Path, manifest_path: str | None
) -> tuple[Path, str, list[str]]:
    """Determine module scope directory for *manifest_path*."""
    errors: list[str] = []
    if manifest_path:
        try:
            norm_m = normalize_rel_path(manifest_path, repo_path, allow_dot=False)
            parent = Path(norm_m).parent.as_posix()
            root_scope = "." if parent in ("", ".") else parent
            scope_dir = (resolved_root / root_scope).resolve(strict=True)
            scope_dir.relative_to(resolved_root)
            if not scope_dir.is_dir():
                scope_dir = resolved_root
                root_scope = "."
                errors.append("go:scope-error")
        except (UsageFaceValidationError, OSError, ValueError, RuntimeError):
            scope_dir = resolved_root
            root_scope = "."
            errors.append("go:scope-error")
    else:
        scope_dir = resolved_root
        root_scope = "."

    return scope_dir, root_scope, errors


def _iter_go_files(
    scope_dir: Path, resolved_root: Path, blind_spots: set[str]
) -> Iterator[Path]:
    """Lazily yield ``.go`` files within *scope_dir*, pruning nested Go modules on the fly."""
    for root, dirs, files in os.walk(scope_dir, topdown=True, followlinks=False):
        cur = Path(root)
        try:
            cur_resolved = cur.resolve(strict=True)
            cur_resolved.relative_to(resolved_root)
        except RuntimeError:
            blind_spots.add("go:symlink-loop")
            dirs[:] = []
            continue
        except (OSError, ValueError):
            blind_spots.add("go:symlink-outside-repo")
            dirs[:] = []
            continue

        # Prune nested Go modules (subdirectories below scope_dir with their own go.mod)
        if cur_resolved != scope_dir and "go.mod" in files:
            dirs[:] = []
            continue

        dirs[:] = sorted(
            d
            for d in dirs
            if d not in _GO_SKIP_DIRS and not d.startswith((".", "_"))
        )
        for fname in sorted(files):
            if fname.endswith(".go"):
                yield cur / fname


def scan_go_usage(
    repo_path: Path,
    package: str,
    *,
    manifest_path: str | None = None,
    max_files: int = DEFAULT_MAX_FILES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Scan *repo_path* for static Go imports and qualified selectors of *package*.

    Returns ``(usage_dict, coverage_dict, root_scope)`` matching
    ``GoUsageFace`` and ``UsageFaceCoverage``.
    """
    resolved_root = repo_path.resolve()
    scope_dir, root_scope, scope_errors = _resolve_module_scope(
        repo_path, resolved_root, manifest_path
    )

    imported_packages: set[str] = set()
    used_grains: set[tuple[str, str, str, int]] = set()
    dot_imports: set[tuple[str, str, int]] = set()
    opaque_files: set[str] = set()
    blind_spots: set[str] = set(scope_errors)

    scan_budget_hit = False
    files_scanned = 0
    files_seen = 0
    total_bytes = 0

    for go_file in _iter_go_files(scope_dir, resolved_root, blind_spots):
        if files_seen >= max_files:
            scan_budget_hit = True
            blind_spots.add("go:scan-budget-exhausted")
            break
        files_seen += 1

        try:
            lex_rel = validate_lexical_rel_path(
                go_file.relative_to(resolved_root), allow_dot=False
            )
        except (ValueError, UsageFaceValidationError):
            lex_rel = ""

        # Symlink containment check BEFORE opening file
        try:
            try:
                os.stat(go_file)
            except OSError as exc:
                if getattr(exc, "errno", None) == errno.ELOOP:
                    blind_spots.add("go:symlink-loop")
                elif go_file.is_symlink():
                    blind_spots.add("go:symlink-outside-repo")
                else:
                    blind_spots.add("go:unreadable-files")
                if lex_rel:
                    opaque_files.add(lex_rel)
                continue
            resolved_go = go_file.resolve(strict=True)
            rel_from_root = resolved_go.relative_to(resolved_root)
        except RuntimeError:
            blind_spots.add("go:symlink-loop")
            if lex_rel:
                opaque_files.add(lex_rel)
            continue
        except (OSError, ValueError):
            blind_spots.add("go:symlink-outside-repo")
            if lex_rel:
                opaque_files.add(lex_rel)
            continue

        if not resolved_go.is_file():
            continue

        try:
            rel = validate_relative_path(rel_from_root.as_posix(), allow_dot=False)
        except ValueError:
            blind_spots.add("go:unreadable-files")
            continue

        try:
            fsize = resolved_go.stat().st_size
        except OSError:
            opaque_files.add(rel)
            blind_spots.add("go:unreadable-files")
            continue

        if fsize > max_file_bytes:
            scan_budget_hit = True
            opaque_files.add(rel)
            blind_spots.add("go:file-oversize")
            continue

        if total_bytes + fsize > max_total_bytes:
            scan_budget_hit = True
            blind_spots.add("go:scan-budget-exhausted")
            break

        try:
            raw_text = resolved_go.read_text(encoding="utf-8", errors="replace")
        except OSError:
            opaque_files.add(rel)
            blind_spots.add("go:unreadable-files")
            continue

        total_bytes += fsize
        files_scanned += 1

        # Pass 1: strip comments only; parse import declarations (double-quoted and raw backtick)
        # including specs on the opening line of `import ( ...` blocks.
        comment_stripped, had_err = _strip_go_comments_preserve_lines(
            raw_text, strip_literals=False
        )
        if had_err:
            opaque_files.add(rel)
            blind_spots.add("go:parse-errors")

        import_lines = comment_stripped.splitlines()
        aliases: dict[str, tuple[str, bool]] = {}
        in_import_block = False

        def _record_import_spec(m: re.Match[str], line_no: int) -> None:
            dq = m.group("dq")
            rq = m.group("rq")
            if dq is not None and "\\" in dq:
                opaque_files.add(rel)
                blind_spots.add("go:escaped-import-path")
                return
            pkg_path = dq if dq is not None else (rq or "")
            alias = m.group("alias")
            if _go_pkg_hits(package, pkg_path):
                if not _is_safe_go_path(pkg_path):
                    blind_spots.add("go:unsafe-import-path")
                    return
                imported_packages.add(pkg_path)
                if alias == ".":
                    dot_imports.add((pkg_path, rel, line_no))
                    blind_spots.add("go:dot-imports")
                elif alias != "_":
                    is_implicit = not alias
                    local = alias or _go_default_import_name(pkg_path)
                    if local and local != ".":
                        aliases[local] = (pkg_path, is_implicit)
                    elif is_implicit:
                        blind_spots.add("go:implicit-pkg-name")

        def _parse_block_specs(segment: str, line_no: int) -> None:
            for piece in _split_unquoted_semicolons(segment):
                trimmed = piece.strip()
                if not trimmed:
                    continue
                m_spec = _GO_IMPORT_SPEC_RE.match(trimmed)
                if m_spec:
                    _record_import_spec(m_spec, line_no)

        stop_imports = False
        for idx, line in enumerate(import_lines, start=1):
            if stop_imports:
                break
            remaining = line
            while remaining.strip():
                if in_import_block:
                    close_pos = _find_unquoted_char(remaining, ")")
                    if close_pos != -1:
                        _parse_block_specs(remaining[:close_pos], idx)
                        in_import_block = False
                        remaining = remaining[close_pos + 1 :].lstrip()
                        if remaining.startswith(";"):
                            remaining = remaining[1:]
                        continue
                    _parse_block_specs(remaining, idx)
                    break

                # Outside an import block: process semicolon-separated top-level items
                # on this line (e.g., `package main; import "pkg"` or `import ( "pkg" )`).
                m_block = _GO_IMPORT_BLOCK_START_RE.match(remaining)
                if m_block:
                    in_import_block = True
                    remaining = remaining[m_block.end() :]
                    continue

                semi_pos = _find_unquoted_char(remaining, ";")
                if semi_pos != -1:
                    stmt = remaining[:semi_pos]
                    remaining = remaining[semi_pos + 1 :]
                else:
                    stmt = remaining
                    remaining = ""

                if _GO_TOP_LEVEL_DECL_RE.match(stmt):
                    stop_imports = True
                    break

                m_single = _GO_IMPORT_SINGLE_RE.match(stmt)
                if m_single:
                    _record_import_spec(m_single, idx)

        if not aliases:
            continue

        # Pass 2: strip comments AND string/raw/rune literals and scan selectors
        # across the full file text so multi-line selectors (`pkg.\nSymbol`, `pkg . Symbol`)
        # are captured accurately.
        code_only, _ = _strip_go_comments_preserve_lines(raw_text, strip_literals=True)
        starts = _line_starts(code_only)
        for local, (pkg_path, is_implicit) in aliases.items():
            sel_re = re.compile(
                rf"(?<![.\w]){re.escape(local)}\s*\.\s*(?P<ident>[A-Za-z_][A-Za-z0-9_]*)"
            )
            matched = False
            for sm in sel_re.finditer(code_only):
                matched = True
                ln = bisect.bisect_right(starts, sm.start())
                used_grains.add((pkg_path, sm.group("ident"), rel, max(1, ln)))
            if is_implicit and not matched:
                blind_spots.add("go:implicit-pkg-name")

    opaque_sorted = sorted(opaque_files)
    blind_sorted = sorted(blind_spots)
    complete = (
        (not scan_budget_hit)
        and (not opaque_sorted)
        and (not blind_sorted)
        and (not dot_imports)
    )

    usage = {
        "imported_packages": sorted(imported_packages),
        "used_grains": [
            {"pkg": pkg, "name": name, "file": f, "line": ln}
            for pkg, name, f, ln in sorted(
                used_grains, key=lambda r: (r[2], r[3], r[0], r[1])
            )
        ],
        "dot_imports": [
            {"pkg": pkg, "file": f, "line": ln}
            for pkg, f, ln in sorted(dot_imports, key=lambda r: (r[1], r[2], r[0]))
        ],
        "opaque_files": opaque_sorted,
        "files_scanned": files_scanned,
    }
    coverage = {
        "complete": complete,
        "blind_spots": blind_sorted,
        "scan_budget_hit": scan_budget_hit,
    }
    return usage, coverage, root_scope
