"""Pure-stdlib comment/string-aware JS/TS static usage extractor.

Produces exact ``NpmUsageFace`` + ``UsageFaceCoverage`` structures matching
``lapisa.usage-face/v1`` with zero third-party dependencies (no tree-sitter,
no Node.js execution). Fails closed (``coverage.complete = False``) on any
dynamic ``require()`` / ``import()``, unclosed comment/string syntax error,
opaque CJS destructuring key, escaping symlink, or scan-budget exhaustion.
"""

from __future__ import annotations

import errno
import json
import os
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final

from lapisa_extract.schema import (
    specifier_hits,
    validate_package_or_specifier,
    validate_relative_path,
)

DEFAULT_MAX_FILES: Final[int] = 5000
DEFAULT_MAX_TOTAL_BYTES: Final[int] = 50 * 1024 * 1024  # 50 MiB
DEFAULT_MAX_FILE_BYTES: Final[int] = 2 * 1024 * 1024  # 2 MiB

_JS_TS_EXTS: Final[frozenset[str]] = frozenset(
    {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
)
_SKIP_DIRS: Final[frozenset[str]] = frozenset(
    {
        "node_modules",
        ".git",
        ".hg",
        ".svn",
        "dist",
        "build",
        ".next",
        ".nuxt",
        ".svelte-kit",
        ".turbo",
        "coverage",
    }
)

_JS_IDENT_RE: Final = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*\Z")

# Tokens that may precede a regex literal `/.../` in JS/TS.
_REGEX_PREV_CHARS: Final[frozenset[str]] = frozenset("=(,[!&|?:;{}~^+-*%<>")
_REGEX_PREV_WORDS: Final[frozenset[str]] = frozenset(
    {"return", "case", "throw", "typeof", "void", "delete", "in", "of", "new", "yield", "await", "else"}
)

_JS_STR_LIT_GROUP: Final[str] = (
    r"(?P<q>['\"])(?P<spec>(?:\\[^\n]|(?!(?P=q))[^\\\n])*)(?P=q)"
)

# ESM import statement with clause (supports compact syntax like `import{a,b as c}from"pkg"`,
# `import*as ns from"pkg"`, `import _,{get}from"pkg"`).
_ESM_IMPORT_FROM_RE: Final = re.compile(
    r"(?<![.\w$])import(?:\s+|(?=[{*]))"
    r"(?:type(?:\s+(?!from\b)|(?=[{*])))?"
    r"(?P<clause>"
    r"\{[^}]*\}"
    r"|\*\s*as\s+[A-Za-z_$][A-Za-z0-9_$]*"
    r"|[A-Za-z_$][A-Za-z0-9_$]*(?:\s*,\s*(?:\*\s*as\s+[A-Za-z_$][A-Za-z0-9_$]*|\{[^}]*\}))?"
    r")"
    r"(?:(?<=\})\s*|\s+)from\s*"
    + _JS_STR_LIT_GROUP,
    re.DOTALL,
)
# ESM side-effect import: `import "<spec>"` or `import"<spec>"`
_ESM_IMPORT_BARE_RE: Final = re.compile(
    r"(?<![.\w$])import\s*" + _JS_STR_LIT_GROUP
)
# TypeScript `import x = require("<spec>")`
_TS_IMPORT_REQ_RE: Final = re.compile(
    r"(?<![.\w$])import\s+(?P<alias>[A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*require\s*\(\s*"
    + _JS_STR_LIT_GROUP
    + r"\s*\)"
)
# ESM export ... from "<spec>" (supports compact `export{a}from"pkg"`, `export*from"pkg"`)
_ESM_EXPORT_FROM_RE: Final = re.compile(
    r"(?<![.\w$])export(?:\s+|(?=[{*]))"
    r"(?:type(?:\s+(?!from\b)|(?=[{*])))?"
    r"(?P<clause>\*(?:\s*as\s+[A-Za-z_$][A-Za-z0-9_$]*)?|\{[^}]*\})"
    r"(?:(?<=[}*])\s*|\s+)from\s*"
    + _JS_STR_LIT_GROUP,
    re.DOTALL,
)
# CJS destructured require: `(const|let|var) { ... } = require("<spec>")` or `({ ... } = require("<spec>"))`
_CJS_DESTRUCT_RE: Final = re.compile(
    r"\{(?P<body>[^{}]*)\}\s*=\s*\(?\s*require\s*\(\s*"
    + _JS_STR_LIT_GROUP
    + r"\s*\)\s*\)?",
    re.DOTALL,
)
# CJS whole binding: `(const|let|var) name = require("<spec>")`
_CJS_WHOLE_BIND_RE: Final = re.compile(
    r"\b(?:const|let|var)\s+(?P<alias>[A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*require\s*\(\s*"
    + _JS_STR_LIT_GROUP
    + r"\s*\)\s*\)?"
)
# All require(...) calls (used to catch bare/chained static requires AND dynamic requires)
_REQUIRE_CALL_RE: Final = re.compile(
    r"(?<![.\w$])require\s*\(\s*(?P<arg>[^)]*?)\s*\)",
    re.DOTALL,
)
# All dynamic import(...) calls (both static literal and dynamic expression)
_IMPORT_CALL_RE: Final = re.compile(
    r"(?<![.\w$])import\s*\(\s*(?P<arg>[^)]*?)\s*\)",
    re.DOTALL,
)
_STRING_LIT_RE: Final = re.compile(
    r"^(?P<q>['\"])(?P<val>(?:\\[^\n]|(?!(?P=q))[^\\\n])*)(?P=q)\Z"
)
_SIMPLE_TEMPLATE_RE: Final = re.compile(
    r"^`(?P<val>(?:\\[^\n]|[^`\\$\n]|\$(?!\{))*)`\Z"
)
_INLINE_MEMBER_RE: Final = re.compile(r"^\s*(?:\?\.|\.)\s*(?P<member>[A-Za-z_$][A-Za-z0-9_$]*)")
_FUNC_DECL_PREFIX_RE: Final = re.compile(r"\bfunction\s*\Z")

_NAMED_SPEC_RE: Final = re.compile(
    r"^(?:type\s+)?(?P<orig>[A-Za-z_$][A-Za-z0-9_$]*)(?:\s+as\s+(?P<alias>[A-Za-z_$][A-Za-z0-9_$]*))?\Z"
)
_NS_CLAUSE_RE: Final = re.compile(r"\*\s*as\s+(?P<alias>[A-Za-z_$][A-Za-z0-9_$]*)")

_HELPER_PKGS: Final[frozenset[str]] = frozenset(
    {
        "tslib",
        "@babel/runtime",
        "@babel/runtime-corejs2",
        "@babel/runtime-corejs3",
        "@swc/helpers",
        "core-js",
        "core-js-pure",
        "regenerator-runtime",
    }
)


_HEX_DIGITS: Final[frozenset[str]] = frozenset("0123456789abcdefABCDEF")
_SIMPLE_JS_ESCAPES: Final[dict[str, str]] = {
    "\\": "\\",
    "'": "'",
    '"': '"',
    "`": "`",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
    "v": "\v",
}


def _decode_js_string_literal(raw: str) -> tuple[str | None, bool]:
    """Decode standard JS string escapes (``\\xNN``, ``\\uNNNN``, ``\\u{...}``, etc.).

    Returns ``(decoded_str, False)`` on success, or ``(None, True)`` if the
    literal contains any unrecognized, legacy/octal, or malformed escape so
    callers can fail closed.
    """
    if "\\" not in raw:
        return raw, False
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        if i + 1 >= n:
            return None, True
        nxt = raw[i + 1]
        if nxt in _SIMPLE_JS_ESCAPES:
            out.append(_SIMPLE_JS_ESCAPES[nxt])
            i += 2
        elif nxt == "0":
            # Only null escape `\0` when NOT followed by an octal/decimal digit.
            if i + 2 < n and raw[i + 2].isdigit():
                return None, True
            out.append("\x00")
            i += 2
        elif nxt == "x":
            if i + 4 > n:
                return None, True
            hex_part = raw[i + 2 : i + 4]
            if not all(c in _HEX_DIGITS for c in hex_part):
                return None, True
            out.append(chr(int(hex_part, 16)))
            i += 4
        elif nxt == "u":
            if i + 2 < n and raw[i + 2] == "{":
                end = raw.find("}", i + 3)
                if end == -1 or end == i + 3:
                    return None, True
                hex_part = raw[i + 3 : end]
                if not all(c in _HEX_DIGITS for c in hex_part):
                    return None, True
                cp = int(hex_part, 16)
                if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                    return None, True
                out.append(chr(cp))
                i = end + 1
            else:
                if i + 6 > n:
                    return None, True
                hex_part = raw[i + 2 : i + 6]
                if not all(c in _HEX_DIGITS for c in hex_part):
                    return None, True
                cp = int(hex_part, 16)
                if 0xD800 <= cp <= 0xDBFF:
                    # High surrogate: accept valid surrogate pair `\uD800..\uDBFF\uDC00..\uDFFF`
                    if (
                        i + 12 <= n
                        and raw[i + 6 : i + 8] == "\\u"
                        and all(c in _HEX_DIGITS for c in raw[i + 8 : i + 12])
                    ):
                        low = int(raw[i + 8 : i + 12], 16)
                        if 0xDC00 <= low <= 0xDFFF:
                            full_cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00)
                            out.append(chr(full_cp))
                            i += 12
                            continue
                    return None, True
                if 0xDC00 <= cp <= 0xDFFF:
                    return None, True
                out.append(chr(cp))
                i += 6
        elif nxt == "\n":
            i += 2
        elif nxt == "\r":
            i += 3 if (i + 2 < n and raw[i + 2] == "\n") else 2
        else:
            # Unrecognized / non-standard / octal escape (e.g. `\l`, `\154`) -> fail closed.
            return None, True
    return "".join(out), False


def _prev_non_ws_allows_regex(out: list[str]) -> bool:
    """Heuristic check whether a `/` at current position begins a regex literal."""
    j = len(out) - 1
    while j >= 0 and out[j] in (" ", "\t", "\r", "\n"):
        j -= 1
    if j < 0:
        return True
    ch = out[j]
    if ch in _REGEX_PREV_CHARS:
        return True
    if ch.isalnum() or ch in ("_", "$"):
        k = j
        while k >= 0 and (out[k].isalnum() or out[k] in ("_", "$")):
            k -= 1
        word = "".join(out[k + 1 : j + 1])
        return word in _REGEX_PREV_WORDS
    return False


def _strip_js_comments_preserve_lines(
    text: str, *, strip_strings: bool = False
) -> tuple[str, bool]:
    """Strip JS/TS comments preserving exact line numbers.

    When *strip_strings* is True, replaces quoted string bodies and static
    template-literal text chunks with spaces while **preserving** executable
    JS expressions inside ``${ ... }`` template interpolations (including
    nested templates, strings, comments, and object braces).
    Returns ``(cleaned, had_error)``.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    had_error = False
    # True when scanning static template text between `` ` `` / ``}`` and ``${`` / `` ` ``.
    in_template_text = False
    # Stack of nested `{` counts inside active `${ ... }` interpolation expressions.
    template_brace_stack: list[int] = []

    while i < n:
        ch = text[i]

        # Static text chunk inside a template literal `...`
        if in_template_text:
            if ch == "\\" and i + 1 < n:
                nxt = text[i + 1]
                if strip_strings:
                    out.append(" ")
                    out.append("\n" if nxt == "\n" else " ")
                else:
                    out.append(ch)
                    out.append(nxt)
                i += 2
                continue
            if ch == "`":
                out.append("`")
                in_template_text = False
                i += 1
                continue
            if ch == "$" and i + 1 < n and text[i + 1] == "{":
                template_brace_stack.append(0)
                in_template_text = False
                out.append("  " if strip_strings else "${")
                i += 2
                continue
            if ch == "\n":
                out.append("\n")
            else:
                out.append(" " if strip_strings else ch)
            i += 1
            continue

        # Single-line comment
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue

        # Multi-line block comment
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

        # Single- or double-quoted string literal
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            i += 1
            closed = False
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    if strip_strings:
                        out.append(" ")
                        out.append("\n" if nxt == "\n" else " ")
                    else:
                        out.append(c)
                        out.append(nxt)
                    i += 2
                    continue
                if c == quote:
                    out.append(c)
                    i += 1
                    closed = True
                    break
                if c == "\n":
                    out.append("\n")
                    i += 1
                    had_error = True
                    closed = True
                    break
                out.append(" " if strip_strings else c)
                i += 1
            if not closed:
                had_error = True
            continue

        # Template literal opening `` ` `` (works both at top level and nested inside `${...}`)
        if ch == "`":
            out.append("`")
            in_template_text = True
            i += 1
            continue

        # Track braces when inside a template-literal `${ ... }` expression
        if template_brace_stack:
            if ch == "{":
                template_brace_stack[-1] += 1
                out.append(ch)
                i += 1
                continue
            if ch == "}":
                if template_brace_stack[-1] == 0:
                    template_brace_stack.pop()
                    in_template_text = True
                    out.append(" " if strip_strings else "}")
                else:
                    template_brace_stack[-1] -= 1
                    out.append(ch)
                i += 1
                continue

        # Regex literal `/.../`
        if ch == "/" and _prev_non_ws_allows_regex(out):
            j = i + 1
            in_class = False
            found_close = False
            while j < n and text[j] != "\n":
                rc = text[j]
                if rc == "\\" and j + 1 < n and text[j + 1] != "\n":
                    j += 2
                    continue
                if rc == "[":
                    in_class = True
                elif rc == "]":
                    in_class = False
                elif rc == "/" and not in_class:
                    found_close = True
                    j += 1
                    while j < n and text[j].isalpha():
                        j += 1
                    break
                j += 1
            if found_close:
                out.append(" " * (j - i) if strip_strings else text[i:j])
                i = j
                continue

        out.append(ch)
        i += 1

    if in_template_text or template_brace_stack:
        had_error = True

    return "".join(out), had_error


def _is_safe_npm_specifier(spec: str, package: str) -> bool:
    if not specifier_hits(package, spec):
        return False
    try:
        validate_package_or_specifier(spec, field_name="npm.specifier")
        return True
    except ValueError:
        return False


def _line_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _parse_named_brace_list(
    brace_body: str,
    base_pos: int,
    cleaned: str,
    spec: str,
    rel: str,
    kind: str,
) -> tuple[list[dict[str, Any]], int]:
    out: list[dict[str, Any]] = []
    opaque = 0
    offset = 0
    for chunk in brace_body.split(","):
        item = chunk.strip()
        if item:
            m = _NAMED_SPEC_RE.fullmatch(item)
            if m:
                orig = m.group("orig")
                idx = brace_body.find(item, offset)
                ln = _line_at(cleaned, base_pos + max(0, idx))
                out.append(
                    {
                        "specifier": spec,
                        "name": orig,
                        "file": rel,
                        "line": max(1, ln),
                        "kind": kind,
                    }
                )
            else:
                opaque += 1
        offset += len(chunk) + 1
    return out, opaque


def _parse_cjs_destruct_body(
    body: str, base_pos: int, cleaned: str, spec: str, rel: str
) -> tuple[list[dict[str, Any]], int]:
    out: list[dict[str, Any]] = []
    opaque = 0
    offset = 0
    for chunk in body.split(","):
        item = chunk.strip()
        if not item:
            offset += len(chunk) + 1
            continue
        idx = body.find(item, offset)
        ln = max(1, _line_at(cleaned, base_pos + max(0, idx)))
        offset += len(chunk) + 1
        if item.startswith("...") or item.startswith("["):
            opaque += 1
            continue
        # Strip default initializer `= ...`
        key_part = item.split("=", 1)[0].strip()
        # Handle rename `orig: alias`
        if ":" in key_part:
            raw_key = key_part.split(":", 1)[0].strip()
            if (len(raw_key) >= 2) and (
                (raw_key[0] == '"' and raw_key[-1] == '"')
                or (raw_key[0] == "'" and raw_key[-1] == "'")
            ):
                raw_key = raw_key[1:-1]
            if _JS_IDENT_RE.fullmatch(raw_key):
                out.append(
                    {
                        "specifier": spec,
                        "name": raw_key,
                        "file": rel,
                        "line": ln,
                        "kind": "cjs_require",
                    }
                )
            else:
                opaque += 1
        elif _JS_IDENT_RE.fullmatch(key_part):
            out.append(
                {
                    "specifier": spec,
                    "name": key_part,
                    "file": rel,
                    "line": ln,
                    "kind": "cjs_require",
                }
            )
        else:
            opaque += 1
    return out, opaque


def _iter_js_ts_files(repo_path: Path) -> Iterator[Path]:
    for root, dirs, files in os.walk(repo_path, topdown=True, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        root_p = Path(root)
        for fname in sorted(files):
            if Path(fname).suffix.lower() in _JS_TS_EXTS:
                yield root_p / fname


def _scan_tool_face_hits(
    repo_path: Path, resolved_root: Path, package: str, *, max_dirs: int = 500
) -> int:
    """Count static toolchain/config references to *package* (package.json, tsconfig, config files)."""
    hits = 0
    pkg_short = package.split("/")[-1]
    pkg_word_re = re.compile(rf"(?<![A-Za-z0-9_./-]){re.escape(pkg_short)}(?![A-Za-z0-9_-])")
    bin_aliases: dict[str, tuple[str, ...]] = {
        "typescript": ("tsc",),
        "@biomejs/biome": ("biome",),
        "tailwindcss": ("tailwind",),
    }
    extra_bins = bin_aliases.get(package, ())

    # 1. package.json scripts & imports (bounded directory walk)
    checked_pkg_json = 0
    dirs_visited = 0
    for root, dirs, files in os.walk(repo_path, topdown=True, followlinks=False):
        dirs_visited += 1
        if dirs_visited > max_dirs:
            dirs[:] = []
            break
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        root_p = Path(root)
        for fname in sorted(files):
            fpath = root_p / fname
            if fname == "package.json" and checked_pkg_json < 20:
                checked_pkg_json += 1
                try:
                    rf = fpath.resolve(strict=True)
                    rf.relative_to(resolved_root)
                    if rf.stat().st_size > DEFAULT_MAX_FILE_BYTES:
                        continue
                    doc = json.loads(rf.read_text(encoding="utf-8", errors="replace"))
                except (OSError, ValueError, RuntimeError):
                    continue
                if isinstance(doc, dict):
                    scripts = doc.get("scripts")
                    if isinstance(scripts, dict):
                        for cmd in scripts.values():
                            if not isinstance(cmd, str):
                                continue
                            if pkg_word_re.search(cmd) or any(
                                re.search(rf"\b{re.escape(b)}\b", cmd) for b in extra_bins
                            ):
                                hits += 1
            elif fname.startswith("tsconfig") and fname.endswith(".json"):
                try:
                    rf = fpath.resolve(strict=True)
                    rf.relative_to(resolved_root)
                    if rf.stat().st_size > DEFAULT_MAX_FILE_BYTES:
                        continue
                    raw = rf.read_text(encoding="utf-8", errors="replace")
                    cleaned, _ = _strip_js_comments_preserve_lines(raw)
                    cleaned = re.sub(r",\s*([}\]])", r"\1", cleaned)
                    doc = json.loads(cleaned)
                except (OSError, ValueError, RuntimeError):
                    continue
                if isinstance(doc, dict):
                    co = doc.get("compilerOptions")
                    if isinstance(co, dict):
                        jsx_src = co.get("jsxImportSource")
                        if isinstance(jsx_src, str) and specifier_hits(package, jsx_src):
                            hits += 1
                        if package == "tslib" and co.get("importHelpers") is True:
                            hits += 1
                        types = co.get("types")
                        if isinstance(types, list) and package in types:
                            hits += 1
            else:
                low = fname.lower()
                if (
                    low.startswith(f"{pkg_short.lower()}.config.")
                    or low.startswith(f".{pkg_short.lower()}rc")
                ):
                    hits += 1
                if package in _HELPER_PKGS and (
                    low.startswith(("babel.config.", ".babelrc", ".swcrc"))
                ):
                    hits += 1
    return hits


def scan_npm_usage(
    repo_path: Path,
    package: str,
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Scan *repo_path* for static JS/TS usages of npm *package*.

    Returns ``(usage_dict, coverage_dict, root_scope)`` matching
    ``NpmUsageFace`` and ``UsageFaceCoverage``.
    """
    resolved_root = repo_path.resolve()

    imported_specifiers: set[str] = set()
    named_imports: set[tuple[str, str, str, int, str]] = set()
    whole_bindings: set[tuple[str, str, int]] = set()
    member_accesses: set[tuple[str, str, str, int]] = set()
    blind_spots: set[str] = set()

    opaque_dynamic_count = 0
    scan_budget_hit = False
    files_scanned = 0
    files_seen = 0
    total_bytes = 0

    for file_path in _iter_js_ts_files(repo_path):
        if files_seen >= max_files:
            scan_budget_hit = True
            blind_spots.add("npm:scan-budget-exhausted")
            break
        files_seen += 1

        # Symlink containment check BEFORE opening any file
        try:
            try:
                os.stat(file_path)
            except OSError as exc:
                if getattr(exc, "errno", None) == errno.ELOOP:
                    blind_spots.add("npm:symlink-loop")
                elif file_path.is_symlink():
                    blind_spots.add("npm:symlink-outside-repo")
                else:
                    blind_spots.add("npm:unreadable-files")
                continue
            resolved_file = file_path.resolve(strict=True)
            resolved_file.relative_to(resolved_root)
        except RuntimeError:
            blind_spots.add("npm:symlink-loop")
            continue
        except (OSError, ValueError):
            blind_spots.add("npm:symlink-outside-repo")
            continue

        if not resolved_file.is_file():
            continue

        try:
            rel = validate_relative_path(
                resolved_file.relative_to(resolved_root).as_posix(),
                allow_dot=False,
            )
        except ValueError:
            blind_spots.add("npm:unreadable-files")
            continue

        try:
            fsize = resolved_file.stat().st_size
        except OSError:
            blind_spots.add("npm:unreadable-files")
            continue

        if fsize > max_file_bytes:
            scan_budget_hit = True
            blind_spots.add("npm:oversize-files")
            continue

        if total_bytes + fsize > max_total_bytes:
            scan_budget_hit = True
            blind_spots.add("npm:scan-budget-exhausted")
            break

        try:
            raw_text = resolved_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            blind_spots.add("npm:unreadable-files")
            continue

        total_bytes += fsize
        files_scanned += 1

        cleaned, had_err = _strip_js_comments_preserve_lines(
            raw_text, strip_strings=False
        )
        if had_err:
            blind_spots.add("npm:parse-errors")

        # Track local whole-module bindings in this file: local_ident -> specifier
        local_bindings: dict[str, str] = {}

        def _decode_spec(raw_spec: str) -> str | None:
            nonlocal opaque_dynamic_count
            decoded, esc_err = _decode_js_string_literal(raw_spec)
            if esc_err or decoded is None:
                opaque_dynamic_count += 1
                blind_spots.add("npm:escaped-specifier")
                return None
            return decoded

        # 1. ESM `import <clause> from "<spec>"`
        for m in _ESM_IMPORT_FROM_RE.finditer(cleaned):
            spec = _decode_spec(m.group("spec"))
            if spec is None or not specifier_hits(package, spec):
                continue
            if not _is_safe_npm_specifier(spec, package):
                blind_spots.add("npm:unsafe-specifier")
                continue
            imported_specifiers.add(spec)
            clause = m.group("clause").strip()
            stmt_line = _line_at(cleaned, m.start())

            # Extract named imports `{ ... }`
            brace_idx = clause.find("{")
            brace_end = clause.rfind("}")
            if brace_idx != -1 and brace_end > brace_idx:
                body = clause[brace_idx + 1 : brace_end]
                body_abs_pos = m.start("clause") + brace_idx + 1
                parsed_named, named_opaque = _parse_named_brace_list(
                    body, body_abs_pos, cleaned, spec, rel, "import"
                )
                for item in parsed_named:
                    named_imports.add(
                        (
                            item["specifier"],
                            item["name"],
                            item["file"],
                            item["line"],
                            item["kind"],
                        )
                    )
                if named_opaque > 0:
                    opaque_dynamic_count += named_opaque
                    blind_spots.add("npm:unparsed-import-spec")
                prefix = clause[:brace_idx].strip().rstrip(",").strip()
            else:
                prefix = clause

            # Namespace import `* as ns`
            m_ns = _NS_CLAUSE_RE.search(prefix)
            if m_ns:
                whole_bindings.add((spec, rel, max(1, stmt_line)))
                local_bindings[m_ns.group("alias")] = spec
                prefix = prefix[: m_ns.start()].strip().rstrip(",").strip()

            # Default import identifier
            if prefix and _JS_IDENT_RE.fullmatch(prefix):
                whole_bindings.add((spec, rel, max(1, stmt_line)))
                local_bindings[prefix] = spec

        # 2. ESM side-effect `import "<spec>"`
        for m in _ESM_IMPORT_BARE_RE.finditer(cleaned):
            spec = _decode_spec(m.group("spec"))
            if spec is None or not specifier_hits(package, spec):
                continue
            if not _is_safe_npm_specifier(spec, package):
                blind_spots.add("npm:unsafe-specifier")
                continue
            imported_specifiers.add(spec)

        # 3. TypeScript `import x = require("<spec>")`
        for m in _TS_IMPORT_REQ_RE.finditer(cleaned):
            spec = _decode_spec(m.group("spec"))
            if spec is None or not specifier_hits(package, spec):
                continue
            if not _is_safe_npm_specifier(spec, package):
                blind_spots.add("npm:unsafe-specifier")
                continue
            imported_specifiers.add(spec)
            ln = _line_at(cleaned, m.start())
            whole_bindings.add((spec, rel, max(1, ln)))
            local_bindings[m.group("alias")] = spec

        # 4. ESM `export ... from "<spec>"`
        for m in _ESM_EXPORT_FROM_RE.finditer(cleaned):
            spec = _decode_spec(m.group("spec"))
            if spec is None or not specifier_hits(package, spec):
                continue
            if not _is_safe_npm_specifier(spec, package):
                blind_spots.add("npm:unsafe-specifier")
                continue
            imported_specifiers.add(spec)
            clause = m.group("clause").strip()
            ln = _line_at(cleaned, m.start())
            if clause.startswith("*"):
                whole_bindings.add((spec, rel, max(1, ln)))
            elif clause.startswith("{") and clause.endswith("}"):
                body = clause[1:-1]
                body_abs_pos = m.start("clause") + 1
                parsed_named, named_opaque = _parse_named_brace_list(
                    body, body_abs_pos, cleaned, spec, rel, "export_from"
                )
                for item in parsed_named:
                    named_imports.add(
                        (
                            item["specifier"],
                            item["name"],
                            item["file"],
                            item["line"],
                            item["kind"],
                        )
                    )
                if named_opaque > 0:
                    opaque_dynamic_count += named_opaque
                    blind_spots.add("npm:unparsed-import-spec")

        # 5. CJS destructured `const { a, b } = require("<spec>")`
        destruct_spans: list[tuple[int, int]] = []
        for m in _CJS_DESTRUCT_RE.finditer(cleaned):
            spec = _decode_spec(m.group("spec"))
            if spec is None or not specifier_hits(package, spec):
                continue
            if not _is_safe_npm_specifier(spec, package):
                blind_spots.add("npm:unsafe-specifier")
                continue
            imported_specifiers.add(spec)
            destruct_spans.append((m.start(), m.end()))
            items, cjs_opaque = _parse_cjs_destruct_body(
                m.group("body"), m.start("body"), cleaned, spec, rel
            )
            for item in items:
                named_imports.add(
                    (
                        item["specifier"],
                        item["name"],
                        item["file"],
                        item["line"],
                        item["kind"],
                    )
                )
            if cjs_opaque > 0:
                opaque_dynamic_count += cjs_opaque
                blind_spots.add("npm:opaque-cjs-key")

        # 6. CJS whole binding `const pkg = require("<spec>")`
        for m in _CJS_WHOLE_BIND_RE.finditer(cleaned):
            spec = _decode_spec(m.group("spec"))
            if spec is None or not specifier_hits(package, spec):
                continue
            if not _is_safe_npm_specifier(spec, package):
                blind_spots.add("npm:unsafe-specifier")
                continue
            imported_specifiers.add(spec)
            ln = _line_at(cleaned, m.start())
            whole_bindings.add((spec, rel, max(1, ln)))
            local_bindings[m.group("alias")] = spec

        # 7. All `require(...)` calls (catch inline/bare static requires & dynamic requires)
        for m in _REQUIRE_CALL_RE.finditer(cleaned):
            # Skip `function require(...)` declarations
            prefix_slice = cleaned[max(0, m.start() - 20) : m.start()]
            if _FUNC_DECL_PREFIX_RE.search(prefix_slice):
                continue
            arg = m.group("arg").strip()
            if not arg:
                continue
            lit_m = _STRING_LIT_RE.fullmatch(arg) or _SIMPLE_TEMPLATE_RE.fullmatch(arg)
            if lit_m:
                spec = _decode_spec(lit_m.group("val"))
                if spec is None or not specifier_hits(package, spec):
                    continue
                if not _is_safe_npm_specifier(spec, package):
                    blind_spots.add("npm:unsafe-specifier")
                    continue
                imported_specifiers.add(spec)
                # If not already covered by a destructuring assignment, record whole binding
                if not any(s <= m.start() < e for s, e in destruct_spans):
                    ln = _line_at(cleaned, m.start())
                    whole_bindings.add((spec, rel, max(1, ln)))
                    # Check chained inline member access `require("pkg").foo`
                    tail = cleaned[m.end() : m.end() + 80]
                    mm = _INLINE_MEMBER_RE.match(tail)
                    if mm:
                        member_accesses.add(
                            (spec, mm.group("member"), rel, max(1, ln))
                        )
            else:
                opaque_dynamic_count += 1
                blind_spots.add("npm:dynamic-require")

        # 8. Dynamic `import(...)` calls
        for m in _IMPORT_CALL_RE.finditer(cleaned):
            prefix_slice = cleaned[max(0, m.start() - 20) : m.start()]
            if _FUNC_DECL_PREFIX_RE.search(prefix_slice):
                continue
            arg = m.group("arg").strip()
            if not arg:
                continue
            lit_m = _STRING_LIT_RE.fullmatch(arg) or _SIMPLE_TEMPLATE_RE.fullmatch(arg)
            if lit_m:
                spec = _decode_spec(lit_m.group("val"))
                if spec is None or not specifier_hits(package, spec):
                    continue
                if not _is_safe_npm_specifier(spec, package):
                    blind_spots.add("npm:unsafe-specifier")
                    continue
                imported_specifiers.add(spec)
                ln = _line_at(cleaned, m.start())
                whole_bindings.add((spec, rel, max(1, ln)))
            else:
                opaque_dynamic_count += 1
                blind_spots.add("npm:dynamic-import")

        # 9. Member accesses on local whole-module bindings (preserving `${...}` expressions!)
        if local_bindings:
            code_only, _ = _strip_js_comments_preserve_lines(
                raw_text, strip_strings=True
            )
            for local_name, spec in local_bindings.items():
                dot_re = re.compile(
                    rf"(?<![.\w$]){re.escape(local_name)}\s*(?:\?\.|\.)\s*(?P<member>[A-Za-z_$][A-Za-z0-9_$]*)"
                )
                for mm in dot_re.finditer(code_only):
                    ln = _line_at(code_only, mm.start())
                    member_accesses.add((spec, mm.group("member"), rel, max(1, ln)))
                bracket_re = re.compile(
                    rf"(?<![.\w$]){re.escape(local_name)}\s*\["
                )
                for _bm in bracket_re.finditer(code_only):
                    opaque_dynamic_count += 1
                    blind_spots.add("npm:dynamic-member-access")

    tool_hits = _scan_tool_face_hits(
        repo_path, resolved_root, package, max_dirs=max(50, min(500, max_files))
    )
    blind_sorted = sorted(blind_spots)
    complete = (not scan_budget_hit) and (not blind_sorted) and (opaque_dynamic_count == 0)

    usage = {
        "imported_specifiers": sorted(imported_specifiers),
        "named_imports": [
            {
                "specifier": sp,
                "name": name,
                "file": f,
                "line": ln,
                "kind": kind,
            }
            for sp, name, f, ln, kind in sorted(
                named_imports, key=lambda r: (r[2], r[3], r[0], r[1], r[4])
            )
        ],
        "whole_module_bindings": [
            {"specifier": sp, "file": f, "line": ln}
            for sp, f, ln in sorted(
                whole_bindings, key=lambda r: (r[1], r[2], r[0])
            )
        ],
        "member_accesses": [
            {"specifier": sp, "member": mem, "file": f, "line": ln}
            for sp, mem, f, ln in sorted(
                member_accesses, key=lambda r: (r[2], r[3], r[0], r[1])
            )
        ],
        "opaque_dynamic_count": opaque_dynamic_count,
        "tool_face_hits": tool_hits,
        "files_scanned": files_scanned,
    }
    coverage = {
        "complete": complete,
        "blind_spots": blind_sorted,
        "scan_budget_hit": scan_budget_hit,
    }
    return usage, coverage, "."
