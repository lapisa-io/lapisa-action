"""Canonical ``lapisa.usage-face/v1`` contract, digest, and fail-closed validator.

Pure Python stdlib only (zero third-party runtime dependencies). Wire-compatible
byte-for-byte with Lapisa Mode B Cloud Oracle's ``lapisa.usage-face/v1`` schema
and ``compute_content_digest()``.

Invariants:
  - Zero source-code egress: rejects ``source``, ``snippet``, ``code``,
    ``content``, and ``raw_line`` keys anywhere in the payload tree.
  - Zero machine-path leakage: rejects absolute paths, home-relative paths,
    Windows drive prefixes, backslashes, and ``..`` traversal segments.
  - Symlink-refusing file output: refuses symlinks in target path or parent
    directories (allowing macOS OS-root symlinks ``/var``, ``/tmp``, ``/etc``).
  - Fail-closed validation: enforces exact keys, payload <= 5 MiB, JSON depth
    <= 32, closed ``blind_spots`` tags, coverage invariants, and SHA-256 digest.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import hmac
import json
import os
import re
import secrets
from pathlib import Path
from typing import Any, Final

SCHEMA_VERSION: Final[str] = "lapisa.usage-face/v1"
BATCH_SCHEMA_VERSION: Final[str] = "lapisa.usage-face-batch/v1"
MAX_PAYLOAD_BYTES: Final[int] = 5 * 1024 * 1024  # 5 MiB
MAX_JSON_DEPTH: Final[int] = 32
DEFAULT_MAX_PR_TARGETS: Final[int] = 20
MAX_PR_TARGETS_CAP: Final[int] = 50
MAX_GIT_DIFF_BYTES: Final[int] = 10 * 1024 * 1024  # 10 MiB

ENGINE_VERSION: Final[str] = "lapisa-extract-0.6.0"
PY_USAGE_GRAMMAR: Final[str] = "py-ast-usage-v1"
NPM_USAGE_GRAMMAR: Final[str] = "js-stdlib-v1"
GO_USAGE_GRAMMAR: Final[str] = "go-stdlib-v1"

DISALLOWED_SOURCE_KEYS: Final[frozenset[str]] = frozenset(
    {"source", "snippet", "code", "content", "raw_line"}
)

ECOSYSTEMS: Final[frozenset[str]] = frozenset({"python", "npm", "go"})

PYTHON_DYNAMIC_KINDS: Final[frozenset[str]] = frozenset(
    {
        "getattr",
        "getattr_fanout",
        "star_import",
        "import_module",
        "dunder_import",
        "receiver_residual",
        "reexport_getattr",
        "reexport_star",
        "reexport_dynamic_import",
        "reexport_cycle_bound",
        "reexport_unresolved",
        "dynamic",
    }
)

NPM_NAMED_IMPORT_KINDS: Final[frozenset[str]] = frozenset(
    {"import", "export_from", "cjs_require"}
)

_HEX_SHA_RE: Final = re.compile(r"^[0-9a-f]{7,64}\Z", re.ASCII)
_GIT_SHA_RE: Final = re.compile(r"^[0-9a-fA-F]{7,40}\Z", re.ASCII)
_GIT_SHA40_RE: Final = re.compile(r"^[0-9a-fA-F]{40}\Z", re.ASCII)
_DIGEST_RE: Final = re.compile(r"^sha256:[0-9a-f]{64}\Z", re.ASCII)
_WIN_DRIVE_RE: Final = re.compile(r"^[A-Za-z]:")
_URL_SCHEME_RE: Final = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_BLIND_SPOT_TAG_RE: Final = re.compile(
    r"^[a-z0-9]+:[a-z0-9][a-z0-9_.-]*(?::[a-z0-9_.-]+)?\Z", re.ASCII
)
_PY_PKG_RE: Final = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?\Z", re.ASCII)
MAX_PY_MODULE_NAME_LEN: Final[int] = 256
_PY_IMPORTED_MODULE_RE: Final = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\Z", re.ASCII
)
_NPM_PKG_RE: Final = re.compile(r"^(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+\Z", re.ASCII)
_GO_PATH_SEG_RE: Final = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._~+-]*\Z", re.ASCII)

_SAFE_OS_ROOT_SYMLINKS: Final[frozenset[str]] = frozenset({"/var", "/tmp", "/etc"})

_TOP_LEVEL_KEYS: Final[frozenset[str]] = frozenset(
    {
        "schema_version",
        "extractor_version",
        "ecosystem",
        "target",
        "repo",
        "usage",
        "coverage",
        "content_digest",
    }
)
_EXTRACTOR_KEYS: Final[frozenset[str]] = frozenset(
    {"engine_version", "py_grammar", "npm_grammar", "go_grammar"}
)
_TARGET_KEYS: Final[frozenset[str]] = frozenset(
    {"package", "manifest_path", "from_version", "to_version"}
)
_REPO_KEYS: Final[frozenset[str]] = frozenset({"head_sha", "root_scope"})
_COVERAGE_KEYS: Final[frozenset[str]] = frozenset(
    {"complete", "blind_spots", "scan_budget_hit"}
)
_PY_USAGE_KEYS: Final[frozenset[str]] = frozenset(
    {
        "imported_modules",
        "symbol_uses",
        "dynamic_sites",
        "opaque_files",
        "truncated",
        "files_scanned",
    }
)
_PY_SYMBOL_USE_KEYS: Final[frozenset[str]] = frozenset(
    {"symbol", "file", "line", "use_kind"}
)
_PY_DYNAMIC_SITE_KEYS: Final[frozenset[str]] = frozenset({"file", "line", "kind"})
_NPM_USAGE_KEYS: Final[frozenset[str]] = frozenset(
    {
        "imported_specifiers",
        "named_imports",
        "whole_module_bindings",
        "member_accesses",
        "opaque_dynamic_count",
        "tool_face_hits",
        "files_scanned",
    }
)
_NPM_NAMED_IMPORT_KEYS: Final[frozenset[str]] = frozenset(
    {"specifier", "name", "file", "line", "kind"}
)
_NPM_WHOLE_BINDING_KEYS: Final[frozenset[str]] = frozenset(
    {"specifier", "file", "line"}
)
_NPM_MEMBER_ACCESS_KEYS: Final[frozenset[str]] = frozenset(
    {"specifier", "member", "file", "line"}
)
_GO_USAGE_KEYS: Final[frozenset[str]] = frozenset(
    {
        "imported_packages",
        "used_grains",
        "dot_imports",
        "opaque_files",
        "files_scanned",
    }
)
_GO_USED_GRAIN_KEYS: Final[frozenset[str]] = frozenset({"pkg", "name", "file", "line"})
_GO_DOT_IMPORT_KEYS: Final[frozenset[str]] = frozenset({"pkg", "file", "line"})


class UsageFaceValidationError(ValueError):
    """Raised when a usage-face-v1 payload violates the fail-closed contract."""


class DiffSizeLimitExceededError(UsageFaceValidationError):
    """Raised when a PR git diff or diff file exceeds MAX_GIT_DIFF_BYTES."""


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_exact_keys(
    obj: Any, expected: frozenset[str], *, context: str
) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise UsageFaceValidationError(f"{context} must be a JSON object")
    keys = set(obj.keys())
    extra = keys - expected
    if extra:
        raise UsageFaceValidationError(
            f"{context} contains disallowed extra keys: {sorted(extra)}"
        )
    missing = expected - keys
    if missing:
        raise UsageFaceValidationError(
            f"{context} missing required keys: {sorted(missing)}"
        )
    return obj


def _require_nonempty_str(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not value:
        raise UsageFaceValidationError(f"{field_name} must be a non-empty string")
    return value


def _require_int_ge(value: Any, minimum: int, *, field_name: str) -> int:
    if not _is_strict_int(value) or value < minimum:
        raise UsageFaceValidationError(
            f"{field_name} must be an integer >= {minimum}, got {value!r}"
        )
    return value


def _require_bool(value: Any, *, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise UsageFaceValidationError(f"{field_name} must be a boolean")
    return value


def _validate_no_control_or_ws(value: str, field_name: str) -> None:
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in value):
        raise ValueError(
            f"{field_name} must not contain whitespace or control characters"
        )


def validate_relative_path(value: str, *, allow_dot: bool = False) -> str:
    """Validate a strict relative POSIX path (forbids absolute paths, ``..``, ``\\``)."""
    if not isinstance(value, str):
        raise ValueError("path must be a string")
    if not value:
        raise ValueError("path must not be empty")
    if "\x00" in value or "\n" in value or "\r" in value:
        raise ValueError("path contains forbidden control characters")
    if "\\" in value:
        raise ValueError("path must use POSIX forward slashes")
    if value.startswith("/") or value.startswith("~") or _WIN_DRIVE_RE.match(value):
        raise ValueError(f"absolute or home-relative path forbidden: {value!r}")
    if value == ".":
        if allow_dot:
            return "."
        raise ValueError("'.' is not allowed for this file path")
    for part in value.split("/"):
        if part in ("", ".", ".."):
            raise ValueError(f"unsafe relative path segment in {value!r}")
    return value


def validate_lexical_rel_path(raw: str | Path, *, allow_dot: bool = False) -> str:
    """Validate a repo-relative POSIX path lexically WITHOUT resolving symlinks."""
    if isinstance(raw, Path):
        text = raw.as_posix()
    elif isinstance(raw, str):
        text = raw
    else:
        raise UsageFaceValidationError(
            f"path must be str or Path, got {type(raw).__name__}"
        )
    if text.startswith("./"):
        text = text[2:]
    try:
        return validate_relative_path(text, allow_dot=allow_dot)
    except ValueError as exc:
        raise UsageFaceValidationError(str(exc)) from exc


def normalize_rel_path(
    raw: str | Path, repo_path: Path, *, allow_dot: bool = False
) -> str:
    """Normalize *raw* into a validated repo-relative POSIX path contained in *repo_path*."""
    text = str(raw).replace("\\", "/").strip()
    if text in ("", "."):
        if allow_dot:
            return "."
        raise UsageFaceValidationError(f"empty or '.' file path not permitted: {raw!r}")
    if text.startswith("./"):
        text = text[2:]
    cand = Path(text)
    if cand.is_absolute():
        try:
            try:
                os.stat(cand)
            except FileNotFoundError:
                pass
            except OSError as exc:
                if getattr(exc, "errno", None) == errno.ELOOP:
                    raise UsageFaceValidationError(
                        f"path contains symlink loop: {raw!r}"
                    ) from exc
            rel = cand.resolve().relative_to(repo_path.resolve()).as_posix()
        except UsageFaceValidationError:
            raise
        except (OSError, ValueError, RuntimeError) as exc:
            raise UsageFaceValidationError(
                f"path escapes repository root or contains symlink loop: {raw!r}"
            ) from exc
        text = rel if rel else "."
    else:
        try:
            resolved_root = repo_path.resolve()
            cand_path = resolved_root / text
            try:
                os.stat(cand_path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                if getattr(exc, "errno", None) == errno.ELOOP:
                    raise UsageFaceValidationError(
                        f"relative path contains symlink loop: {raw!r}"
                    ) from exc
            cand_path.resolve().relative_to(resolved_root)
        except UsageFaceValidationError:
            raise
        except (OSError, ValueError, RuntimeError) as exc:
            raise UsageFaceValidationError(
                f"relative path escapes repository root or contains symlink loop: {raw!r}"
            ) from exc
    try:
        return validate_relative_path(text, allow_dot=allow_dot)
    except ValueError as exc:
        raise UsageFaceValidationError(str(exc)) from exc


def validate_package_or_specifier(value: str, *, field_name: str) -> str:
    """Validate package identifiers and npm bare specifiers; reject URLs/paths/creds."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if not value:
        raise ValueError(f"{field_name} must not be empty")
    _validate_no_control_or_ws(value, field_name)
    if "://" in value or _URL_SCHEME_RE.match(value) or _WIN_DRIVE_RE.match(value):
        raise ValueError(
            f"{field_name} must not contain URL scheme or drive prefix: {value!r}"
        )
    if ":" in value:
        raise ValueError(
            f"{field_name} must not contain ':' (URL/credential/path hazard): {value!r}"
        )
    if "?" in value or "#" in value:
        raise ValueError(
            f"{field_name} must not contain query/fragment characters ('?' or '#'): {value!r}"
        )
    if "\\" in value or value.startswith(("/", "~", ".")):
        raise ValueError(f"{field_name} must not be a filesystem path: {value!r}")
    if "@" in value:
        if not value.startswith("@") or "@" in value[1:] or "/" not in value:
            raise ValueError(
                f"{field_name} contains forbidden '@' userinfo or malformed scope: {value!r}"
            )
        scope_part = value.split("/", 1)[0]
        if len(scope_part) < 2 or scope_part[1:] in (".", ".."):
            raise ValueError(f"{field_name} has invalid npm scope: {value!r}")
    for seg in value.split("/"):
        if seg in ("", ".", ".."):
            raise ValueError(
                f"{field_name} contains unsafe path traversal segment: {value!r}"
            )
    return value


def validate_python_package(value: str, *, field_name: str) -> str:
    validate_package_or_specifier(value, field_name=field_name)
    if not _PY_PKG_RE.fullmatch(value):
        raise ValueError(f"{field_name} is not a valid Python package name: {value!r}")
    return value


def validate_python_module_name(
    value: str, *, field_name: str = "usage.imported_modules"
) -> str:
    """Validate a strict dotted Python module identifier (len <= 256)."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} entry must be a string")
    if not value or len(value) > MAX_PY_MODULE_NAME_LEN:
        raise ValueError(
            f"{field_name} entry must be 1..{MAX_PY_MODULE_NAME_LEN} chars, got len={len(value)}"
        )
    if not _PY_IMPORTED_MODULE_RE.fullmatch(value):
        raise ValueError(
            f"{field_name} entry is not a valid dotted Python module identifier: {value!r}"
        )
    return value


def validate_npm_package(value: str, *, field_name: str) -> str:
    validate_package_or_specifier(value, field_name=field_name)
    if not _NPM_PKG_RE.fullmatch(value):
        raise ValueError(f"{field_name} is not a valid npm package name: {value!r}")
    return value


def validate_go_module_path(value: str, *, field_name: str) -> str:
    validate_package_or_specifier(value, field_name=field_name)
    if "@" in value or ".." in value:
        raise ValueError(
            f"{field_name} is not a valid Go module/package path: {value!r}"
        )
    for seg in value.split("/"):
        if not _GO_PATH_SEG_RE.fullmatch(seg):
            raise ValueError(
                f"{field_name} contains invalid Go path segment {seg!r}: {value!r}"
            )
    return value


def validate_package_for_ecosystem(
    ecosystem: str, value: str, *, field_name: str
) -> str:
    if ecosystem == "python":
        return validate_python_package(value, field_name=field_name)
    if ecosystem == "npm":
        return validate_npm_package(value, field_name=field_name)
    if ecosystem == "go":
        return validate_go_module_path(value, field_name=field_name)
    raise ValueError(f"unsupported ecosystem {ecosystem!r}")


def specifier_hits(package: str, spec: str) -> bool:
    """Return True if npm specifier *spec* targets *package* (root or subpath)."""
    return spec == package or spec.startswith(package + "/")


def validate_version_str(value: str | None, *, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string or null")
    if not value:
        raise ValueError(f"{field_name} must not be empty")
    _validate_no_control_or_ws(value, field_name)
    if "://" in value or _URL_SCHEME_RE.match(value) or _WIN_DRIVE_RE.match(value):
        raise ValueError(
            f"{field_name} must not contain URL scheme or drive prefix: {value!r}"
        )
    if any(ch in value for ch in (":", "@", "/", "\\", "?", "#")):
        raise ValueError(
            f"{field_name} must not contain URL, credential, query, or path characters: {value!r}"
        )
    if value == "~" or value.startswith(".") or ".." in value:
        raise ValueError(
            f"{field_name} must not contain path traversal or home prefix: {value!r}"
        )
    return value


def validate_blind_spot_tag(value: str) -> str:
    if not isinstance(value, str) or not _BLIND_SPOT_TAG_RE.fullmatch(value):
        raise ValueError(
            "blind_spot entry must be a closed machine-safe tag "
            f"(e.g. 'go:dot-imports'), got {value!r}"
        )
    return value


def validate_head_sha(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("head_sha must be a string")
    if value == "":
        return ""
    if not _HEX_SHA_RE.fullmatch(value):
        raise ValueError(
            f"head_sha must be empty or 7..64 lowercase hex chars, got {value!r}"
        )
    return value


def validate_git_sha(
    value: str,
    *,
    field_name: str = "sha",
    require_full_40: bool = False,
) -> str:
    """Validate a strict hex git SHA (blocks flag injection ``--...`` and non-hex)."""
    if not isinstance(value, str):
        raise UsageFaceValidationError(f"{field_name} must be a string")
    pattern = _GIT_SHA40_RE if require_full_40 else _GIT_SHA_RE
    if not pattern.fullmatch(value):
        expected = (
            "a 40-char hex SHA (pass --allow-short-sha for offline 7..40 hex SHAs)"
            if require_full_40
            else "a 7..40 char hex SHA"
        )
        raise UsageFaceValidationError(
            f"{field_name} must be {expected}, got {value!r}"
        )
    return value.lower()


def canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    """Encode *payload* into deterministic canonical UTF-8 JSON bytes."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def compute_content_digest(payload_dict: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest (``sha256:<64-hex>``) omitting ``content_digest``."""
    if not isinstance(payload_dict, dict):
        raise UsageFaceValidationError("payload_dict must be a JSON object")
    body = {k: v for k, v in payload_dict.items() if k != "content_digest"}
    try:
        raw = canonical_json_bytes(body)
    except (TypeError, ValueError, RecursionError, UnicodeEncodeError) as exc:
        raise UsageFaceValidationError(
            f"payload is not JSON-serializable: {exc}"
        ) from exc
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def dump_usage_face_v1(face: dict[str, Any]) -> str:
    """Serialize a validated ``usage-face-v1`` dict to deterministic canonical UTF-8 JSON."""
    return json.dumps(
        face,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def default_extractor_version() -> dict[str, str]:
    return {
        "engine_version": ENGINE_VERSION,
        "py_grammar": PY_USAGE_GRAMMAR,
        "npm_grammar": NPM_USAGE_GRAMMAR,
        "go_grammar": GO_USAGE_GRAMMAR,
    }


def _no_duplicate_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise UsageFaceValidationError(f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


def _reject_json_constant(token: str) -> Any:
    raise UsageFaceValidationError(
        f"non-standard JSON constant not permitted: {token!r}"
    )


def _strict_json_loads(text: str) -> Any:
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_object_pairs,
            parse_constant=_reject_json_constant,
        )
    except UsageFaceValidationError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError, TypeError) as exc:
        raise UsageFaceValidationError(f"invalid JSON payload: {exc}") from exc


def _check_structure_and_source_keys(obj: Any) -> None:
    """Iteratively enforce max JSON nesting depth and block disallowed source keys."""
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise UsageFaceValidationError(
                f"JSON nesting depth exceeds maximum of {MAX_JSON_DEPTH}"
            )
        if isinstance(cur, dict):
            next_depth = depth + 1
            for key, value in cur.items():
                if not isinstance(key, str):
                    raise UsageFaceValidationError(
                        f"non-string object key at depth {depth}"
                    )
                if key in DISALLOWED_SOURCE_KEYS:
                    raise UsageFaceValidationError(
                        f"disallowed source-code key {key!r}"
                    )
                if isinstance(value, (dict, list)):
                    stack.append((value, next_depth))
        elif isinstance(cur, list):
            next_depth = depth + 1
            for item in cur:
                if isinstance(item, (dict, list)):
                    stack.append((item, next_depth))


def _validate_python_usage(usage_raw: Any) -> dict[str, Any]:
    usage = _require_exact_keys(usage_raw, _PY_USAGE_KEYS, context="usage(python)")
    if not isinstance(usage["imported_modules"], list):
        raise UsageFaceValidationError("usage.imported_modules must be a list of strings")
    for mod in usage["imported_modules"]:
        try:
            validate_python_module_name(mod, field_name="usage.imported_modules")
        except ValueError as exc:
            raise UsageFaceValidationError(str(exc)) from exc

    if not isinstance(usage["symbol_uses"], list):
        raise UsageFaceValidationError("usage.symbol_uses must be a list")
    for idx, item in enumerate(usage["symbol_uses"]):
        row = _require_exact_keys(
            item, _PY_SYMBOL_USE_KEYS, context=f"usage.symbol_uses[{idx}]"
        )
        _require_nonempty_str(row["symbol"], field_name="symbol_uses.symbol")
        try:
            validate_relative_path(row["file"], allow_dot=False)
        except ValueError as exc:
            raise UsageFaceValidationError(str(exc)) from exc
        _require_int_ge(row["line"], 1, field_name="symbol_uses.line")
        _require_nonempty_str(row["use_kind"], field_name="symbol_uses.use_kind")

    if not isinstance(usage["dynamic_sites"], list):
        raise UsageFaceValidationError("usage.dynamic_sites must be a list")
    for idx, item in enumerate(usage["dynamic_sites"]):
        row = _require_exact_keys(
            item, _PY_DYNAMIC_SITE_KEYS, context=f"usage.dynamic_sites[{idx}]"
        )
        try:
            validate_relative_path(row["file"], allow_dot=True)
        except ValueError as exc:
            raise UsageFaceValidationError(str(exc)) from exc
        _require_int_ge(row["line"], 0, field_name="dynamic_sites.line")
        if row["kind"] not in PYTHON_DYNAMIC_KINDS:
            raise UsageFaceValidationError(
                f"invalid python dynamic site kind: {row['kind']!r}"
            )

    if not isinstance(usage["opaque_files"], list):
        raise UsageFaceValidationError("usage.opaque_files must be a list")
    for path in usage["opaque_files"]:
        try:
            validate_relative_path(path, allow_dot=False)
        except ValueError as exc:
            raise UsageFaceValidationError(str(exc)) from exc

    _require_bool(usage["truncated"], field_name="usage.truncated")
    _require_int_ge(usage["files_scanned"], 0, field_name="usage.files_scanned")
    return usage


def _validate_npm_usage(usage_raw: Any, package: str) -> dict[str, Any]:
    usage = _require_exact_keys(usage_raw, _NPM_USAGE_KEYS, context="usage(npm)")
    if not isinstance(usage["imported_specifiers"], list):
        raise UsageFaceValidationError("usage.imported_specifiers must be a list")
    for sp in usage["imported_specifiers"]:
        try:
            validate_package_or_specifier(sp, field_name="npm.imported_specifiers")
        except ValueError as exc:
            raise UsageFaceValidationError(str(exc)) from exc
        if not specifier_hits(package, sp):
            raise UsageFaceValidationError(
                f"npm.imported_specifiers entry {sp!r} does not belong to target.package {package!r}"
            )

    if not isinstance(usage["named_imports"], list):
        raise UsageFaceValidationError("usage.named_imports must be a list")
    for idx, item in enumerate(usage["named_imports"]):
        row = _require_exact_keys(
            item, _NPM_NAMED_IMPORT_KEYS, context=f"usage.named_imports[{idx}]"
        )
        try:
            validate_package_or_specifier(
                row["specifier"], field_name="npm.named_imports.specifier"
            )
            validate_relative_path(row["file"], allow_dot=False)
        except ValueError as exc:
            raise UsageFaceValidationError(str(exc)) from exc
        if not specifier_hits(package, row["specifier"]):
            raise UsageFaceValidationError(
                f"npm.named_imports.specifier {row['specifier']!r} does not belong to target.package {package!r}"
            )
        _require_nonempty_str(row["name"], field_name="npm.named_imports.name")
        _require_int_ge(row["line"], 0, field_name="npm.named_imports.line")
        if row["kind"] not in NPM_NAMED_IMPORT_KINDS:
            raise UsageFaceValidationError(
                f"invalid npm named_import kind: {row['kind']!r}"
            )

    if not isinstance(usage["whole_module_bindings"], list):
        raise UsageFaceValidationError("usage.whole_module_bindings must be a list")
    for idx, item in enumerate(usage["whole_module_bindings"]):
        row = _require_exact_keys(
            item,
            _NPM_WHOLE_BINDING_KEYS,
            context=f"usage.whole_module_bindings[{idx}]",
        )
        try:
            validate_package_or_specifier(
                row["specifier"], field_name="npm.whole_module_bindings.specifier"
            )
            validate_relative_path(row["file"], allow_dot=False)
        except ValueError as exc:
            raise UsageFaceValidationError(str(exc)) from exc
        if not specifier_hits(package, row["specifier"]):
            raise UsageFaceValidationError(
                f"npm.whole_module_bindings.specifier {row['specifier']!r} does not belong to target.package {package!r}"
            )
        _require_int_ge(row["line"], 1, field_name="npm.whole_module_bindings.line")

    if not isinstance(usage["member_accesses"], list):
        raise UsageFaceValidationError("usage.member_accesses must be a list")
    for idx, item in enumerate(usage["member_accesses"]):
        row = _require_exact_keys(
            item, _NPM_MEMBER_ACCESS_KEYS, context=f"usage.member_accesses[{idx}]"
        )
        try:
            validate_package_or_specifier(
                row["specifier"], field_name="npm.member_accesses.specifier"
            )
            validate_relative_path(row["file"], allow_dot=False)
        except ValueError as exc:
            raise UsageFaceValidationError(str(exc)) from exc
        if not specifier_hits(package, row["specifier"]):
            raise UsageFaceValidationError(
                f"npm.member_accesses.specifier {row['specifier']!r} does not belong to target.package {package!r}"
            )
        _require_nonempty_str(row["member"], field_name="npm.member_accesses.member")
        _require_int_ge(row["line"], 1, field_name="npm.member_accesses.line")

    _require_int_ge(
        usage["opaque_dynamic_count"], 0, field_name="usage.opaque_dynamic_count"
    )
    _require_int_ge(usage["tool_face_hits"], 0, field_name="usage.tool_face_hits")
    _require_int_ge(usage["files_scanned"], 0, field_name="usage.files_scanned")
    return usage


def _validate_go_usage(usage_raw: Any) -> dict[str, Any]:
    usage = _require_exact_keys(usage_raw, _GO_USAGE_KEYS, context="usage(go)")
    if not isinstance(usage["imported_packages"], list):
        raise UsageFaceValidationError("usage.imported_packages must be a list")
    for pkg in usage["imported_packages"]:
        try:
            validate_go_module_path(pkg, field_name="go.imported_packages")
        except ValueError as exc:
            raise UsageFaceValidationError(str(exc)) from exc

    if not isinstance(usage["used_grains"], list):
        raise UsageFaceValidationError("usage.used_grains must be a list")
    for idx, item in enumerate(usage["used_grains"]):
        row = _require_exact_keys(
            item, _GO_USED_GRAIN_KEYS, context=f"usage.used_grains[{idx}]"
        )
        try:
            validate_go_module_path(row["pkg"], field_name="go.used_grains.pkg")
            validate_relative_path(row["file"], allow_dot=True)
        except ValueError as exc:
            raise UsageFaceValidationError(str(exc)) from exc
        _require_nonempty_str(row["name"], field_name="go.used_grains.name")
        _require_int_ge(row["line"], 0, field_name="go.used_grains.line")

    if not isinstance(usage["dot_imports"], list):
        raise UsageFaceValidationError("usage.dot_imports must be a list")
    for idx, item in enumerate(usage["dot_imports"]):
        row = _require_exact_keys(
            item, _GO_DOT_IMPORT_KEYS, context=f"usage.dot_imports[{idx}]"
        )
        try:
            validate_go_module_path(row["pkg"], field_name="go.dot_imports.pkg")
            validate_relative_path(row["file"], allow_dot=True)
        except ValueError as exc:
            raise UsageFaceValidationError(str(exc)) from exc
        _require_int_ge(row["line"], 0, field_name="go.dot_imports.line")

    if not isinstance(usage["opaque_files"], list):
        raise UsageFaceValidationError("usage.opaque_files must be a list")
    for path in usage["opaque_files"]:
        try:
            validate_relative_path(path, allow_dot=False)
        except ValueError as exc:
            raise UsageFaceValidationError(str(exc)) from exc

    _require_int_ge(usage["files_scanned"], 0, field_name="usage.files_scanned")
    return usage


def validate_usage_face_v1(raw: str | bytes | dict[str, Any]) -> dict[str, Any]:
    """Strictly validate a ``usage-face-v1.json`` payload (fail-closed)."""
    data: Any
    if isinstance(raw, bytes):
        if len(raw) > MAX_PAYLOAD_BYTES:
            raise UsageFaceValidationError(
                f"payload exceeds max size of {MAX_PAYLOAD_BYTES} bytes"
            )
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise UsageFaceValidationError(f"invalid UTF-8 payload: {exc}") from exc
        data = _strict_json_loads(text)
    elif isinstance(raw, str):
        try:
            raw_bytes = raw.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise UsageFaceValidationError(
                f"invalid UTF-8 string payload: {exc}"
            ) from exc
        if len(raw_bytes) > MAX_PAYLOAD_BYTES:
            raise UsageFaceValidationError(
                f"payload exceeds max size of {MAX_PAYLOAD_BYTES} bytes"
            )
        data = _strict_json_loads(raw)
    elif isinstance(raw, dict):
        _check_structure_and_source_keys(raw)
        try:
            encoded = canonical_json_bytes(raw)
        except (TypeError, ValueError, RecursionError, UnicodeEncodeError) as exc:
            raise UsageFaceValidationError(
                f"payload dict is not JSON-serializable: {exc}"
            ) from exc
        if len(encoded) > MAX_PAYLOAD_BYTES:
            raise UsageFaceValidationError(
                f"payload exceeds max size of {MAX_PAYLOAD_BYTES} bytes"
            )
        data = raw
    else:
        raise UsageFaceValidationError(
            f"unsupported payload type {type(raw).__name__}; expected str, bytes, or dict"
        )

    if not isinstance(data, dict):
        raise UsageFaceValidationError(
            "top-level usage-face payload must be a JSON object"
        )

    _check_structure_and_source_keys(data)
    _require_exact_keys(data, _TOP_LEVEL_KEYS, context="usage_face_v1")

    if data["schema_version"] != SCHEMA_VERSION:
        raise UsageFaceValidationError(
            f"unsupported schema_version {data['schema_version']!r}; expected {SCHEMA_VERSION!r}"
        )

    eco = data["ecosystem"]
    if not isinstance(eco, str) or eco not in ECOSYSTEMS:
        raise UsageFaceValidationError(
            f"invalid ecosystem {eco!r}; expected one of: python, npm, go"
        )

    ext = _require_exact_keys(
        data["extractor_version"], _EXTRACTOR_KEYS, context="extractor_version"
    )
    for k in _EXTRACTOR_KEYS:
        _require_nonempty_str(ext[k], field_name=f"extractor_version.{k}")

    target = _require_exact_keys(data["target"], _TARGET_KEYS, context="target")
    try:
        pkg = validate_package_for_ecosystem(
            eco, target["package"], field_name="target.package"
        )
        if target["manifest_path"] is not None:
            validate_relative_path(target["manifest_path"], allow_dot=False)
        validate_version_str(target["from_version"], field_name="target.from_version")
        validate_version_str(target["to_version"], field_name="target.to_version")
    except ValueError as exc:
        raise UsageFaceValidationError(str(exc)) from exc

    repo = _require_exact_keys(data["repo"], _REPO_KEYS, context="repo")
    try:
        validate_head_sha(repo["head_sha"])
        validate_relative_path(repo["root_scope"], allow_dot=True)
    except ValueError as exc:
        raise UsageFaceValidationError(str(exc)) from exc

    if eco == "python":
        usage = _validate_python_usage(data["usage"])
    elif eco == "npm":
        usage = _validate_npm_usage(data["usage"], pkg)
    else:
        usage = _validate_go_usage(data["usage"])

    coverage = _require_exact_keys(data["coverage"], _COVERAGE_KEYS, context="coverage")
    complete = _require_bool(coverage["complete"], field_name="coverage.complete")
    budget_hit = _require_bool(
        coverage["scan_budget_hit"], field_name="coverage.scan_budget_hit"
    )
    if not isinstance(coverage["blind_spots"], list):
        raise UsageFaceValidationError("coverage.blind_spots must be a list")
    for tag in coverage["blind_spots"]:
        try:
            validate_blind_spot_tag(tag)
        except ValueError as exc:
            raise UsageFaceValidationError(str(exc)) from exc

    if complete:
        if budget_hit:
            raise UsageFaceValidationError(
                "coverage.complete cannot be true when coverage.scan_budget_hit is true"
            )
        if coverage["blind_spots"]:
            raise UsageFaceValidationError(
                "coverage.complete cannot be true when coverage.blind_spots is non-empty"
            )
        if usage.get("truncated", False):
            raise UsageFaceValidationError(
                "coverage.complete cannot be true when usage.truncated is true"
            )
        if usage.get("opaque_files", []):
            raise UsageFaceValidationError(
                "coverage.complete cannot be true when usage.opaque_files is non-empty"
            )

    digest = data["content_digest"]
    if not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
        raise UsageFaceValidationError(
            "content_digest must match 'sha256:<64-lowercase-hex>'"
        )
    expected = compute_content_digest(data)
    if not hmac.compare_digest(digest, expected):
        raise UsageFaceValidationError(
            f"content_digest mismatch: declared {digest!r}, expected {expected!r}"
        )

    return data


def build_usage_face_v1(
    *,
    ecosystem: str,
    target: dict[str, Any],
    repo: dict[str, Any],
    usage: dict[str, Any],
    coverage: dict[str, Any],
    extractor_version: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Build, sign with canonical SHA-256 ``content_digest``, and validate a face."""
    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "extractor_version": (
            dict(extractor_version)
            if extractor_version is not None
            else default_extractor_version()
        ),
        "ecosystem": ecosystem,
        "target": target,
        "repo": repo,
        "usage": usage,
        "coverage": coverage,
    }
    payload["content_digest"] = compute_content_digest(payload)
    return validate_usage_face_v1(payload)


def _is_safe_os_root_symlink(path: Path) -> bool:
    """Allow macOS top-level OS symlinks (/var -> /private/var, /tmp -> /private/tmp)."""
    if str(path) not in _SAFE_OS_ROOT_SYMLINKS:
        return False
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError):
        return False
    return str(resolved) == f"/private{path}"


def ensure_safe_out_dir(out_dir: Path) -> Path:
    """Create/validate *out_dir*, refusing symlinks in target or non-OS parents."""
    out_path = Path(out_dir)
    abs_dir = Path(os.path.abspath(str(out_path)))

    if out_path.is_symlink() or abs_dir.is_symlink():
        raise UsageFaceValidationError(
            f"refusing to write output into symlinked directory: {out_path}"
        )

    for anc in abs_dir.parents:
        if anc.is_symlink() and not _is_safe_os_root_symlink(anc):
            raise UsageFaceValidationError(
                f"refusing to write output through symlinked parent directory: {anc}"
            )

    if abs_dir.exists() and not abs_dir.is_dir():
        raise UsageFaceValidationError(
            f"output path exists and is not a directory: {out_path}"
        )

    abs_dir.mkdir(parents=True, exist_ok=True)

    if abs_dir.is_symlink() or not abs_dir.is_dir():
        raise UsageFaceValidationError(
            f"refusing to write output into symlinked directory: {out_path}"
        )
    return abs_dir


def write_usage_face_file(out: Path, content: str) -> None:
    """Write ``usage-face-v1.json`` to *out*, refusing symlinks in target or parents."""
    out_path = Path(out)
    abs_out = Path(os.path.abspath(str(out_path)))

    if out_path.is_symlink() or abs_out.is_symlink():
        raise UsageFaceValidationError(
            f"refusing to write output through symlink: {out_path}"
        )

    for anc in abs_out.parents:
        if anc.is_symlink() and not _is_safe_os_root_symlink(anc):
            raise UsageFaceValidationError(
                f"refusing to write output through symlinked parent directory: {anc}"
            )

    abs_out.parent.mkdir(parents=True, exist_ok=True)

    if abs_out.parent.is_symlink() and not _is_safe_os_root_symlink(abs_out.parent):
        raise UsageFaceValidationError(
            f"refusing to write output through symlinked parent directory: {abs_out.parent}"
        )
    if abs_out.is_symlink():
        raise UsageFaceValidationError(
            f"refusing to write output through symlink: {out_path}"
        )

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(abs_out), flags, 0o644)
    except OSError as exc:
        raise UsageFaceValidationError(
            f"refusing to write output file {out_path}: {exc}"
        ) from exc
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)


def write_json_file_atomic_safe(out: Path, content: str) -> None:
    """Atomically write UTF-8 text to *out*, refusing symlinks in target or parents."""
    out_path = Path(out)
    abs_out = Path(os.path.abspath(str(out_path)))

    if out_path.is_symlink() or abs_out.is_symlink():
        raise UsageFaceValidationError(
            f"refusing to write output through symlink: {out_path}"
        )

    safe_parent = ensure_safe_out_dir(abs_out.parent)
    target_path = safe_parent / abs_out.name
    if target_path.is_symlink():
        raise UsageFaceValidationError(
            f"refusing to write output through symlink: {out_path}"
        )

    tmp_name = f".{abs_out.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    tmp_path = safe_parent / tmp_name
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        fd = os.open(str(tmp_path), flags, 0o644)
    except OSError as exc:
        raise UsageFaceValidationError(
            f"refusing to create temporary output file for {out_path}: {exc}"
        ) from exc

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
        if target_path.is_symlink():
            raise UsageFaceValidationError(
                f"refusing to write output through symlink: {out_path}"
            )
        os.replace(tmp_path, target_path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
