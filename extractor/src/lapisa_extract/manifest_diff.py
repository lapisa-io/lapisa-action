"""Pure-stdlib PR unified-diff dependency manifest parser.

Detects dependency version changes across:
  - Python: ``pyproject.toml``, ``requirements*.txt`` (and ``*.requirements.txt``
    / ``requirements/*.txt`` / ``requirements/*.in``), ``uv.lock``,
    ``poetry.lock``, ``pixi.lock``
  - npm: ``package.json``, ``package-lock.json``, ``pnpm-lock.yaml``, ``yarn.lock``
  - Go: ``go.mod`` (root or nested module directories; excludes ``go.sum`` / ``go.work``)

Produces deterministic ``ManifestDiffTarget(ecosystem, package, manifest_path,
from_version, to_version)`` tuples matching Mode B Oracle's server-side
``parse_pr_diff_targets()``.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Final


@dataclass(frozen=True, slots=True)
class ManifestDiffTarget:
    """One dependency upgrade target extracted from a PR unified diff."""

    ecosystem: str
    package: str
    manifest_path: str | None = None
    from_version: str | None = None
    to_version: str | None = None


@dataclass(frozen=True, slots=True)
class _FileDiff:
    path: str
    lines: tuple[str, ...]


# ---- Python constants & helpers ----

_PY_TOML_LOCKS: Final[frozenset[str]] = frozenset({"poetry.lock", "uv.lock"})
_PY_YAML_LOCKS: Final[frozenset[str]] = frozenset({"pixi.lock"})
_PY_CANON_RE: Final = re.compile(r"[-_.]+")

# PEP 440 exact version validator (pure stdlib, no `packaging` dependency).
_PEP440_RE: Final = re.compile(
    r"^v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*"
    r"(?:[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?[0-9]*)?"
    r"(?:(?:-[0-9]+)|(?:[-_.]?(?:post|rev|r)[-_.]?[0-9]*))?"
    r"(?:[-_.]?dev[-_.]?[0-9]*)?"
    r"(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?\Z",
    re.IGNORECASE | re.ASCII,
)

# PEP 508 exact pin: `pkg[extra1,extra2]==1.2.3` or `pkg===1.2.3` (optional `; marker`)
_PY_REQ_PIN_RE: Final = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"(?:\s*\[\s*[A-Za-z0-9._,\-\s]*\s*\])?"
    r"\s*(?P<spec>[^;#]+?)"
    r"(?:\s*;.*)?\Z"
)
_PY_SPEC_PART_RE: Final = re.compile(r"^(?P<op>===|==|!=|~=|=|<=|>=|<|>)\s*(?P<ver>\S+)\Z")
_PY_TABLE_HEADER_RE: Final = re.compile(r"^\s*\[+\s*([A-Za-z0-9_.\-\"']+)\s*\]+")
_PY_ARRAY_STRING_RE: Final = re.compile(r'"([^"\\]+)"|\'([^\'\\]+)\'')
_PY_LOCK_HUNK_NAME_RE: Final = re.compile(
    r"@@ -[1-9][0-9]*(?:,[1-9][0-9]*)? \+[1-9][0-9]*(?:,[1-9][0-9]*)? @@ "
    r'name = "([A-Za-z0-9][A-Za-z0-9_.-]*)"'
)

_PY_NON_DEP_TABLE_PREFIXES: Final[tuple[str, ...]] = (
    "build-system",
    "tool.tox",
    "tool.ruff",
    "tool.pytest",
    "tool.mypy",
    "tool.black",
    "tool.isort",
    "tool.coverage",
    "tool.setuptools",
    "tool.hatch.build",
    "tool.hatch.version",
    "tool.hatch.envs",
    "tool.pyright",
    "tool.bandit",
    "tool.flake8",
    "tool.pylint",
    "tool.semantic_release",
    "tool.commitizen",
    "tool.towncrier",
    "tool.cibuildwheel",
    "tool.maturin",
    "tool.scikit-build",
    "tool.meson-python",
    "tool.briefcase",
)
_PY_METADATA_TABLES: Final[frozenset[str]] = frozenset(
    {"project", "tool.poetry", "tool.pdm", "tool.flit.metadata"}
)


# ---- npm constants & helpers ----

_NPM_DEP_BLOCKS: Final[frozenset[str]] = frozenset(
    {"dependencies", "devDependencies", "peerDependencies", "optionalDependencies"}
)
_NPM_OVERRIDE_BLOCKS: Final[frozenset[str]] = frozenset(
    {"overrides", "resolutions", "pnpm", "patchedDependencies"}
)
_NPM_NOISE_KEYS: Final[frozenset[str]] = frozenset(
    {
        "integrity",
        "resolved",
        "version",
        "node",
        "npm",
        "tarball",
        "shasum",
        "fileCount",
        "unpackedSize",
        "name",
        "license",
        "engines",
        "packageManager",
        "type",
        "main",
        "module",
        "types",
        "exports",
    }
)
_NPM_BLOCK_OPEN_RE: Final = re.compile(r'^[ +-]\s{0,2}"(?P<key>[^"]+)"\s*:\s*\{\s*$')
_NPM_BLOCK_CLOSE_RE: Final = re.compile(r"^[ +-]\s{0,2}\}")
_NPM_MINUS_KV_RE: Final = re.compile(r'^-\s*"(?P<name>[^"]+)"\s*:\s*"(?P<spec>[^"]+)"')
_NPM_PLUS_KV_RE: Final = re.compile(r'^\+\s*"(?P<name>[^"]+)"\s*:\s*"(?P<spec>[^"]+)"')
_EXACT_NPM_VERSION_RE: Final = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z",
    re.ASCII,
)
_NPM_RANGE_OPERATORS: Final[frozenset[str]] = frozenset("^~><*=| ")
_NPM_PKG_NAME_RE: Final = re.compile(r"^(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+\Z", re.ASCII)

# package-lock.json stanza header: `"node_modules/<pkg>": {` or nested `"node_modules/.../node_modules/<pkg>": {`
_PKGLOCK_NODE_MOD_RE: Final = re.compile(
    r'^[ +-](?P<indent>\s*)"(?:[^"\n]*/)?node_modules/(?P<pkg>(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+)"\s*:\s*\{'
)
_PKGLOCK_CLOSE_RE: Final = re.compile(r"^[ +-](?P<indent>\s*)\}")
_PKGLOCK_VERSION_RE: Final = re.compile(
    r'^(?P<side>[-+])\s*"version"\s*:\s*"(?P<ver>[^"]+)"'
)
# yarn.lock stanza header: v1 (`pkg@^1.0.0:`, `"zod@^3.22.0":`) & Berry quoted protocol
# descriptors (`"lodash@npm:^4.17.0":`, `"@scope/pkg@npm:^1.0.0", "@scope/pkg@npm:^1.1.0":`)
_YARN_HEADER_RE: Final = re.compile(
    r'^[ +-](?P<q>")?(?P<pkg>(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+)@'
    r'(?(q)[^"\n]+"|[^":,\n]+)(?:,\s*(?:"[^"\n]+"|[^":,\n]+))*:\s*$'
)
_YARN_VERSION_RE: Final = re.compile(
    r'^(?P<side>[-+])\s+version(?::|\s+)\s*"?(?P<ver>[^"\s]+)"?\s*$'
)
# pnpm-lock.yaml: package key + version line in importers/dependencies or packages
_PNPM_PKG_LINE_RE: Final = re.compile(
    r"^(?P<side>[ +-])(?P<indent>\s{4,})['\"]?(?P<pkg>(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+)['\"]?:\s*$"
)
_PNPM_VER_LINE_RE: Final = re.compile(
    r"^(?P<side>[-+])(?P<indent>\s{6,})version:\s*['\"]?(?P<ver>[^'\"(\s]+)"
)


# ---- Go constants & helpers ----

_GO_REQ_LINE_RE: Final = re.compile(
    r"^(?P<side>[-+])\s*(?:require\s+)?(?P<mod>[A-Za-z0-9._~\-/]+\.[A-Za-z0-9._\-/]+)"
    r"\s+(?P<ver>v[0-9][^\s/]*)\s*(?P<indirect>//\s*indirect)?\s*\Z"
)
_GO_DIRECTIVE_OPEN_RE: Final = re.compile(
    r"^[ +-]\s*(?P<kw>require|replace|exclude|retract)\s*\("
)
_GO_DIRECTIVE_CLOSE_RE: Final = re.compile(r"^[ +-]\s*\)")
_GO_SINGLE_NON_REQ_RE: Final = re.compile(
    r"^[ +-]\s*(?:replace|exclude|retract)\s+"
)


def _canonicalize_py_name(name: str) -> str:
    return _PY_CANON_RE.sub("-", name).lower()


def _is_pep440(version: str) -> bool:
    return bool(version) and bool(_PEP440_RE.fullmatch(version))


def _pep440_sort_key(version: str) -> tuple[int, tuple[int, ...], str]:
    """Best-effort numeric comparison key for PEP 440 versions (stdlib only)."""
    clean = version.lstrip("vV")
    epoch = 0
    if "!" in clean:
        ep_str, clean = clean.split("!", 1)
        if ep_str.isdigit():
            epoch = int(ep_str)
    main = re.split(r"[^0-9.]", clean, maxsplit=1)[0]
    nums = tuple(int(p) for p in main.split(".") if p.isdigit())
    return (epoch, nums, version)


def _file_diffs(diff_text: str) -> tuple[_FileDiff, ...]:
    files: list[_FileDiff] = []
    current_path = ""
    current_lines: list[str] = []
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            if current_path:
                files.append(_FileDiff(path=current_path, lines=tuple(current_lines)))
            parts = line.split()
            if len(parts) >= 4 and parts[3].startswith("b/"):
                current_path = parts[3].removeprefix("b/")
            else:
                current_path = ""
            current_lines = []
            continue
        if current_path and line.startswith("+++ b/"):
            current_path = line.removeprefix("+++ b/")
        if current_path:
            current_lines.append(line)
    if current_path:
        files.append(_FileDiff(path=current_path, lines=tuple(current_lines)))
    return tuple(files)


def _is_python_requirements_path(path: str) -> bool:
    name = Path(path).name
    if (name.startswith("requirements") and name.endswith(".txt")) or name.endswith(
        ".requirements.txt"
    ):
        return True
    return path.endswith((".txt", ".in")) and "requirements" in path


def _is_python_manifest(path: str) -> bool:
    name = Path(path).name
    return (
        name == "pyproject.toml"
        or name in _PY_TOML_LOCKS
        or name in _PY_YAML_LOCKS
        or _is_python_requirements_path(path)
    )


def _parse_py_requirement_pin(raw: str) -> tuple[str, str] | None:
    text = raw.split(" #", maxsplit=1)[0].strip()
    if not text or text.startswith(("#", "-r", "-c", "-e", "--")):
        return None
    # Strip trailing pip per-requirement options (`--hash=...`, `--global-option=...`)
    opt_idx = text.find(" --")
    if opt_idx != -1:
        text = text[:opt_idx].strip()
    if not text:
        return None
    m = _PY_REQ_PIN_RE.fullmatch(text)
    if not m:
        return None
    name = m.group("name")
    spec_str = m.group("spec").strip()
    for part in spec_str.split(","):
        sm = _PY_SPEC_PART_RE.fullmatch(part.strip())
        if not sm:
            return None
        op = sm.group("op")
        ver = sm.group("ver")
        if op in ("==", "===") and "*" not in ver:
            if op == "==" and not _is_pep440(ver):
                return None
            return _canonicalize_py_name(name), ver
    return None


def _rebuild_req_logical_lines(lines: tuple[str, ...], side: str) -> list[str]:
    """Reconstruct pip logical lines for *side* ('-' or '+'), keeping only changed pins."""
    out: list[str] = []
    buf: list[str] = []
    buf_changed = False

    def _flush() -> None:
        nonlocal buf, buf_changed
        if buf and buf_changed:
            out.append(" ".join(buf))
        buf = []
        buf_changed = False

    for line in lines:
        if line.startswith(("@@", "---", "+++")):
            _flush()
            continue
        if not line or line[0] not in (side, " "):
            continue
        is_changed = line[0] == side
        body = line[1:]
        stripped = body.rstrip()
        if stripped.endswith("\\"):
            part = stripped[:-1].strip()
            if not buf:
                buf_changed = is_changed
            elif is_changed and not part.startswith("--"):
                buf_changed = True
            if part:
                buf.append(part)
            continue
        part = stripped.strip()
        if not buf:
            if is_changed and part:
                out.append(part)
        else:
            if is_changed and not part.startswith("--"):
                buf_changed = True
            if part:
                buf.append(part)
            _flush()
    _flush()
    return out


def _py_req_changes(lines: tuple[str, ...]) -> list[tuple[str, str, str]]:
    removed: dict[str, str] = {}
    added: dict[str, str] = {}
    for raw in _rebuild_req_logical_lines(lines, "-"):
        parsed = _parse_py_requirement_pin(raw)
        if parsed is not None:
            removed[parsed[0]] = parsed[1]
    for raw in _rebuild_req_logical_lines(lines, "+"):
        parsed = _parse_py_requirement_pin(raw)
        if parsed is not None:
            added[parsed[0]] = parsed[1]
    return [
        (pkg, removed[pkg], added[pkg])
        for pkg in sorted(set(removed) & set(added))
        if removed[pkg] != added[pkg]
    ]


def _table_is_dep_free(header: str | None) -> bool:
    if header is None:
        return False
    h = header.strip().strip('"').strip("'").casefold()
    return h in _PY_METADATA_TABLES or h.startswith(_PY_NON_DEP_TABLE_PREFIXES)


def _parse_pyproject_assignment(
    raw: str, *, dependency_table: bool = False
) -> tuple[str, str] | None:
    stripped = raw.strip()
    if "=" not in stripped or stripped.startswith(("[", "{")):
        return None
    if not dependency_table and stripped.startswith(
        ("python", "requires-python", "required-version")
    ):
        return None
    name, value = stripped.split("=", maxsplit=1)
    value = value.strip().rstrip(",").strip()
    if len(value) < 2 or value[0] != '"' or value[-1] != '"':
        return None
    version = value[1:-1].lstrip("^~=> <")
    if not version or any(ch in version for ch in "{}[];"):
        return None
    probe = version.split(",")[0].strip().lstrip("^~=> <!")
    if probe and not probe.endswith("*") and not _is_pep440(probe):
        return None
    pkg_name = name.strip().strip('"').strip("'")
    if not pkg_name:
        return None
    return _canonicalize_py_name(pkg_name), version


def _pyproject_side_versions(lines: tuple[str, ...], side: str) -> dict[str, str]:
    table: tuple[str, ...] = ()
    array_key = ""
    own_names: set[str] = set()
    versions: dict[str, str] = {}

    for line in lines:
        if line.startswith("@@"):
            heading = line.rsplit("@@", 1)[-1].strip()
            table, array_key = (), ""
            if heading.startswith("["):
                line = " " + heading
            else:
                continue
        if line.startswith(("---", "+++")) or line[:1] not in (side, " "):
            continue
        body = line[1:].strip()
        if body.startswith("[") and not array_key:
            try:
                parsed_header = tomllib.loads(body)
            except tomllib.TOMLDecodeError:
                table = ()
                continue
            parts: list[str] = []
            cur: Any = parsed_header
            while isinstance(cur, dict) and len(cur) == 1:
                key, child = next(iter(cur.items()))
                if not isinstance(child, dict):
                    break
                parts.append(key)
                cur = child
            table, array_key = tuple(parts), ""
            continue

        if not table:
            if line.startswith(side):
                pin = _parse_py_requirement_pin(line[1:])
                if pin is not None:
                    versions[pin[0]] = pin[1]
                assign = _parse_pyproject_assignment(line[1:])
                if assign is not None:
                    versions[assign[0]] = assign[1]
                text = body.split(" #", maxsplit=1)[0].strip()
                if "=" in text.split("[", 1)[0].split('"', 1)[0]:
                    text = text.split("=", 1)[1].strip()
                if text.startswith(('"', "'", "[")):
                    for dq, sq in _PY_ARRAY_STRING_RE.findall(text):
                        arr_pin = _parse_py_requirement_pin(dq or sq)
                        if arr_pin is not None:
                            versions[arr_pin[0]] = arr_pin[1]
            continue

        header_dot = ".".join(table)
        is_poetry = table in {
            ("tool", "poetry", "dependencies"),
            ("tool", "poetry", "dev-dependencies"),
        } or (
            len(table) == 5
            and table[:3] == ("tool", "poetry", "group")
            and table[-1] == "dependencies"
        )
        is_arrays = table in {
            ("project", "optional-dependencies"),
            ("dependency-groups",),
        }

        try:
            assignment = tomllib.loads(body)
        except tomllib.TOMLDecodeError:
            assignment = {}

        if table in {("project",), ("tool", "poetry")} and isinstance(
            assignment.get("name"), str
        ):
            own_names.add(_canonicalize_py_name(assignment["name"]))

        if is_poetry and line.startswith(side):
            for key, value in assignment.items():
                if key == "python":
                    continue
                spec = value.get("version") if isinstance(value, dict) else value
                if isinstance(spec, str):
                    pin = _parse_pyproject_assignment(
                        f'{key} = "{spec}"', dependency_table=True
                    )
                    if pin is not None:
                        versions[pin[0]] = pin[1]

        array_text = body
        if "=" in body and not array_key:
            key_text, value_text = body.split("=", 1)
            try:
                key = next(iter(tomllib.loads(key_text.strip() + " = []")))
            except (tomllib.TOMLDecodeError, StopIteration):
                if not is_poetry and not _table_is_dep_free(header_dot) and line.startswith(side):
                    assign = _parse_pyproject_assignment(line[1:])
                    if assign is not None:
                        versions[assign[0]] = assign[1]
                continue
            if not (is_arrays or (table == ("project",) and key == "dependencies")):
                continue
            if not value_text.strip().startswith("["):
                continue
            array_key, array_text = key, value_text.strip()[1:]

        if not array_key:
            continue

        closed = False
        try:
            entries = tomllib.loads("entries = [" + array_text)["entries"]
            closed = True
        except tomllib.TOMLDecodeError:
            try:
                entries = tomllib.loads("entries = [" + array_text + "\n]")["entries"]
            except tomllib.TOMLDecodeError:
                entries = []

        if line.startswith(side):
            for entry in entries:
                if isinstance(entry, str):
                    pin = _parse_py_requirement_pin(entry)
                    if pin is not None:
                        versions[pin[0]] = pin[1]
        if closed:
            array_key = ""

    return {k: v for k, v in versions.items() if k not in own_names}


def _py_pyproject_changes(lines: tuple[str, ...]) -> list[tuple[str, str, str]]:
    removed = _pyproject_side_versions(lines, "-")
    added = _pyproject_side_versions(lines, "+")
    return [
        (pkg, removed[pkg], added[pkg])
        for pkg in sorted(set(removed) & set(added))
        if removed[pkg] != added[pkg]
    ]


def _quoted_toml_val(raw: str, key: str) -> str | None:
    stripped = raw.strip()
    prefix = f"{key} = "
    if not stripped.startswith(prefix):
        return None
    val = stripped.removeprefix(prefix).strip()
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        return val[1:-1]
    return None


def _py_lockfile_changes(
    lines: tuple[str, ...], *, is_yaml: bool
) -> list[tuple[str, str, str]]:
    removed: dict[str, list[str]] = {}
    added: dict[str, list[str]] = {}
    kept: dict[str, list[str]] = {}
    names: dict[str, str] = {"-": "", "+": ""}
    in_pypi: dict[str, bool | None] = {"-": False, "+": False}
    in_package: dict[str, bool] = {"-": True, "+": True}
    heading_names: dict[str, str] = {}

    for line in lines:
        if line.startswith("@@"):
            heading = None if is_yaml else _PY_LOCK_HUNK_NAME_RE.fullmatch(line)
            h_name = _canonicalize_py_name(heading[1]) if heading else ""
            heading_names = {"-": h_name, "+": h_name}
            names = {"-": "", "+": ""}
            in_pypi = {"-": None, "+": None}
            in_package = {"-": True, "+": True}
            continue
        if line.startswith(("---", "+++")) or line[:1] not in ("-", "+", " "):
            continue
        sides = ("-", "+") if line.startswith(" ") else (line[0],)
        content = line[1:]
        if is_yaml:
            stripped = content.strip()
            if stripped.startswith("- "):
                for s in sides:
                    in_pypi[s] = stripped.startswith("- pypi:")
                    names[s] = ""
                continue
            sides = tuple(s for s in sides if in_pypi[s])
            name = (
                stripped.removeprefix("name: ").strip().strip("'\"")
                if stripped.startswith("name: ")
                else None
            )
            version = (
                stripped.removeprefix("version: ").strip().strip("'\"")
                if stripped.startswith("version: ")
                else None
            )
        else:
            if content.startswith("["):
                for s in sides:
                    names[s] = ""
                    in_package[s] = content.rstrip() == "[[package]]"
            sides = tuple(s for s in sides if in_package[s])
            name = _quoted_toml_val(content, "name")
            version = _quoted_toml_val(content, "version")

        heading_cands = {s: heading_names.pop(s, "") for s in sides}
        if name is not None:
            canon = _canonicalize_py_name(name)
            for s in sides:
                names[s] = canon
            continue
        if version is None:
            continue

        bucket = kept if line.startswith(" ") else removed if line.startswith("-") else added
        owners = {s: names[s] or heading_cands[s] for s in sides}
        side = "-" if bucket is removed else "+"
        owner = owners.get(side)
        if owner:
            bucket.setdefault(owner, []).append(version)

    changes: list[tuple[str, str, str]] = []
    for pkg in sorted(set(removed) | set(added)):
        r = removed.get(pkg, [])
        a = added.get(pkg, [])
        mine = [x for x in r if x not in a]
        theirs = [x for x in a if x not in r]
        if len(mine) == 1 and len(theirs) == 1:
            if mine[0] != theirs[0]:
                changes.append((pkg, mine[0], theirs[0]))
            continue
        if not mine:
            continue
        targets = theirs or [x for x in kept.get(pkg, []) if x not in mine]
        lo = [(_pep440_sort_key(x), x) for x in mine if _is_pep440(x)]
        hi = [(_pep440_sort_key(x), x) for x in targets if _is_pep440(x)]
        if not lo or not hi:
            continue
        frm = min(lo)[1]
        to = max(hi)[1]
        if _pep440_sort_key(frm) < _pep440_sort_key(to):
            changes.append((pkg, frm, to))
    return changes


def _python_project_dir(path: str) -> str:
    parent = Path(path).parent
    if parent.name == "requirements" and _is_python_requirements_path(path):
        parent = parent.parent
    pdir = parent.as_posix()
    return "" if pdir == "." else pdir


def _extract_python_targets(file_diffs: tuple[_FileDiff, ...]) -> list[ManifestDiffTarget]:
    # Scope deduplication and lockfile precedence by (project_dir, canonical_pkg)
    # so monorepo projects upgrading the same package independently both survive.
    by_key: dict[tuple[str, str], ManifestDiffTarget] = {}
    from_lock: set[tuple[str, str]] = set()

    for fdiff in file_diffs:
        if not _is_python_manifest(fdiff.path):
            continue
        fname = Path(fdiff.path).name
        is_lock = fname in _PY_TOML_LOCKS or fname in _PY_YAML_LOCKS
        if is_lock:
            rows = _py_lockfile_changes(fdiff.lines, is_yaml=fname in _PY_YAML_LOCKS)
        elif fname == "pyproject.toml":
            rows = _py_pyproject_changes(fdiff.lines)
        else:
            rows = _py_req_changes(fdiff.lines)

        project_dir = _python_project_dir(fdiff.path)
        for pkg, frm, to in rows:
            key = (project_dir, pkg)
            prior = by_key.get(key)
            if prior is not None and not is_lock:
                if key in from_lock:
                    continue
                prior_exact = bool(
                    prior.from_version
                    and prior.to_version
                    and _is_pep440(prior.from_version)
                    and _is_pep440(prior.to_version)
                )
                cur_exact = _is_pep440(frm) and _is_pep440(to)
                if prior_exact and not cur_exact:
                    continue
            by_key[key] = ManifestDiffTarget(
                ecosystem="python",
                package=pkg,
                manifest_path=fdiff.path,
                from_version=frm,
                to_version=to,
            )
            if is_lock:
                from_lock.add(key)

    return [by_key[k] for k in sorted(by_key)]


# ---- npm extraction ----

def _parse_exact_npm_version(spec: str | None) -> str | None:
    if not isinstance(spec, str):
        return None
    cleaned = spec.strip()
    if not cleaned or any(ch in _NPM_RANGE_OPERATORS for ch in cleaned):
        return None
    if not _EXACT_NPM_VERSION_RE.fullmatch(cleaned):
        return None
    return cleaned


def _parse_package_json_section(fdiff: _FileDiff) -> list[ManifestDiffTarget]:
    minus: dict[str, str] = {}
    plus: dict[str, str] = {}
    blocks: dict[str, str] = {}
    block = ""

    for line in fdiff.lines:
        if line.startswith(("@@", "---", "+++")):
            if line.startswith("@@"):
                block = ""
            continue
        bo = _NPM_BLOCK_OPEN_RE.match(line)
        if bo:
            block = bo.group("key")
            continue
        if _NPM_BLOCK_CLOSE_RE.match(line):
            block = ""
            continue
        mm = _NPM_MINUS_KV_RE.match(line)
        if mm:
            minus[mm.group("name")] = mm.group("spec")
            blocks[mm.group("name")] = block
            continue
        pm = _NPM_PLUS_KV_RE.match(line)
        if pm:
            plus[pm.group("name")] = pm.group("spec")
            blocks.setdefault(pm.group("name"), block)

    out: list[ManifestDiffTarget] = []
    for name in sorted(set(minus) & set(plus)):
        if minus[name] == plus[name]:
            continue
        if name in _NPM_DEP_BLOCKS or name in _NPM_OVERRIDE_BLOCKS or name in _NPM_NOISE_KEYS:
            continue
        blk = blocks.get(name, "")
        if blk and blk not in _NPM_DEP_BLOCKS and blk not in _NPM_OVERRIDE_BLOCKS:
            continue
        if not _NPM_PKG_NAME_RE.fullmatch(name):
            continue
        exact_from = _parse_exact_npm_version(minus[name])
        exact_to = _parse_exact_npm_version(plus[name])
        if exact_from is None or exact_to is None or exact_from == exact_to:
            continue
        out.append(
            ManifestDiffTarget(
                ecosystem="npm",
                package=name,
                manifest_path=fdiff.path,
                from_version=exact_from,
                to_version=exact_to,
            )
        )
    return out


def _parse_package_lock_section(fdiff: _FileDiff) -> list[ManifestDiffTarget]:
    removed: dict[str, str] = {}
    added: dict[str, str] = {}
    cur_pkg = ""
    cur_indent = 0
    for line in fdiff.lines:
        if line.startswith("@@"):
            cur_pkg = ""
            cur_indent = 0
            continue
        if line.startswith(("---", "+++")):
            continue
        m_pkg = _PKGLOCK_NODE_MOD_RE.match(line)
        if m_pkg:
            cur_pkg = m_pkg.group("pkg")
            cur_indent = len(m_pkg.group("indent"))
            continue
        if cur_pkg:
            m_close = _PKGLOCK_CLOSE_RE.match(line)
            if m_close and len(m_close.group("indent")) <= cur_indent:
                cur_pkg = ""
                cur_indent = 0
                continue
            m_ver = _PKGLOCK_VERSION_RE.match(line)
            if m_ver:
                exact = _parse_exact_npm_version(m_ver.group("ver"))
                if exact is not None:
                    if m_ver.group("side") == "-":
                        removed[cur_pkg] = exact
                    else:
                        added[cur_pkg] = exact
    out: list[ManifestDiffTarget] = []
    for pkg in sorted(set(removed) & set(added)):
        if removed[pkg] != added[pkg]:
            out.append(
                ManifestDiffTarget(
                    ecosystem="npm",
                    package=pkg,
                    manifest_path=fdiff.path,
                    from_version=removed[pkg],
                    to_version=added[pkg],
                )
            )
    return out


def _parse_yarn_lock_section(fdiff: _FileDiff) -> list[ManifestDiffTarget]:
    removed: dict[str, str] = {}
    added: dict[str, str] = {}
    cur_pkg = ""
    for line in fdiff.lines:
        if line.startswith(("@@", "---", "+++")):
            if line.startswith("@@"):
                cur_pkg = ""
            continue
        m_hdr = _YARN_HEADER_RE.match(line)
        if m_hdr:
            cur_pkg = m_hdr.group("pkg")
            continue
        if line[:1] in (" ", "+", "-") and not line[1:].strip():
            cur_pkg = ""
            continue
        if not cur_pkg:
            continue
        m_ver = _YARN_VERSION_RE.match(line)
        if m_ver:
            exact = _parse_exact_npm_version(m_ver.group("ver"))
            if exact is not None:
                if m_ver.group("side") == "-":
                    removed[cur_pkg] = exact
                else:
                    added[cur_pkg] = exact
    out: list[ManifestDiffTarget] = []
    for pkg in sorted(set(removed) & set(added)):
        if removed[pkg] != added[pkg]:
            out.append(
                ManifestDiffTarget(
                    ecosystem="npm",
                    package=pkg,
                    manifest_path=fdiff.path,
                    from_version=removed[pkg],
                    to_version=added[pkg],
                )
            )
    return out


def _parse_pnpm_lock_section(fdiff: _FileDiff) -> list[ManifestDiffTarget]:
    removed: dict[str, str] = {}
    added: dict[str, str] = {}
    cur_pkg = ""
    cur_indent = 0
    for line in fdiff.lines:
        if line.startswith(("@@", "---", "+++")):
            if line.startswith("@@"):
                cur_pkg = ""
                cur_indent = 0
            continue
        m_pkg = _PNPM_PKG_LINE_RE.match(line)
        if m_pkg:
            cand = m_pkg.group("pkg")
            if cand not in _NPM_DEP_BLOCKS and cand not in _NPM_NOISE_KEYS:
                cur_pkg = cand
                cur_indent = len(m_pkg.group("indent"))
                continue
        if cur_pkg:
            m_ver = _PNPM_VER_LINE_RE.match(line)
            if m_ver and len(m_ver.group("indent")) > cur_indent:
                exact = _parse_exact_npm_version(m_ver.group("ver"))
                if exact is not None:
                    if m_ver.group("side") == "-":
                        removed[cur_pkg] = exact
                    else:
                        added[cur_pkg] = exact
                continue
            body = line[1:] if line[:1] in (" ", "+", "-") else line
            if body.strip() and (len(body) - len(body.lstrip())) <= cur_indent:
                cur_pkg = ""
                cur_indent = 0
    out: list[ManifestDiffTarget] = []
    for pkg in sorted(set(removed) & set(added)):
        if removed[pkg] != added[pkg]:
            out.append(
                ManifestDiffTarget(
                    ecosystem="npm",
                    package=pkg,
                    manifest_path=fdiff.path,
                    from_version=removed[pkg],
                    to_version=added[pkg],
                )
            )
    return out


def _extract_npm_targets(file_diffs: tuple[_FileDiff, ...]) -> list[ManifestDiffTarget]:
    # Deduplicate by (manifest_dir, package). Lockfile resolved exact versions
    # ALWAYS take precedence over package.json pins/ranges and are never
    # suppressed by same-directory package.json edits.
    by_key: dict[tuple[str, str], ManifestDiffTarget] = {}
    from_lock: set[tuple[str, str]] = set()

    for fdiff in file_diffs:
        fname = Path(fdiff.path).name
        if fname != "package.json":
            continue
        mdir = Path(fdiff.path).parent.as_posix()
        mdir = "" if mdir == "." else mdir
        for t in _parse_package_json_section(fdiff):
            key = (mdir, t.package)
            if key not in from_lock:
                by_key[key] = t

    for fdiff in file_diffs:
        fname = Path(fdiff.path).name
        if fname not in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock"):
            continue
        mdir = Path(fdiff.path).parent.as_posix()
        mdir = "" if mdir == "." else mdir
        if fname == "package-lock.json":
            rows = _parse_package_lock_section(fdiff)
        elif fname == "yarn.lock":
            rows = _parse_yarn_lock_section(fdiff)
        else:
            rows = _parse_pnpm_lock_section(fdiff)
        for t in rows:
            key = (mdir, t.package)
            by_key[key] = t
            from_lock.add(key)

    return [by_key[k] for k in sorted(by_key)]


# ---- Go extraction ----

def _extract_go_targets(file_diffs: tuple[_FileDiff, ...]) -> list[ManifestDiffTarget]:
    # Deduplicate Go targets by (manifest_path, module) so monorepos with
    # multiple nested go.mod files retain each module's scope independently.
    by_key: dict[tuple[str, str], dict[str, str | None]] = {}

    for fdiff in file_diffs:
        if Path(fdiff.path).name != "go.mod":
            continue
        block_kind = ""
        for line in fdiff.lines:
            if line.startswith("@@"):
                block_kind = ""
                continue
            if line.startswith(("---", "+++")):
                continue
            m_open = _GO_DIRECTIVE_OPEN_RE.match(line)
            if m_open:
                block_kind = m_open.group("kw")
                continue
            if _GO_DIRECTIVE_CLOSE_RE.match(line):
                block_kind = ""
                continue
            if block_kind in ("replace", "exclude", "retract"):
                continue
            if _GO_SINGLE_NON_REQ_RE.match(line):
                continue
            if not line or line[0] not in ("+", "-"):
                continue
            m_req = _GO_REQ_LINE_RE.match(line)
            if not m_req:
                continue
            mod = m_req.group("mod")
            ver = m_req.group("ver")
            side = "to" if m_req.group("side") == "+" else "from"
            entry = by_key.setdefault(
                (fdiff.path, mod),
                {"from": None, "to": None},
            )
            entry[side] = ver

    out: list[ManifestDiffTarget] = []
    for (gomod_path, mod), entry in sorted(by_key.items()):
        frm = entry["from"]
        to = entry["to"]
        if frm and to and frm != to:
            out.append(
                ManifestDiffTarget(
                    ecosystem="go",
                    package=mod,
                    manifest_path=gomod_path,
                    from_version=frm,
                    to_version=to,
                )
            )
    return out


def parse_pr_diff_targets(diff_text: str) -> tuple[ManifestDiffTarget, ...]:
    """Parse Python, npm, and Go dependency upgrade targets from a unified PR diff.

    Returns deterministically deduplicated ``ManifestDiffTarget`` entries.
    """
    if not diff_text:
        return ()

    file_diffs = _file_diffs(diff_text)
    if not file_diffs:
        return ()

    seen: set[ManifestDiffTarget] = set()
    targets: list[ManifestDiffTarget] = []

    def _add(target: ManifestDiffTarget) -> None:
        if target not in seen:
            seen.add(target)
            targets.append(target)

    for py_target in _extract_python_targets(file_diffs):
        _add(py_target)
    for npm_target in _extract_npm_targets(file_diffs):
        _add(npm_target)
    for go_target in _extract_go_targets(file_diffs):
        _add(go_target)

    return tuple(targets)
