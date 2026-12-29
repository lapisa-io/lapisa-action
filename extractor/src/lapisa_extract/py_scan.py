"""Pure-stdlib Python ``ast`` static usage extractor for ``lapisa.usage-face/v1``.

Zero third-party dependencies, zero code execution, zero source-code egress.
Emits exact ``PythonUsageFace`` + ``UsageFaceCoverage`` structures and fails
closed (``coverage.complete = False``) on dynamic sites, syntax/read errors,
escaping symlinks, oversize files, or scan-budget exhaustion.
"""

from __future__ import annotations

import ast
import errno
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from lapisa_extract.schema import (
    UsageFaceValidationError,
    validate_lexical_rel_path,
    validate_python_module_name,
    validate_relative_path,
)

DEFAULT_MAX_FILES: Final[int] = 5000
DEFAULT_MAX_TOTAL_BYTES: Final[int] = 50 * 1024 * 1024  # 50 MiB
DEFAULT_MAX_FILE_BYTES: Final[int] = 2 * 1024 * 1024  # 2 MiB

_SKIP_DIRS: Final[frozenset[str]] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        ".env",
        "env",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        "build",
        "dist",
        ".eggs",
        "site-packages",
    }
)

_PY_CANON_RE: Final = re.compile(r"[-_.]+")


def _canonicalize_pypi_name(name: str) -> str:
    """PEP 503 canonicalization: runs of ``[-_.]`` collapsed to ``-``, lowercased."""
    return _PY_CANON_RE.sub("-", name).lower()


# Curated PyPI distribution -> import root aliases where hyphen->underscore
# normalization cannot derive the import name. All keys are PEP 503 canonicalized.
_PYPI_IMPORT_ALIASES: Final[dict[str, tuple[str, ...]]] = {
    _canonicalize_pypi_name(k): v
    for k, v in {
        "pyyaml": ("yaml",),
        "python-dateutil": ("dateutil",),
        "beautifulsoup4": ("bs4",),
        "pillow": ("PIL",),
        "scikit-learn": ("sklearn",),
        "attrs": ("attr", "attrs"),
        "setuptools": ("setuptools", "pkg_resources"),
        "protobuf": ("google",),
        "pyjwt": ("jwt",),
        "pymupdf": ("fitz",),
        "opencv-python": ("cv2",),
        "opencv-python-headless": ("cv2",),
        "python-dotenv": ("dotenv",),
        "msgpack-python": ("msgpack",),
        "pyserial": ("serial",),
        "pycryptodome": ("Crypto",),
        "pycryptodomex": ("Cryptodome",),
        "python-jose": ("jose",),
        "python-slugify": ("slugify",),
        "python-magic": ("magic",),
        "pyzmq": ("zmq",),
        "pygobject": ("gi",),
        "google-cloud-storage": ("google",),
        "typing-extensions": ("typing_extensions",),
        "markdown-it-py": ("markdown_it",),
        "ruamel.yaml": ("ruamel",),
        "psycopg2-binary": ("psycopg2",),
        "mysqlclient": ("MySQLdb",),
        "websocket-client": ("websocket",),
        "pywin32": ("win32api", "win32con", "pywintypes"),
        "pyobjc": ("objc",),
        "djangorestframework": ("rest_framework",),
        "flask-sqlalchemy": ("flask_sqlalchemy",),
        "grpcio": ("grpc",),
        "python-docx": ("docx",),
        "python-pptx": ("pptx",),
        "pytest-cov": ("pytest_cov",),
        "gitpython": ("git",),
        "tensorflow-cpu": ("tensorflow",),
        "faiss-cpu": ("faiss",),
        "sentence-transformers": ("sentence_transformers",),
        "huggingface-hub": ("huggingface_hub",),
        "opentelemetry-api": ("opentelemetry",),
        "opentelemetry-sdk": ("opentelemetry",),
        "azure-identity": ("azure",),
        "azure-storage-blob": ("azure",),
        "boto3-stubs": ("mypy_boto3_s3", "boto3"),
    }.items()
}


def resolve_import_names(package: str) -> tuple[str, ...]:
    """Derive static top-level Python import names for a PyPI distribution name."""
    names: list[str] = []
    lowered = package.lower()
    canon = _canonicalize_pypi_name(package)
    normalized = lowered.replace("-", "_")
    dotted_root = normalized.split(".", 1)[0]
    for cand in (package, lowered, normalized, dotted_root):
        if cand and cand not in names:
            names.append(cand)
    for alias in _PYPI_IMPORT_ALIASES.get(canon, ()):
        if alias not in names:
            names.append(alias)
    return tuple(names)


def _iter_python_files(repo_path: Path) -> Iterator[Path]:
    for root, dirs, files in os.walk(repo_path, topdown=True, followlinks=False):
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in _SKIP_DIRS
            and not d.endswith(".egg-info")
            and not d.endswith(".dist-info")
        )
        root_p = Path(root)
        for fname in sorted(files):
            if fname.endswith((".py", ".pyi")):
                yield root_p / fname


def _is_valid_python_module_name(mod: str) -> bool:
    try:
        validate_python_module_name(mod)
        return True
    except ValueError:
        return False


def _iter_target_names(target: ast.AST) -> Iterator[str]:
    """Yield all assigned identifier names from an assignment/loop/comprehension target."""
    if isinstance(target, ast.Name):
        yield target.id
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            yield from _iter_target_names(elt)
    elif isinstance(target, ast.Starred):
        yield from _iter_target_names(target.value)


def _arg_names(args: ast.arguments) -> frozenset[str]:
    names = [
        arg.arg
        for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)
    ]
    if args.vararg is not None:
        names.append(args.vararg.arg)
    if args.kwarg is not None:
        names.append(args.kwarg.arg)
    return frozenset(names)


@dataclass
class _Scope:
    bindings: dict[str, str] = field(default_factory=dict)
    special_bindings: dict[str, str] = field(default_factory=dict)
    shadowed: frozenset[str] = frozenset()


def _attr_chain(node: ast.AST) -> tuple[str, list[str]] | None:
    """Return ``(root_id, [attr1, attr2, ...])`` for a Name/Attribute chain."""
    parts: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.reverse()
        return cur.id, parts
    return None


def _string_literal(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


class _FileAstScanner(ast.NodeVisitor):
    """Single-file two-pass pure-static AST binding & usage collector."""

    def __init__(self, rel_path: str, import_names: frozenset[str]) -> None:
        self.rel_path = rel_path
        self.import_names = import_names
        # Stack of lexical scopes with explicit shadowing sets.
        self.scopes: list[_Scope] = [_Scope()]
        self._module_imported_names: set[str] = set()
        self.imported_modules: set[str] = set()
        self.symbol_uses: set[tuple[str, str, int, str]] = set()
        self.dynamic_sites: set[tuple[str, int, str]] = set()
        self._visited_attrs: set[int] = set()

    def scan(self, tree: ast.Module) -> None:
        """Pass 1: collect all module-level imports; Pass 2: traverse full AST."""
        self._collect_module_imports(tree.body)
        self.visit(tree)

    def _collect_module_imports(self, stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.Import):
                self._handle_import(stmt, module_pass=True)
            elif isinstance(stmt, ast.ImportFrom):
                self._handle_import_from(stmt, module_pass=True)
            elif isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While)):
                self._collect_module_imports(stmt.body)
                self._collect_module_imports(stmt.orelse)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                self._collect_module_imports(stmt.body)
            elif isinstance(stmt, ast.Try) or (
                hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)
            ):
                self._collect_module_imports(stmt.body)
                for handler in stmt.handlers:
                    self._collect_module_imports(handler.body)
                self._collect_module_imports(stmt.orelse)
                self._collect_module_imports(stmt.finalbody)
            elif isinstance(stmt, ast.Match):
                for case in stmt.cases:
                    self._collect_module_imports(case.body)

    def _lookup(self, name: str) -> str | None:
        for scope in reversed(self.scopes):
            if name in scope.bindings:
                return scope.bindings[name]
            if name in scope.shadowed:
                return None
        return None

    def _lookup_special(self, name: str) -> str | None:
        for scope in reversed(self.scopes):
            if name in scope.special_bindings:
                return scope.special_bindings[name]
            if name in scope.shadowed:
                return None
        if name == "getattr":
            return "builtins.getattr"
        if name == "__import__":
            return "builtins.__import__"
        return None

    def _bind(self, name: str, target: str) -> None:
        cur = self.scopes[-1]
        cur.bindings[name] = target
        cur.special_bindings.pop(name, None)
        if name in cur.shadowed:
            cur.shadowed = cur.shadowed - {name}

    def _bind_special(self, name: str, special: str) -> None:
        cur = self.scopes[-1]
        cur.special_bindings[name] = special
        cur.bindings.pop(name, None)
        if name in cur.shadowed:
            cur.shadowed = cur.shadowed - {name}

    def _shadow(self, name: str) -> None:
        # At module scope, preserve bindings collected from module-level imports
        # so late-imported globals remain visible to functions defined earlier.
        if len(self.scopes) == 1 and name in self._module_imported_names:
            return
        cur = self.scopes[-1]
        cur.bindings.pop(name, None)
        cur.special_bindings.pop(name, None)
        cur.shadowed = cur.shadowed | {name}

    def _resolve_expr(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self._lookup(node.id)
        if isinstance(node, ast.Attribute):
            chain = _attr_chain(node)
            if chain is None:
                return None
            root_id, attrs = chain
            base = self._lookup(root_id)
            if base is None:
                return None
            return ".".join([base, *attrs]) if attrs else base
        if isinstance(node, ast.Call):
            return self._resolve_expr(node.func)
        return None

    def _resolve_special_expr(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self._lookup_special(node.id)
        if isinstance(node, ast.Attribute):
            base = self._resolve_special_expr(node.value)
            if base == "builtins" and node.attr in ("getattr", "__import__"):
                return f"builtins.{node.attr}"
            if base == "importlib" and node.attr == "import_module":
                return "importlib.import_module"
        return None

    def _record_use(self, symbol: str, line: int) -> None:
        if symbol:
            self.symbol_uses.add((symbol, self.rel_path, max(1, line), "code"))

    def _record_dynamic(self, line: int, kind: str) -> None:
        self.dynamic_sites.add((self.rel_path, max(0, line), kind))

    def _is_target_module(self, mod: str) -> bool:
        root = mod.split(".", 1)[0]
        return root in self.import_names

    def _handle_import(self, node: ast.Import, *, module_pass: bool = False) -> None:
        for alias in node.names:
            mod = alias.name
            local_mod = alias.asname or mod.split(".", 1)[0]
            if mod == "importlib" or (not alias.asname and mod.startswith("importlib.")):
                self._bind_special(local_mod, "importlib")
                if module_pass:
                    self._module_imported_names.add(local_mod)
            elif mod == "builtins":
                self._bind_special(local_mod, "builtins")
                if module_pass:
                    self._module_imported_names.add(local_mod)
            if self._is_target_module(mod):
                if _is_valid_python_module_name(mod):
                    self.imported_modules.add(mod)
                else:
                    self._record_dynamic(node.lineno, "dynamic")
                if alias.asname:
                    self._bind(alias.asname, mod)
                    if module_pass:
                        self._module_imported_names.add(alias.asname)
                else:
                    root = mod.split(".", 1)[0]
                    self._bind(root, root)
                    if module_pass:
                        self._module_imported_names.add(root)

    def _handle_import_from(
        self, node: ast.ImportFrom, *, module_pass: bool = False
    ) -> None:
        if node.level or not node.module:
            return
        mod = node.module
        if mod == "importlib":
            for alias in node.names:
                if alias.name == "import_module":
                    local = alias.asname or "import_module"
                    self._bind_special(local, "importlib.import_module")
                    if module_pass:
                        self._module_imported_names.add(local)
                elif alias.name == "*":
                    self._bind_special("import_module", "importlib.import_module")
                    if module_pass:
                        self._module_imported_names.add("import_module")
        elif mod == "builtins":
            for alias in node.names:
                if alias.name in ("getattr", "__import__"):
                    local = alias.asname or alias.name
                    self._bind_special(local, f"builtins.{alias.name}")
                    if module_pass:
                        self._module_imported_names.add(local)
        if not self._is_target_module(mod):
            return
        if _is_valid_python_module_name(mod):
            self.imported_modules.add(mod)
        else:
            self._record_dynamic(node.lineno, "dynamic")
        for alias in node.names:
            if alias.name == "*":
                self._record_dynamic(node.lineno, "star_import")
            else:
                qualified = f"{mod}.{alias.name}"
                local = alias.asname or alias.name
                self._bind(local, qualified)
                if module_pass:
                    self._module_imported_names.add(local)
                self._record_use(qualified, node.lineno)

    def visit_Import(self, node: ast.Import) -> None:
        self._handle_import(node, module_pass=False)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        self._handle_import_from(node, module_pass=False)

    def _visit_scoped_body(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef
    ) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        if isinstance(node, ast.ClassDef):
            for base in node.bases:
                self.visit(base)
            for kw in node.keywords:
                self.visit(kw)
            param_shadows: frozenset[str] = frozenset()
        else:
            for arg in (
                *node.args.posonlyargs,
                *node.args.args,
                *node.args.kwonlyargs,
            ):
                if arg.annotation is not None:
                    self.visit(arg.annotation)
            if node.args.vararg and node.args.vararg.annotation is not None:
                self.visit(node.args.vararg.annotation)
            if node.args.kwarg and node.args.kwarg.annotation is not None:
                self.visit(node.args.kwarg.annotation)
            for default in (*node.args.defaults, *node.args.kw_defaults):
                if default is not None:
                    self.visit(default)
            if node.returns is not None:
                self.visit(node.returns)
            param_shadows = _arg_names(node.args)

        self.scopes.append(_Scope(shadowed=param_shadows))
        for stmt in node.body:
            self.visit(stmt)
        self.scopes.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_scoped_body(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_scoped_body(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._visit_scoped_body(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for default in (*node.args.defaults, *node.args.kw_defaults):
            if default is not None:
                self.visit(default)
        self.scopes.append(_Scope(shadowed=_arg_names(node.args)))
        self.visit(node.body)
        self.scopes.pop()

    def _visit_comprehension(
        self,
        generators: list[ast.comprehension],
        *exprs: ast.AST,
    ) -> None:
        if not generators:
            for expr in exprs:
                self.visit(expr)
            return
        # Python 3 evaluates the outermost iterator in the enclosing scope.
        self.visit(generators[0].iter)
        self.scopes.append(_Scope())
        for idx, gen in enumerate(generators):
            if idx > 0:
                self.visit(gen.iter)
            for name in _iter_target_names(gen.target):
                self._shadow(name)
            for cond in gen.ifs:
                self.visit(cond)
        for expr in exprs:
            self.visit(expr)
        self.scopes.pop()

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension(node.generators, node.elt)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comprehension(node.generators, node.elt)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comprehension(node.generators, node.elt)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension(node.generators, node.key, node.value)

    def visit_For(self, node: ast.For) -> None:
        self.visit(node.iter)
        for name in _iter_target_names(node.target):
            self._shadow(name)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self.visit(node.iter)
        for name in _iter_target_names(node.target):
            self._shadow(name)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                resolved = self._resolve_expr(item.context_expr)
                if isinstance(item.optional_vars, ast.Name) and resolved is not None:
                    self._bind(item.optional_vars.id, resolved)
                else:
                    for name in _iter_target_names(item.optional_vars):
                        self._shadow(name)
        for stmt in node.body:
            self.visit(stmt)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                resolved = self._resolve_expr(item.context_expr)
                if isinstance(item.optional_vars, ast.Name) and resolved is not None:
                    self._bind(item.optional_vars.id, resolved)
                else:
                    for name in _iter_target_names(item.optional_vars):
                        self._shadow(name)
        for stmt in node.body:
            self.visit(stmt)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is not None:
            self.visit(node.type)
        if node.name:
            self._shadow(node.name)
        for stmt in node.body:
            self.visit(stmt)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        resolved = self._resolve_expr(node.value)
        special = self._resolve_special_expr(node.value)
        if resolved is not None:
            self._bind(node.target.id, resolved)
        elif special is not None:
            self._bind_special(node.target.id, special)
        else:
            self._shadow(node.target.id)

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        resolved = self._resolve_expr(node.value)
        special = self._resolve_special_expr(node.value)
        for target in node.targets:
            if isinstance(target, ast.Name):
                if resolved is not None:
                    self._bind(target.id, resolved)
                elif special is not None:
                    self._bind_special(target.id, special)
                else:
                    self._shadow(target.id)
            else:
                for name in _iter_target_names(target):
                    self._shadow(name)
                self.visit(target)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.annotation is not None:
            self.visit(node.annotation)
        if node.value is not None:
            self.visit(node.value)
            resolved = self._resolve_expr(node.value)
            special = self._resolve_special_expr(node.value)
            if isinstance(node.target, ast.Name):
                if resolved is not None:
                    self._bind(node.target.id, resolved)
                elif special is not None:
                    self._bind_special(node.target.id, special)
                else:
                    self._shadow(node.target.id)
                return
        elif isinstance(node.target, ast.Name):
            self._shadow(node.target.id)
            return
        self.visit(node.target)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.visit(node.value)
        if isinstance(node.target, ast.Name):
            self._shadow(node.target.id)
        else:
            self.visit(node.target)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if id(node) in self._visited_attrs:
            return
        chain = _attr_chain(node)
        if chain is not None:
            root_id, attrs = chain
            base = self._lookup(root_id)
            if base is not None:
                qualified = ".".join([base, *attrs])
                self._record_use(qualified, node.lineno)
                # Mark intermediate Attribute nodes visited so we don't emit
                # redundant prefixes for the exact same expression chain.
                cur: ast.AST = node.value
                while isinstance(cur, ast.Attribute):
                    self._visited_attrs.add(id(cur))
                    cur = cur.value
                return
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            target = self._lookup(node.id)
            if target is not None and "." in target:
                self._record_use(target, node.lineno)

    def visit_Call(self, node: ast.Call) -> None:
        special = self._resolve_special_expr(node.func)

        # 1. getattr(...) / builtins.getattr(...) / b.getattr(...) / g(...)
        if special == "builtins.getattr":
            target_obj = self._resolve_expr(node.args[0]) if node.args else None
            is_bare_getattr = isinstance(node.func, ast.Name) and node.func.id == "getattr"
            if target_obj is not None:
                attr_lit = _string_literal(node.args[1]) if len(node.args) >= 2 else None
                if attr_lit and attr_lit.isidentifier():
                    self._record_use(f"{target_obj}.{attr_lit}", node.lineno)
                self._record_dynamic(node.lineno, "getattr")
            elif (not is_bare_getattr) or bool(self.imported_modules):
                self._record_dynamic(node.lineno, "getattr")

        # 2. __import__(...) / builtins.__import__(...) / b.__import__(...) / aliased
        elif special == "builtins.__import__":
            lit = _string_literal(node.args[0]) if node.args else None
            is_bare_dunder = isinstance(node.func, ast.Name) and node.func.id == "__import__"
            if lit is None or not _is_valid_python_module_name(lit):
                self._record_dynamic(node.lineno, "dunder_import")
            elif self._is_target_module(lit):
                self.imported_modules.add(lit)
                self._record_dynamic(node.lineno, "dunder_import")
            elif not is_bare_dunder:
                self._record_dynamic(node.lineno, "dunder_import")

        # 3. importlib.import_module(...) / il.import_module(...) / aliased import_module(...)
        elif special == "importlib.import_module":
            lit = _string_literal(node.args[0]) if node.args else None
            if lit is None or not _is_valid_python_module_name(lit):
                self._record_dynamic(node.lineno, "import_module")
            elif self._is_target_module(lit):
                self.imported_modules.add(lit)
                self._record_dynamic(node.lineno, "import_module")

        self.generic_visit(node)


def scan_python_usage(
    repo_path: Path,
    package: str,
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Scan *repo_path* for static Python usages of *package*.

    Returns ``(usage_dict, coverage_dict, root_scope)`` matching
    ``PythonUsageFace`` and ``UsageFaceCoverage``.
    """
    resolved_root = repo_path.resolve()
    import_names = frozenset(resolve_import_names(package))

    imported_modules: set[str] = set()
    symbol_uses: set[tuple[str, str, int, str]] = set()
    dynamic_sites: set[tuple[str, int, str]] = set()
    opaque_files: set[str] = set()
    blind_spots: set[str] = set()

    truncated = False
    scan_budget_hit = False
    files_scanned = 0
    files_seen = 0
    total_bytes = 0

    for file_path in _iter_python_files(repo_path):
        if files_seen >= max_files:
            truncated = True
            scan_budget_hit = True
            blind_spots.add("python:scan-budget-exhausted")
            break
        files_seen += 1

        try:
            lex_rel = validate_lexical_rel_path(
                file_path.relative_to(repo_path), allow_dot=False
            )
        except (ValueError, UsageFaceValidationError):
            lex_rel = ""

        # Enforce symlink containment BEFORE reading any bytes.
        try:
            try:
                os.stat(file_path)
            except OSError as exc:
                if getattr(exc, "errno", None) == errno.ELOOP:
                    if lex_rel:
                        opaque_files.add(lex_rel)
                    blind_spots.add("python:symlink-gap")
                    continue
                if file_path.is_symlink():
                    if lex_rel:
                        opaque_files.add(lex_rel)
                    blind_spots.add("python:symlink-gap")
                    continue
                if lex_rel:
                    opaque_files.add(lex_rel)
                blind_spots.add("python:unreadable-files")
                continue
            resolved_file = file_path.resolve(strict=True)
            resolved_file.relative_to(resolved_root)
        except (OSError, ValueError, RuntimeError):
            if lex_rel:
                opaque_files.add(lex_rel)
            blind_spots.add("python:symlink-gap")
            continue

        if not resolved_file.is_file():
            continue

        try:
            rel = validate_relative_path(
                resolved_file.relative_to(resolved_root).as_posix(),
                allow_dot=False,
            )
        except ValueError:
            blind_spots.add("python:unreadable-files")
            continue

        try:
            fsize = resolved_file.stat().st_size
        except OSError:
            opaque_files.add(rel)
            blind_spots.add("python:unreadable-files")
            continue

        if fsize > max_file_bytes:
            opaque_files.add(rel)
            scan_budget_hit = True
            blind_spots.add("python:oversize-files")
            continue

        if total_bytes + fsize > max_total_bytes:
            truncated = True
            scan_budget_hit = True
            blind_spots.add("python:scan-budget-exhausted")
            break

        try:
            source = resolved_file.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError):
            opaque_files.add(rel)
            blind_spots.add("python:unreadable-files")
            continue

        total_bytes += fsize
        files_scanned += 1

        try:
            tree = ast.parse(source, filename=rel)
        except (SyntaxError, ValueError, RecursionError):
            opaque_files.add(rel)
            blind_spots.add("python:unparseable-files")
            continue

        scanner = _FileAstScanner(rel, import_names)
        scanner.scan(tree)
        imported_modules.update(scanner.imported_modules)
        symbol_uses.update(scanner.symbol_uses)
        dynamic_sites.update(scanner.dynamic_sites)

    if dynamic_sites:
        blind_spots.add("python:dynamic-sites")

    sorted_uses = [
        {"symbol": sym, "file": f, "line": ln, "use_kind": kind}
        for sym, f, ln, kind in sorted(
            symbol_uses, key=lambda r: (r[1], r[2], r[0], r[3])
        )
    ]
    sorted_dynamic = [
        {"file": f, "line": ln, "kind": kind}
        for f, ln, kind in sorted(dynamic_sites, key=lambda r: (r[0], r[1], r[2]))
    ]
    opaque_sorted = sorted(opaque_files)
    blind_sorted = sorted(blind_spots)
    complete = (
        (not truncated)
        and (not scan_budget_hit)
        and (not opaque_sorted)
        and (not blind_sorted)
        and (not sorted_dynamic)
    )

    usage = {
        "imported_modules": sorted(imported_modules),
        "symbol_uses": sorted_uses,
        "dynamic_sites": sorted_dynamic,
        "opaque_files": opaque_sorted,
        "truncated": truncated,
        "files_scanned": files_scanned,
    }
    coverage = {
        "complete": complete,
        "blind_spots": blind_sorted,
        "scan_budget_hit": scan_budget_hit,
    }
    return usage, coverage, "."
