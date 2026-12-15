"""Static AST internal-module import integrity guard (zero runtime execution, stdlib-only)."""

from __future__ import annotations

import ast
import fnmatch
import time
from pathlib import Path
from typing import Any

_SKIP_DIRS = frozenset({"__pycache__", ".venv", "venv", "node_modules", ".git", "dist", "build"})
_OPTIONAL_IMPORT_EXCEPTIONS = frozenset({"ImportError", "ModuleNotFoundError", "Exception", "BaseException"})


def _is_guarded_try(node: ast.Try) -> bool:
    for h in node.handlers:
        if h.type is None:
            return True
        if isinstance(h.type, ast.Name) and h.type.id in _OPTIONAL_IMPORT_EXCEPTIONS:
            return True
        if isinstance(h.type, ast.Tuple):
            for elt in h.type.elts:
                if isinstance(elt, ast.Name) and elt.id in _OPTIONAL_IMPORT_EXCEPTIONS:
                    return True
    return False


def _iter_unguarded_imports(tree: ast.AST) -> list[ast.Import | ast.ImportFrom]:
    found: list[ast.Import | ast.ImportFrom] = []

    def _visit(node: ast.AST) -> None:
        if isinstance(node, ast.Try) and _is_guarded_try(node):
            for child in (*node.handlers, *node.orelse, *node.finalbody):
                _visit(child)
            return
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            found.append(node)
            return
        for child in ast.iter_child_nodes(node):
            _visit(child)

    _visit(tree)
    return found


def _module_exists(dotted: str, roots: list[Path]) -> bool:
    parts = [p for p in dotted.split(".") if p]
    if not parts:
        return True
    for root in roots:
        base = root.joinpath(*parts)
        if base.with_suffix(".py").is_file() or (base / "__init__.py").is_file():
            return True
    return False


def _discover_internal_packages(roots: list[Path]) -> set[str]:
    pkgs: set[str] = set()
    for root in roots:
        if not root.is_dir():
            continue
        for child in root.iterdir():
            if child.name.startswith(".") or child.name in _SKIP_DIRS:
                continue
            if child.is_dir() and (child / "__init__.py").is_file():
                pkgs.add(child.name)
    return pkgs


def _resolve_relative_module(file_path: Path, roots: list[Path], level: int, module: str | None) -> str | None:
    for root in roots:
        try:
            rel = file_path.relative_to(root)
        except ValueError:
            continue
        parts = list(rel.with_suffix("").parts)
        if parts and parts[-1] == "__init__":
            parts = parts[:-1]
        else:
            parts = parts[:-1]
        up = level - 1
        if up > len(parts):
            return None
        base = parts[: len(parts) - up] if up > 0 else parts
        if module:
            base = base + [p for p in module.split(".") if p]
        return ".".join(base) if base else None
    return None


def run_import_guard_gate(
    project_root: Path,
    *,
    targets: list[str] | None = None,
    python_roots: list[str] | None = None,
    internal_packages: list[str] | None = None,
    exclude: list[str] | None = None,
    ignore_modules: list[str] | None = None,
) -> Any:
    """Verify every internal Python import (including lazy function-body imports) resolves to a real module."""
    from .audit_gates import AuditGateResult

    t0 = time.perf_counter()
    root = Path(project_root).resolve()
    target_dirs = [root / t for t in (targets or ["src"]) if (root / t).exists()]
    if not target_dirs:
        return AuditGateResult(
            gate="import_guard", passed=True, skipped=True, skip_reason="no target directories found", duration_s=0.0
        )

    roots: list[Path] = []
    if python_roots:
        roots = [root / r for r in python_roots if (root / r).is_dir()]
    else:
        for td in target_dirs:
            if (td / "__init__.py").is_file() and td.parent not in roots:
                roots.append(td.parent)
            elif td not in roots:
                roots.append(td)
        if root not in roots:
            roots.append(root)

    pkgs = set(internal_packages) if internal_packages else _discover_internal_packages(roots)
    ignored = set(ignore_modules or [])
    excludes = [str(e).replace("\\", "/") for e in (exclude or [])]
    violations: list[str] = []
    scanned = 0

    for td in target_dirs:
        py_files = [td] if td.is_file() and td.suffix == ".py" else sorted(td.rglob("*.py"))
        for fpath in py_files:
            if any(p in _SKIP_DIRS for p in fpath.parts):
                continue
            rel = fpath.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(rel, ex) for ex in excludes):
                continue
            scanned += 1
            try:
                tree = ast.parse(fpath.read_text(encoding="utf-8", errors="ignore"), filename=rel)
            except SyntaxError:
                continue
            for node in _iter_unguarded_imports(tree):
                ln = getattr(node, "lineno", 0)
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        mod = alias.name
                        if mod.split(".")[0] in pkgs and mod not in ignored and not _module_exists(mod, roots):
                            violations.append(f"[broken_import] {rel}:{ln} -> missing internal module '{mod}'")
                elif isinstance(node, ast.ImportFrom):
                    if node.level > 0:
                        resolved = _resolve_relative_module(fpath, roots, node.level, node.module)
                        if resolved and resolved not in ignored and not _module_exists(resolved, roots):
                            violations.append(f"[broken_import] {rel}:{ln} -> missing relative module '{resolved}'")
                    elif node.module:
                        mod = node.module
                        if mod.split(".")[0] in pkgs and mod not in ignored and not _module_exists(mod, roots):
                            violations.append(f"[broken_import] {rel}:{ln} -> missing internal module '{mod}'")

    dt = round(time.perf_counter() - t0, 3)
    return AuditGateResult(
        gate="import_guard",
        passed=len(violations) == 0,
        errors=len(violations),
        duration_s=dt,
        summary=f"scanned={scanned} files, broken_imports={len(violations)}",
        details=violations[:15],
    )
