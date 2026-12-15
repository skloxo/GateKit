"""Architecture cohesion & decoupling gate: tach / import-linter / dependency-cruiser + stdlib AST SCC."""

from __future__ import annotations

import ast
import fnmatch
import importlib.util
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .import_guard_gate import _discover_internal_packages, _resolve_relative_module

_SKIP_DIRS = frozenset({"__pycache__", ".venv", "venv", "node_modules", ".git", "dist", "build"})


def _is_type_checking_if(node: ast.If) -> bool:
    test = node.test
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    return isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"


def _iter_runtime_imports(tree: ast.AST) -> list[ast.Import | ast.ImportFrom]:
    """Collect module-level runtime imports (skipping TYPE_CHECKING and function-local lazy imports)."""
    found: list[ast.Import | ast.ImportFrom] = []

    def _visit(node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(node, ast.If) and _is_type_checking_if(node):
            return
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            found.append(node)
            return
        for child in ast.iter_child_nodes(node):
            _visit(child)

    _visit(tree)
    return found


def _tarjan_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    """Find strongly connected components of size >= 2 (circular import groups)."""
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    cycles: list[list[str]] = []

    def _strongconnect(v: str) -> None:
        nonlocal index_counter
        indices[v] = lowlink[v] = index_counter
        index_counter += 1
        stack.append(v)
        on_stack.add(v)
        for w in sorted(graph.get(v, ())):
            if w not in graph:
                continue
            if w not in indices:
                _strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])
        if lowlink[v] == indices[v]:
            comp: list[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) >= 2:
                cycles.append(sorted(comp))

    for node in sorted(graph.keys()):
        if node not in indices:
            _strongconnect(node)
    return sorted(cycles)


def _file_to_module(fpath: Path, roots: list[Path]) -> str | None:
    for root in roots:
        try:
            rel = fpath.relative_to(root)
        except ValueError:
            continue
        parts = list(rel.with_suffix("").parts)
        if parts and parts[-1] == "__init__":
            parts = parts[:-1]
        return ".".join(parts) if parts else None
    return None


def _run_external_tool(
    gate_name: str, cmd: list[str], cwd: Path, timeout_s: float, t0: float
) -> Any:
    from .audit_gates import AuditGateResult

    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s)
    dt = round(time.perf_counter() - t0, 3)
    ok = res.returncode == 0
    lines = [ln.strip() for ln in ((res.stdout or "") + "\n" + (res.stderr or "")).splitlines() if ln.strip()]
    return AuditGateResult(
        gate=gate_name,
        passed=ok,
        errors=0 if ok else max(1, len(lines)),
        duration_s=dt,
        summary="clean" if ok else f"violations detected (exit={res.returncode})",
        details=[] if ok else lines[:15],
    )


def _find_python_cli(bin_name: str, module_name: str, env_var: str) -> list[str] | None:
    from .audit_gates import find_tool_binary

    found = find_tool_binary(bin_name, bin_name, env_var)
    if found:
        return [str(found)]
    if importlib.util.find_spec(module_name) is not None:
        return [sys.executable, "-m", module_name]
    return None


def _run_python_ast_arch(
    root: Path,
    *,
    targets: list[str] | None,
    python_roots: list[str] | None,
    check_circular: bool,
    max_cycles: int,
    max_fan_out: int | None,
    ignore_fan_out: list[str] | None,
    forbidden_edges: list[dict[str, str]] | None,
    t0: float,
) -> Any:
    from .audit_gates import AuditGateResult

    target_dirs = [root / t for t in (targets or ["src"]) if (root / t).exists()]
    if not target_dirs:
        return AuditGateResult("arch_guard:python_ast", True, skipped=True, skip_reason="no Python targets", duration_s=0.0)
    roots = [root / r for r in python_roots if (root / r).is_dir()] if python_roots else []
    if not roots:
        for td in target_dirs:
            cand = td.parent if (td / "__init__.py").is_file() else td
            if cand not in roots:
                roots.append(cand)
        if root not in roots:
            roots.append(root)

    pkgs = _discover_internal_packages(roots)
    py_items: list[tuple[str, Path]] = []
    for td in target_dirs:
        for fpath in sorted(td.rglob("*.py")):
            if any(p in _SKIP_DIRS for p in fpath.parts):
                continue
            mod_name = _file_to_module(fpath, roots)
            if mod_name:
                py_items.append((mod_name, fpath))

    graph: dict[str, set[str]] = {m: set() for m, _ in py_items}
    for mod_name, fpath in py_items:
        edges = graph[mod_name]
        try:
            tree = ast.parse(fpath.read_text(encoding="utf-8", errors="ignore"), filename=str(fpath))
        except SyntaxError:
            continue
        for node in _iter_runtime_imports(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in pkgs and alias.name != mod_name:
                        edges.add(alias.name)
            elif isinstance(node, ast.ImportFrom):
                target_mod = (
                    _resolve_relative_module(fpath, roots, node.level, node.module)
                    if node.level > 0
                    else node.module
                )
                if not target_mod or target_mod.split(".")[0] not in pkgs:
                    continue
                matched_sub = False
                for alias in node.names:
                    cand = f"{target_mod}.{alias.name}"
                    if cand in graph and cand != mod_name:
                        edges.add(cand)
                        matched_sub = True
                if not matched_sub and target_mod != mod_name:
                    edges.add(target_mod)

    violations: list[str] = []
    cycles = _tarjan_cycles(graph) if check_circular else []
    if len(cycles) > max_cycles:
        for cyc in cycles[:10]:
            violations.append(f"[circular_import] {' <-> '.join(cyc)}")

    if max_fan_out is not None and int(max_fan_out) > 0:
        ign_fo = [str(p) for p in (ignore_fan_out or [])]
        for mod, deps in sorted(graph.items()):
            internal_deps = {d for d in deps if d in graph}
            if len(internal_deps) > int(max_fan_out) and not any(fnmatch.fnmatch(mod, pat) for pat in ign_fo):
                violations.append(f"[high_fan_out] {mod} imports {len(internal_deps)} internal modules (cap={max_fan_out})")

    for rule in forbidden_edges or []:
        src_pat, dst_pat = str(rule.get("from", "")), str(rule.get("to", ""))
        if not src_pat or not dst_pat:
            continue
        for mod, deps in sorted(graph.items()):
            if not fnmatch.fnmatch(mod, src_pat):
                continue
            for dep in sorted(deps):
                if fnmatch.fnmatch(dep, dst_pat):
                    violations.append(f"[forbidden_edge] {mod} -> {dep} (rule {src_pat} -x-> {dst_pat})")

    dt = round(time.perf_counter() - t0, 3)
    return AuditGateResult(
        gate="arch_guard:python_ast",
        passed=len(violations) == 0,
        errors=len(violations),
        duration_s=dt,
        summary=f"modules={len(graph)}, cycles={len(cycles)}, violations={len(violations)}",
        details=violations[:15],
    )


def run_arch_guard_gate(
    project_root: Path,
    *,
    engine: str = "auto",
    targets: list[str] | None = None,
    python_roots: list[str] | None = None,
    cwd: str = ".",
    config_file: str | None = None,
    check_circular: bool = True,
    max_cycles: int = 0,
    max_fan_out: int | None = None,
    ignore_fan_out: list[str] | None = None,
    forbidden_edges: list[dict[str, str]] | None = None,
    strict: bool = False,
    timeout_s: float = 60.0,
) -> Any:
    """Run architecture boundary & circular-dependency guard via tach, import-linter, depcruise, or stdlib AST."""
    from .audit_gates import AuditGateResult, _find_node_tool_cmd

    t0 = time.perf_counter()
    root = Path(project_root).resolve()
    work_dir = (root / cwd).resolve()
    eng = engine.strip().lower()

    if eng == "auto":
        if (work_dir / "tach.toml").is_file() and _find_python_cli("tach", "tach", "TACH_BIN"):
            eng = "tach"
        elif (work_dir / ".importlinter").is_file() and _find_python_cli("lint-imports", "importlinter", "IMPORT_LINTER_BIN"):
            eng = "import_linter"
        elif any((work_dir / f).is_file() for f in (".dependency-cruiser.js", ".dependency-cruiser.cjs", ".dependency-cruiser.json")) and _find_node_tool_cmd(root, work_dir, "depcruise"):
            eng = "depcruise"
        else:
            eng = "python_ast"

    if eng == "tach":
        cmd_base = _find_python_cli("tach", "tach", "TACH_BIN")
        if cmd_base is None:
            return AuditGateResult("arch_guard:tach", passed=not strict, errors=1 if strict else 0, skipped=not strict, skip_reason="" if strict else "tach not installed")
        return _run_external_tool("arch_guard:tach", [*cmd_base, "check"], work_dir, timeout_s, t0)

    if eng == "import_linter":
        cmd_base = _find_python_cli("lint-imports", "importlinter", "IMPORT_LINTER_BIN")
        if cmd_base is None:
            return AuditGateResult("arch_guard:import_linter", passed=not strict, errors=1 if strict else 0, skipped=not strict, skip_reason="" if strict else "import-linter not installed")
        cmd = [*cmd_base, "--config", str(work_dir / config_file)] if config_file else list(cmd_base)
        return _run_external_tool("arch_guard:import_linter", cmd, work_dir, timeout_s, t0)

    if eng == "depcruise":
        cmd_base = _find_node_tool_cmd(root, work_dir, "depcruise")
        if cmd_base is None:
            return AuditGateResult("arch_guard:depcruise", passed=not strict, errors=1 if strict else 0, skipped=not strict, skip_reason="" if strict else "dependency-cruiser not installed")
        cmd = [*cmd_base, "--output-type", "err"]
        if config_file:
            cmd.extend(["--config", str(work_dir / config_file)])
        cmd.extend(targets or ["src"])
        return _run_external_tool("arch_guard:depcruise", cmd, work_dir, timeout_s, t0)

    return _run_python_ast_arch(
        root,
        targets=targets,
        python_roots=python_roots,
        check_circular=check_circular,
        max_cycles=max_cycles,
        max_fan_out=max_fan_out,
        ignore_fan_out=ignore_fan_out,
        forbidden_edges=forbidden_edges,
        t0=t0,
    )
