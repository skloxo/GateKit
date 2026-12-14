"""Optional mutation-testing gate (mutmut for Python, Stryker for JS/TS)."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


def _find_mutmut_cmd() -> list[str] | None:
    from .audit_gates import find_tool_binary

    mbin = find_tool_binary("mutmut", "mutmut", "MUTMUT_BIN")
    if mbin:
        return [str(mbin)]
    if importlib.util.find_spec("mutmut") is not None:
        return [sys.executable, "-m", "mutmut"]
    return None


def _find_stryker_cmd(project_root: Path) -> list[str] | None:
    from .audit_gates import _find_node_tool_cmd

    cmd = _find_node_tool_cmd(project_root, project_root, "stryker")
    if cmd and len(cmd) == 1:
        return cmd
    npx = shutil.which("npx.cmd" if sys.platform == "win32" else "npx")
    local_cfg = (project_root / "stryker.config.json").is_file() or (project_root / "stryker.config.mjs").is_file()
    if npx and local_cfg:
        return [npx, "--no-install", "stryker"]
    return None


def run_mutation_gate(
    project_root: Path,
    *,
    engine: str = "mutmut",
    paths_to_mutate: list[str] | None = None,
    cwd: str = ".",
    strict: bool = False,
    timeout_s: float = 300.0,
) -> Any:
    """Run opt-in mutation testing (mutmut or stryker) and return AuditGateResult."""
    from .audit_gates import AuditGateResult

    t0 = time.perf_counter()
    root = Path(project_root).resolve()
    work_dir = (root / cwd).resolve()
    eng = engine.strip().lower()

    if eng == "stryker":
        cmd_base = _find_stryker_cmd(work_dir)
        if cmd_base is None:
            return AuditGateResult(
                gate="mutation:stryker",
                passed=not strict,
                errors=1 if strict else 0,
                skipped=not strict,
                skip_reason="" if strict else "stryker not installed",
                summary="missing stryker" if strict else "",
            )
        cmd = [*cmd_base, "run"]
        if paths_to_mutate:
            cmd.extend(["--mutate", ",".join(paths_to_mutate)])
    else:
        cmd_base = _find_mutmut_cmd()
        if cmd_base is None:
            return AuditGateResult(
                gate="mutation:mutmut",
                passed=not strict,
                errors=1 if strict else 0,
                skipped=not strict,
                skip_reason="" if strict else "mutmut not installed",
                summary="missing mutmut" if strict else "",
            )
        cmd = [*cmd_base, "run"]
        if paths_to_mutate:
            cmd.extend(["--paths-to-mutate", ",".join(paths_to_mutate)])

    res = subprocess.run(cmd, cwd=str(work_dir), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s)
    dt = round(time.perf_counter() - t0, 3)
    ok = res.returncode == 0
    lines = [ln.strip() for ln in ((res.stdout or "") + "\n" + (res.stderr or "")).splitlines() if ln.strip()]
    return AuditGateResult(
        gate=f"mutation:{eng}",
        passed=ok,
        errors=0 if ok else 1,
        duration_s=dt,
        summary="mutants killed" if ok else f"survived/failed (exit={res.returncode})",
        details=[] if ok else lines[-10:],
    )
