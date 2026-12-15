"""Optional mutation-testing gate (mutmut 2.x/3.x for Python, Stryker for JS/TS)."""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

_VERSION_MAJOR_RE = re.compile(r"\b(\d+)\.\d+")


def _find_mutmut_cmd() -> list[str] | None:
    from .audit_gates import find_tool_binary

    mbin = find_tool_binary("mutmut", "mutmut", "MUTMUT_BIN")
    if mbin:
        return [str(mbin)]
    if importlib.util.find_spec("mutmut") is not None:
        return [sys.executable, "-m", "mutmut"]
    return None


def _detect_mutmut_major(cmd_base: list[str], cwd: Path) -> int:
    """Detect mutmut major version (2 vs 3+); defaults to 2 if undetermined."""
    try:
        res = subprocess.run(
            [*cmd_base, "--version"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5.0,
        )
        m = _VERSION_MAJOR_RE.search((res.stdout or "") + " " + (res.stderr or ""))
        if m:
            return int(m.group(1))
    except Exception:
        pass
    return 2


def _parse_mutmut3_counts(output: str) -> tuple[int, int, list[str]]:
    """Parse killed/survived mutant counts from mutmut 3.x output."""
    killed = 0
    survived_names: list[str] = []
    for raw in output.splitlines():
        line = raw.strip()
        if line.startswith("🎉 ") or line.endswith(": killed"):
            killed += 1
        elif line.startswith("🙁 "):
            survived_names.append(line[2:].strip())
        elif line.endswith(": survived"):
            survived_names.append(line.rsplit(":", 1)[0].strip())
    return killed, len(survived_names), survived_names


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
    mutant_names: list[str] | None = None,
    max_children: int | None = None,
    min_score: float | None = None,
    cwd: str = ".",
    strict: bool = False,
    timeout_s: float = 300.0,
) -> Any:
    """Run opt-in mutation testing (mutmut 2.x/3.x or stryker) and return AuditGateResult."""
    from .audit_gates import AuditGateResult

    t0 = time.perf_counter()
    root = Path(project_root).resolve()
    work_dir = (root / cwd).resolve()
    eng = engine.strip().lower()
    is_mutmut3 = False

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
        major = _detect_mutmut_major(cmd_base, work_dir)
        is_mutmut3 = major >= 3 or bool(mutant_names)
        cmd = [*cmd_base, "run"]
        if is_mutmut3:
            if max_children and int(max_children) > 0:
                cmd.extend(["--max-children", str(int(max_children))])
            if mutant_names:
                cmd.extend(str(m) for m in mutant_names)
        elif paths_to_mutate:
            cmd.extend(["--paths-to-mutate", ",".join(paths_to_mutate)])

    res = subprocess.run(cmd, cwd=str(work_dir), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s)
    dt = round(time.perf_counter() - t0, 3)
    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    lines = [ln.strip() for ln in combined.splitlines() if ln.strip()]

    if is_mutmut3 and res.returncode == 0:
        killed, survived, survived_names = _parse_mutmut3_counts(combined)
        checked = killed + survived
        threshold = 0.70 if min_score is None else float(min_score)
        if checked > 0:
            score = killed / checked
            ok = score >= threshold
            return AuditGateResult(
                gate="mutation:mutmut",
                passed=ok,
                errors=0 if ok else survived,
                duration_s=dt,
                summary=f"killed={killed}/{checked} ({score * 100:.1f}%, min={threshold * 100:.0f}%)",
                details=[] if ok else [f"[survived] {n}" for n in survived_names[:10]],
            )

    ok = res.returncode == 0
    return AuditGateResult(
        gate=f"mutation:{eng}",
        passed=ok,
        errors=0 if ok else 1,
        duration_s=dt,
        summary="mutants killed" if ok else f"survived/failed (exit={res.returncode})",
        details=[] if ok else lines[-10:],
    )
