"""GateKit 2.0 universal audit gates: SHACL data audit + ast-grep + Knip + jscpd.

Zero business logic: any project provides declarative config files
(`sgconfig.yml`, `knip.json`, `.jscpd.json`, `shapes.ttl`) and gets a uniform
AuditGateResult contract. Missing external binaries gracefully degrade to `skipped`.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class AuditGateResult:
    gate: str
    passed: bool
    skipped: bool = False
    skip_reason: str = ""
    errors: int = 0
    warnings: int = 0
    duration_s: float = 0.0
    summary: str = ""
    details: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def find_tool_binary(tool_dir: str, exe_stem: str, env_var: str) -> Path | None:
    env_val = os.environ.get(env_var, "").strip()
    if env_val and Path(env_val).is_file():
        return Path(env_val)
    exe_name = f"{exe_stem}.exe" if sys.platform == "win32" else exe_stem
    home_bin = Path.home() / ".gemini" / "tools" / tool_dir / exe_name
    if home_bin.is_file():
        return home_bin
    found = shutil.which(exe_name) or shutil.which(exe_stem)
    return Path(found) if found else None


def run_ast_grep_gate(project_root: Path, targets: list[str] | None = None) -> AuditGateResult:
    cfg = project_root / "sgconfig.yml"
    if not cfg.is_file():
        return AuditGateResult("ast_grep", True, skipped=True, skip_reason="no sgconfig.yml")
    sg = find_tool_binary("ast-grep", "ast-grep", "AST_GREP_BIN")
    if sg is None:
        return AuditGateResult("ast_grep", True, skipped=True, skip_reason="ast-grep binary not installed")

    scan_dirs = [str(project_root / t) for t in (targets or ["frontend/src", "backend/app", "src"]) if (project_root / t).exists()]
    if not scan_dirs:
        scan_dirs = [str(project_root)]

    t0 = time.perf_counter()
    res = subprocess.run(
        [str(sg), "scan", "-c", str(cfg), "--json=compact", *scan_dirs],
        cwd=str(project_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    dt = round(time.perf_counter() - t0, 3)
    items = json.loads(res.stdout) if res.stdout.strip().startswith("[") else []
    errs, warns = [], 0
    for it in items:
        sev = str(it.get("severity", "error")).lower()
        if sev == "error":
            f = Path(str(it.get("file", ""))).name
            ln = int(it.get("range", {}).get("start", {}).get("line", 0)) + 1
            errs.append(f"[{it.get('ruleId')}] {f}:{ln} -> {it.get('message')}")
        else:
            warns += 1
    return AuditGateResult(
        gate="ast_grep",
        passed=len(errs) == 0,
        errors=len(errs),
        warnings=warns,
        duration_s=dt,
        summary=f"err={len(errs)}, warn={warns}",
        details=errs[:15],
    )


def run_shacl_gate(data_ttl: Path, shapes_ttl: Path) -> AuditGateResult:
    if not shapes_ttl.is_file() or not data_ttl.is_file():
        return AuditGateResult("shacl", True, skipped=True, skip_reason="missing data.ttl or shapes.ttl")
    oo = find_tool_binary("open-ontologies", "open-ontologies", "OPEN_ONTOLOGIES_BIN")
    if oo is None:
        return AuditGateResult("shacl", True, skipped=True, skip_reason="open-ontologies binary not installed")

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="gk_shacl_") as td:
        batch = f"load {data_ttl.resolve().as_posix()}\nshacl {shapes_ttl.resolve().as_posix()}\n"
        res = subprocess.run(
            [str(oo), "batch", "--no-connect", "--data-dir", td, "--json", "-"],
            input=batch,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
    dt = round(time.perf_counter() - t0, 3)
    lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    if len(lines) < 2:
        return AuditGateResult("shacl", False, errors=1, duration_s=dt, summary="engine error", details=[res.stderr[:300]])
    shacl_obj = json.loads(lines[1]).get("result", {})
    items = shacl_obj.get("violations", []) or []
    viols = [v for v in items if str(v.get("severity", "Violation")).lower() == "violation"]
    warns = [v for v in items if str(v.get("severity", "")).lower() == "warning"]
    details = [f"[{v.get('severity')}] {str(v.get('focus_node','')).split('#')[-1]} -> {v.get('message')}" for v in viols[:15]]
    return AuditGateResult(
        gate="shacl",
        passed=len(viols) == 0,
        errors=len(viols),
        warnings=len(warns),
        duration_s=dt,
        summary=f"violations={len(viols)}, warnings={len(warns)}, focus_nodes={shacl_obj.get('focus_nodes', 0)}",
        details=details,
    )


def run_jscpd_gate(project_root: Path) -> AuditGateResult:
    cfg = project_root / ".jscpd.json"
    if not cfg.is_file():
        return AuditGateResult("jscpd", True, skipped=True, skip_reason="no .jscpd.json")
    npx = shutil.which("npx.cmd" if sys.platform == "win32" else "npx")
    if not npx:
        return AuditGateResult("jscpd", True, skipped=True, skip_reason="npx not found")

    t0 = time.perf_counter()
    res = subprocess.run(
        [npx, "--yes", "jscpd", "--config", str(cfg), "--silent"],
        cwd=str(project_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    dt = round(time.perf_counter() - t0, 3)
    ok = res.returncode == 0
    line = next((ln.strip() for ln in (res.stdout + "\n" + res.stderr).splitlines() if "Duplications" in ln or "threshold" in ln.lower()), f"exit={res.returncode}")
    return AuditGateResult(
        gate="jscpd",
        passed=ok,
        errors=0 if ok else 1,
        duration_s=dt,
        summary=line,
        details=[] if ok else [line],
    )


def run_project_audits(
    project_root: Path,
    *,
    data_ttl: Path | None = None,
    shapes_ttl: Path | None = None,
    include_jscpd: bool = False,
) -> list[AuditGateResult]:
    results = [run_ast_grep_gate(project_root)]
    if data_ttl and shapes_ttl:
        results.append(run_shacl_gate(data_ttl, shapes_ttl))
    if include_jscpd:
        results.append(run_jscpd_gate(project_root))
    return results
