"""Knip unused files/exports/dependencies audit gate adapter."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


def _find_node_tool_cmd(project_root: Path, work_dir: Path, bin_name: str) -> list[str] | None:
    """Prefer local node_modules/.bin/<tool> or global binary before falling back to npx --yes."""
    exe = f"{bin_name}.cmd" if sys.platform == "win32" else bin_name
    for base in (work_dir, project_root, project_root / "frontend"):
        local_bin = base / "node_modules" / ".bin" / exe
        if local_bin.is_file():
            return [str(local_bin)]
    global_bin = shutil.which(exe) or shutil.which(bin_name)
    if global_bin:
        return [global_bin]
    npx = shutil.which("npx.cmd" if sys.platform == "win32" else "npx")
    if npx:
        return [npx, "--yes", bin_name]
    return None


def run_knip_gate(
    project_root: Path,
    *,
    cwd: str | None = None,
    config_file: str | None = None,
    args: list[str] | None = None,
    strict: bool = False,
) -> Any:
    from .audit_gates import AuditGateResult

    project_root = Path(project_root).resolve()
    explicit_cfg = config_file is not None
    if cwd is not None or config_file is not None:
        work_dir = (project_root / (cwd or ".")).resolve()
        cfg_rel = config_file or "knip.json"
        cfg = work_dir / cfg_rel
        if not cfg.is_file():
            if explicit_cfg or strict:
                return AuditGateResult("knip", False, errors=1, summary=f"missing knip config: {cfg_rel}")
            return AuditGateResult("knip", True, skipped=True, skip_reason=f"no {cfg_rel}")
    else:
        candidates = [(project_root, project_root / "knip.json"), (project_root / "frontend", project_root / "frontend" / "knip.json")]
        hit = next(((wd, cf) for wd, cf in candidates if cf.is_file()), None)
        if hit is None:
            if strict:
                return AuditGateResult("knip", False, errors=1, summary="no knip.json found")
            return AuditGateResult("knip", True, skipped=True, skip_reason="no knip.json")
        work_dir, cfg = hit[0].resolve(), hit[1].resolve()

    tool_cmd = _find_node_tool_cmd(project_root, work_dir, "knip")
    if not tool_cmd:
        if strict:
            return AuditGateResult("knip", False, errors=1, summary="knip/npx not found")
        return AuditGateResult("knip", True, skipped=True, skip_reason="knip/npx not found")

    cmd = [*tool_cmd, "--reporter", "json", "--config", str(cfg), *(args or [])]
    t0 = time.perf_counter()
    res = subprocess.run(
        cmd,
        cwd=str(work_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    dt = round(time.perf_counter() - t0, 3)
    details: list[str] = []
    unused_count = 0
    counts: dict[str, int] = {"files": 0, "exports": 0, "dependencies": 0, "types": 0, "duplicates": 0}
    raw_out = res.stdout.strip()
    if raw_out.startswith("{"):
        try:
            payload = json.loads(raw_out)
            unused_files = payload.get("files") or []
            issues = payload.get("issues") or []
            counts["files"] = len(unused_files)
            for f in unused_files[:10]:
                details.append(f"[unused_file] {f}")
            for iss in issues:
                exp_n = len(iss.get("exports") or []) + len(iss.get("nsExports") or [])
                dep_n = len(iss.get("dependencies") or []) + len(iss.get("devDependencies") or [])
                typ_n = len(iss.get("types") or []) + len(iss.get("nsTypes") or [])
                dup_n = len(iss.get("duplicates") or [])
                counts["exports"] += exp_n
                counts["dependencies"] += dep_n
                counts["types"] += typ_n
                counts["duplicates"] += dup_n
                if len(details) < 15:
                    fpath = iss.get("file", "")
                    kinds = [k for k in ("dependencies", "devDependencies", "exports", "types", "duplicates") if iss.get(k)]
                    details.append(f"[issue] {fpath}: {', '.join(kinds) or 'unused'}")
            folded_total = sum(counts.values())
            unused_count = folded_total if folded_total > 0 else len(unused_files) + len(issues)
        except json.JSONDecodeError:
            pass
    ok = res.returncode == 0
    if not ok and not details:
        err_line = next((ln.strip() for ln in (res.stderr + "\n" + res.stdout).splitlines() if ln.strip()), f"exit={res.returncode}")
        details = [err_line[:240]]
    parts = [f"{k}={v}" for k, v in counts.items() if v > 0]
    summary = "clean" if ok else (", ".join(parts) if parts else f"unused_items={max(1, unused_count)}")
    return AuditGateResult(
        gate="knip",
        passed=ok,
        errors=0 if ok else max(1, unused_count),
        duration_s=dt,
        summary=summary,
        details=details[:15],
    )
