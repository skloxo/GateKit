"""JSCPD copy-paste duplication ratchet gate."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path
from typing import Any


def run_jscpd_gate(
    project_root: Path,
    *,
    config_file: str | None = None,
    strict: bool = False,
) -> Any:
    """Run jscpd duplication check and return AuditGateResult."""
    from .audit_gates import AuditGateResult, _find_node_tool_cmd

    project_root = Path(project_root).resolve()
    explicit_cfg = config_file is not None
    cfg_rel = config_file or ".jscpd.json"
    cfg = project_root / cfg_rel
    if not cfg.is_file():
        if explicit_cfg or strict:
            return AuditGateResult("jscpd", False, errors=1, summary=f"missing config: {cfg_rel}")
        return AuditGateResult("jscpd", True, skipped=True, skip_reason=f"no {cfg_rel}")
    tool_cmd = _find_node_tool_cmd(project_root, project_root, "jscpd")
    if not tool_cmd:
        if strict:
            return AuditGateResult("jscpd", False, errors=1, summary="jscpd/npx not found")
        return AuditGateResult("jscpd", True, skipped=True, skip_reason="jscpd/npx not found")

    t0 = time.perf_counter()
    res = subprocess.run(
        [*tool_cmd, "--config", str(cfg), "--silent"],
        cwd=str(project_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    dt = round(time.perf_counter() - t0, 3)
    ok = res.returncode == 0
    line = next(
        (ln.strip() for ln in (res.stdout + "\n" + res.stderr).splitlines() if "Duplications" in ln or "threshold" in ln.lower()),
        f"exit={res.returncode}",
    )
    return AuditGateResult(
        gate="jscpd",
        passed=ok,
        errors=0 if ok else 1,
        duration_s=dt,
        summary=line,
        details=[] if ok else [line],
    )
