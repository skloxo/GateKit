"""Optional OpenAPI contract fuzzing gate powered by Schemathesis."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


def _find_schemathesis_cmd() -> list[str] | None:
    from .audit_gates import find_tool_binary

    sbin = find_tool_binary("schemathesis", "schemathesis", "SCHEMATHESIS_BIN")
    if sbin:
        return [str(sbin)]
    if importlib.util.find_spec("schemathesis") is not None:
        return [sys.executable, "-m", "schemathesis"]
    return None


def run_schemathesis_gate(
    project_root: Path,
    *,
    schema: str,
    app: str | None = None,
    checks: str = "all",
    max_examples: int = 20,
    base_url: str | None = None,
    cwd: str = ".",
    strict: bool = False,
    timeout_s: float = 120.0,
) -> Any:
    """Run Schemathesis OpenAPI contract fuzzing and return AuditGateResult."""
    from .audit_gates import AuditGateResult

    t0 = time.perf_counter()
    cmd_base = _find_schemathesis_cmd()
    if cmd_base is None:
        return AuditGateResult(
            gate="schemathesis",
            passed=not strict,
            errors=1 if strict else 0,
            skipped=not strict,
            skip_reason="" if strict else "schemathesis not installed",
            summary="missing schemathesis binary" if strict else "",
        )

    work_dir = (Path(project_root).resolve() / cwd).resolve()
    cmd = [
        *cmd_base,
        "run",
        schema,
        "--checks",
        checks,
        "--hypothesis-max-examples",
        str(int(max_examples)),
    ]
    if app:
        cmd.extend(["--app", app])
    if base_url:
        cmd.extend(["--base-url", base_url])

    env = dict(os.environ)
    with tempfile.TemporaryDirectory(prefix="gk_st_hyp_") as hyp_dir:
        env.setdefault("HYPOTHESIS_DATABASE_DIRECTORY", hyp_dir)
        res = subprocess.run(
            cmd,
            cwd=str(work_dir),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
        )

    dt = round(time.perf_counter() - t0, 3)
    ok = res.returncode == 0
    lines = [ln.strip() for ln in ((res.stdout or "") + "\n" + (res.stderr or "")).splitlines() if ln.strip()]
    return AuditGateResult(
        gate="schemathesis",
        passed=ok,
        errors=0 if ok else 1,
        duration_s=dt,
        summary="contract clean" if ok else f"fuzz failed (exit={res.returncode})",
        details=[] if ok else lines[-10:],
    )
