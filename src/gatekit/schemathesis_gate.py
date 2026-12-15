"""Optional OpenAPI contract fuzzing gate powered by Schemathesis."""

from __future__ import annotations

import importlib.util
import os
import re
import site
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
    try:
        user_base = site.getuserbase()
        if user_base:
            sub = "Scripts" if sys.platform == "win32" else "bin"
            exe = "schemathesis.exe" if sys.platform == "win32" else "schemathesis"
            cand = Path(user_base) / sub / exe
            if cand.is_file():
                return [str(cand)]
    except Exception:
        pass
    if importlib.util.find_spec("schemathesis") is not None:
        return [sys.executable, "-c", "from schemathesis.cli import schemathesis; schemathesis()"]
    return None


def _detect_schemathesis_major(cmd_base: list[str], cwd: Path) -> int:
    try:
        res = subprocess.run(
            [*cmd_base, "--version"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        out = (res.stdout or "") + "\n" + (res.stderr or "")
        m = re.search(r"(\d+)\.\d+", out)
        if m:
            return int(m.group(1))
    except Exception:
        pass
    return 3


def run_schemathesis_gate(
    project_root: Path,
    *,
    schema: str,
    app: str | None = None,
    checks: str = "all",
    max_examples: int = 20,
    base_url: str | None = None,
    experimental_openapi_31: bool = True,
    extra_args: list[str] | None = None,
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
    major = _detect_schemathesis_major(cmd_base, work_dir)
    cmd = [*cmd_base, "run", schema, "--checks", checks]
    if major >= 4:
        cmd.extend(["--max-examples", str(int(max_examples))])
        if base_url:
            cmd.extend(["--url", base_url])
    else:
        cmd.extend(["--hypothesis-max-examples", str(int(max_examples))])
        if base_url:
            cmd.extend(["--base-url", base_url])
    if app:
        cmd.extend(["--app", app])
    extras = [str(a) for a in (extra_args or [])]
    if major < 4 and experimental_openapi_31 and not any("openapi-3.1" in a for a in extras):
        cmd.append("--experimental=openapi-3.1")
    cmd.extend(extras)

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
