"""Generic Deptry Python dependency hygiene gate (DEP001-DEP004)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


def _find_deptry_cmd() -> list[str] | None:
    from .audit_gates import find_tool_binary

    dbin = find_tool_binary("deptry", "deptry", "DEPTRY_BIN")
    if dbin:
        return [str(dbin)]
    if importlib.util.find_spec("deptry") is not None:
        return [sys.executable, "-m", "deptry"]
    return None


def run_deptry_gate(
    project_root: Path,
    *,
    targets: list[str] | None = None,
    ignore: list[str] | None = None,
    requirements_files: list[str] | None = None,
    strict: bool = False,
) -> Any:
    """Run Deptry dependency hygiene audit and return AuditGateResult."""
    from .audit_gates import AuditGateResult

    t0 = time.perf_counter()
    cmd_base = _find_deptry_cmd()
    if cmd_base is None:
        return AuditGateResult(
            gate="deptry",
            passed=not strict,
            errors=1 if strict else 0,
            skipped=not strict,
            skip_reason="" if strict else "deptry not installed",
            summary="missing deptry binary" if strict else "",
        )

    root = Path(project_root).resolve()
    has_manifest = (root / "pyproject.toml").is_file() or any(root.glob("requirements*.txt"))
    if not has_manifest and not requirements_files:
        return AuditGateResult(
            gate="deptry",
            passed=not strict,
            errors=1 if strict else 0,
            skipped=not strict,
            skip_reason="" if strict else "no Python dependency manifest",
            summary="no Python dependency manifest" if strict else "",
        )

    scan_targets = [str(root / t) for t in targets if (root / t).exists()] if targets else [str(root)]
    with tempfile.NamedTemporaryFile(prefix="gk_deptry_", suffix=".json", delete=False) as tf:
        out_json = Path(tf.name)

    try:
        cmd = [*cmd_base, "--json-output", str(out_json)]
        if ignore:
            cmd.extend(["--ignore", ",".join(ignore)])
        if requirements_files:
            cmd.extend(["--requirements-files", ",".join(requirements_files)])
        cmd.extend(scan_targets)

        res = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        dt = round(time.perf_counter() - t0, 3)

        items: list[dict[str, Any]] = []
        if out_json.is_file():
            raw = out_json.read_text(encoding="utf-8", errors="replace").strip()
            if raw.startswith("["):
                items = json.loads(raw)
    finally:
        out_json.unlink(missing_ok=True)

    if res.returncode not in (0, 1) and not items:
        err = (res.stderr or res.stdout or f"exit={res.returncode}").strip()
        return AuditGateResult("deptry", False, errors=1, duration_s=dt, summary=f"deptry error (exit={res.returncode})", details=[err[:240]])

    details: list[str] = []
    for it in items[:15]:
        err_obj = it.get("error") or {}
        code = err_obj.get("code") or "DEP"
        msg = str(err_obj.get("message") or "").strip()
        mod = str(it.get("module") or "").strip()
        loc = it.get("location") or {}
        fname = Path(str(loc.get("file") or "")).name if loc.get("file") else ""
        ln = loc.get("line", "")
        where = f" ({fname}:{ln})" if fname else ""
        details.append(f"[{code}] {mod}{where} -> {msg}")

    ok = res.returncode == 0 and len(items) == 0
    return AuditGateResult(
        gate="deptry",
        passed=ok,
        errors=0 if ok else max(1, len(items)),
        duration_s=dt,
        summary="clean" if ok else f"issues={max(1, len(items))}",
        details=details,
    )
