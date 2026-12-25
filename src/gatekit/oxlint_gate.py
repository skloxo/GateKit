"""GateKit builtin adapter for oxc-project/oxlint (ultra-fast JS/TS linter)."""
from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any


def _find_oxlint_cmd() -> list[str] | None:
    from .audit_gates import find_tool_binary

    bin_path = find_tool_binary("oxlint", "oxlint", "OXLINT_BIN")
    if bin_path is not None:
        return [str(bin_path)]
    npx = shutil.which("npx") or shutil.which("npx.cmd")
    if npx:
        return [npx, "--yes", "oxlint"]
    return None


def _parse_diagnostics(raw: str) -> list[dict[str, Any]]:
    text = (raw or "").strip()
    if not text:
        return []
    start_obj, start_arr = text.find("{"), text.find("[")
    if start_obj != -1 and (start_arr == -1 or start_obj < start_arr):
        try:
            obj = json.loads(text[start_obj:])
            if isinstance(obj, dict) and isinstance(obj.get("diagnostics"), list):
                return [d for d in obj["diagnostics"] if isinstance(d, dict)]
        except json.JSONDecodeError:
            return []
    if start_arr != -1:
        try:
            arr = json.loads(text[start_arr:])
            return [d for d in arr if isinstance(d, dict)] if isinstance(arr, list) else []
        except json.JSONDecodeError:
            return []
    return []


def run_oxlint_gate(
    project_root: Path,
    *,
    targets: list[str] | None = None,
    deny: list[str] | None = None,
    allow: list[str] | None = None,
    config_file: str | None = None,
    strict: bool = False,
    timeout_s: float = 60.0,
) -> Any:
    """Run oxlint on TS/JS targets and return AuditGateResult."""
    from .audit_gates import AuditGateResult

    cmd_base = _find_oxlint_cmd()
    if cmd_base is None:
        return AuditGateResult(
            gate="oxlint", passed=not strict, errors=1 if strict else 0,
            skipped=not strict, skip_reason="" if strict else "oxlint not installed",
            summary="missing oxlint binary" if strict else "",
        )

    root = Path(project_root).resolve()
    scan_paths = [root / t for t in targets if (root / t).exists()] if targets else [
        root / d for d in ("frontend/src", "src", "web/src") if (root / d).is_dir()
    ]
    if not scan_paths:
        return AuditGateResult(
            gate="oxlint", passed=not strict, errors=1 if strict else 0,
            skipped=not strict, skip_reason="" if strict else "no JS/TS targets",
            summary="no JS/TS targets" if strict else "",
        )

    cmd = [*cmd_base, "-f", "json"]
    if config_file:
        cmd.extend(["-c", str(root / config_file)])
    for rule in deny or []:
        cmd.extend(["-D", str(rule)])
    for rule in allow or []:
        cmd.extend(["-A", str(rule)])
    cmd.extend(str(p) for p in scan_paths)

    t0 = time.perf_counter()
    res = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s)
    dt = round(time.perf_counter() - t0, 3)

    items = _parse_diagnostics(res.stdout)
    if res.returncode not in (0, 1) and not items:
        err = (res.stderr or res.stdout or f"exit={res.returncode}").strip()
        return AuditGateResult("oxlint", False, errors=1, duration_s=dt, summary=f"oxlint error (exit={res.returncode})", details=[err[:240]])

    details: list[str] = []
    for it in items[:15]:
        code = str(it.get("code") or "oxlint")
        fname = Path(str(it.get("filename") or "")).name
        msg = str(it.get("message") or "").strip().splitlines()[0] if it.get("message") else ""
        details.append(f"[{code}] {fname} -> {msg}")

    ok = res.returncode == 0 and len(items) == 0
    return AuditGateResult(
        gate="oxlint", passed=ok, errors=0 if ok else max(1, len(items)),
        duration_s=dt, summary="clean" if ok else f"issues={max(1, len(items))}", details=details,
    )
