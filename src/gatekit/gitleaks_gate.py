"""GateKit builtin adapter for gitleaks/gitleaks (entropy & git secret leak scanner).

Always runs with `--redact` and never prints raw secret/match values.
"""
from __future__ import annotations

import json
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any


def _format_redacted_findings(report_path: Path) -> list[str]:
    if not report_path.is_file():
        return []
    raw = report_path.read_text(encoding="utf-8", errors="replace").strip()
    if not raw.startswith("["):
        return []
    try:
        items = json.loads(raw)
    except json.JSONDecodeError:
        return []
    details: list[str] = []
    for it in items:
        if not isinstance(it, dict):
            continue
        rid = str(it.get("RuleID") or "secret")
        fname = str(it.get("File") or "unknown")
        ln = int(it.get("StartLine", 0) or 0)
        desc = str(it.get("Description") or "potential secret detected").strip()
        details.append(f"[{rid}] {fname}:{ln} -> {desc} (redacted)")
    return details


def run_gitleaks_gate(
    project_root: Path,
    *,
    mode: str = "dir",
    config_file: str | None = None,
    strict: bool = False,
    timeout_s: float = 90.0,
) -> Any:
    """Run gitleaks (mode: dir | staged | git) with mandatory redaction."""
    from .audit_gates import AuditGateResult, find_tool_binary

    binary = find_tool_binary("gitleaks", "gitleaks", "GITLEAKS_BIN")
    if binary is None:
        return AuditGateResult(
            gate="gitleaks", passed=not strict, errors=1 if strict else 0,
            skipped=not strict, skip_reason="" if strict else "gitleaks binary not installed",
            summary="missing gitleaks binary" if strict else "",
        )

    root = Path(project_root).resolve()
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="gatekit_gitleaks_") as td:
        report_file = Path(td) / "report.json"
        if mode == "staged":
            cmd = [str(binary), "git", "--staged", "--no-banner", "--redact", "--report-format", "json", "--report-path", str(report_file)]
        elif mode == "git":
            cmd = [str(binary), "git", "--no-banner", "--redact", "--report-format", "json", "--report-path", str(report_file)]
        else:
            cmd = [str(binary), "dir", str(root), "--no-banner", "--redact", "--report-format", "json", "--report-path", str(report_file)]
        if config_file:
            cmd.extend(["--config", str(root / config_file)])

        res = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s)
        dt = round(time.perf_counter() - t0, 3)
        details = _format_redacted_findings(report_file)

    if res.returncode not in (0, 1) and not details:
        err = (res.stderr or res.stdout or f"exit={res.returncode}").strip()
        return AuditGateResult("gitleaks", False, errors=1, duration_s=dt, summary=f"gitleaks error (exit={res.returncode})", details=[err[:240]])

    ok = res.returncode == 0 and len(details) == 0
    return AuditGateResult(
        gate="gitleaks", passed=ok, errors=0 if ok else max(1, len(details)),
        duration_s=dt, summary=f"clean (mode={mode})" if ok else f"leaks={max(1, len(details))}",
        details=details[:15],
    )
