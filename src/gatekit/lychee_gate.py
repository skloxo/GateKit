"""GateKit builtin adapter for lychee-rs/lychee (offline local link checker)."""
from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Any


def _parse_lychee_errors(raw: str) -> list[str]:
    text = (raw or "").strip()
    if not text.startswith("{"):
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    error_map = data.get("error_map")
    if not isinstance(error_map, dict):
        return []
    findings: list[str] = []
    for src, errs in error_map.items():
        if not isinstance(errs, list):
            continue
        fname = Path(str(src)).name
        for err in errs:
            if not isinstance(err, dict):
                continue
            url = str(err.get("url") or "")
            status = err.get("status")
            reason = str(status.get("text") if isinstance(status, dict) else status or "broken")
            findings.append(f"{fname} -> {url} ({reason})")
    return findings


def run_lychee_gate(
    project_root: Path,
    *,
    targets: list[str] | None = None,
    exclude: list[str] | None = None,
    offline: bool = True,
    strict: bool = False,
    timeout_s: float = 60.0,
) -> Any:
    """Run lychee (default: --offline) against Markdown/HTML docs and return AuditGateResult."""
    from .audit_gates import AuditGateResult, find_tool_binary

    binary = find_tool_binary("lychee", "lychee", "LYCHEE_BIN")
    if binary is None:
        return AuditGateResult(
            gate="lychee", passed=not strict, errors=1 if strict else 0,
            skipped=not strict, skip_reason="" if strict else "lychee binary not installed",
            summary="missing lychee binary" if strict else "",
        )

    root = Path(project_root).resolve()
    scan_paths = [root / t for t in targets if (root / t).exists()] if targets else [
        root / p for p in ("README.md", "docs") if (root / p).exists()
    ]
    if not scan_paths:
        return AuditGateResult(
            gate="lychee", passed=not strict, errors=1 if strict else 0,
            skipped=not strict, skip_reason="" if strict else "no doc targets found",
            summary="no doc targets found" if strict else "",
        )

    cmd = [str(binary), "--format", "json", "--no-progress"]
    if offline:
        cmd.append("--offline")
    for pat in exclude or []:
        cmd.extend(["--exclude", str(pat)])
    cmd.extend(str(p) for p in scan_paths)

    t0 = time.perf_counter()
    res = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s)
    dt = round(time.perf_counter() - t0, 3)

    findings = _parse_lychee_errors(res.stdout)
    if res.returncode not in (0, 2) and not findings:
        err = (res.stderr or res.stdout or f"exit={res.returncode}").strip()
        return AuditGateResult("lychee", False, errors=1, duration_s=dt, summary=f"lychee error (exit={res.returncode})", details=[err[:240]])

    ok = res.returncode == 0 and len(findings) == 0
    return AuditGateResult(
        gate="lychee", passed=ok, errors=0 if ok else max(1, len(findings)),
        duration_s=dt, summary="clean (0 broken links)" if ok else f"broken_links={max(1, len(findings))}",
        details=findings[:15],
    )
