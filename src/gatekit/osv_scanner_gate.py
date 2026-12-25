"""GateKit builtin adapter for google/osv-scanner (supply-chain CVE scanning)."""
from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Any

DEFAULT_LOCKFILES = (
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "uv.lock",
    "poetry.lock",
    "requirements.txt",
    "go.sum",
    "Cargo.lock",
)


def _discover_lockfiles(root: Path, configured: list[str] | None) -> list[Path]:
    if configured:
        return [root / p for p in configured if (root / p).is_file()]
    found: list[Path] = []
    for rel_dir in (".", "frontend", "backend", "web"):
        base = root / rel_dir
        if not base.is_dir():
            continue
        for name in DEFAULT_LOCKFILES:
            cand = base / name
            if cand.is_file():
                found.append(cand)
    return found


def _parse_vulns(raw: str) -> list[str]:
    text = (raw or "").strip()
    if not text.startswith("{"):
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    findings: list[str] = []
    for result in data.get("results") or []:
        if not isinstance(result, dict):
            continue
        src_path = Path(str((result.get("source") or {}).get("path") or "")).name
        for pkg in result.get("packages") or []:
            if not isinstance(pkg, dict):
                continue
            pinfo = pkg.get("package") or {}
            pname = str(pinfo.get("name") or "unknown")
            pver = str(pinfo.get("version") or "")
            for vuln in pkg.get("vulnerabilities") or []:
                if not isinstance(vuln, dict):
                    continue
                vid = str(vuln.get("id") or "VULN")
                summary = str(vuln.get("summary") or "").strip().splitlines()[0] if vuln.get("summary") else ""
                findings.append(f"[{vid}] {pname}@{pver} ({src_path}) -> {summary[:100]}")
    return findings


def run_osv_scanner_gate(
    project_root: Path,
    *,
    lockfiles: list[str] | None = None,
    offline: bool = False,
    config_file: str | None = None,
    strict: bool = False,
    timeout_s: float = 120.0,
) -> Any:
    """Run osv-scanner against discovered lockfiles and return AuditGateResult."""
    from .audit_gates import AuditGateResult, find_tool_binary

    binary = find_tool_binary("osv-scanner", "osv-scanner", "OSV_SCANNER_BIN")
    if binary is None:
        return AuditGateResult(
            gate="osv_scanner", passed=not strict, errors=1 if strict else 0,
            skipped=not strict, skip_reason="" if strict else "osv-scanner binary not installed",
            summary="missing osv-scanner binary" if strict else "",
        )

    root = Path(project_root).resolve()
    targets = _discover_lockfiles(root, lockfiles)
    if not targets:
        return AuditGateResult(
            gate="osv_scanner", passed=not strict, errors=1 if strict else 0,
            skipped=not strict, skip_reason="" if strict else "no lockfiles found",
            summary="no lockfiles found" if strict else "",
        )

    cmd = [str(binary), "scan", "source", "--format", "json"]
    if offline:
        cmd.append("--offline")
    if config_file:
        cmd.extend(["--config", str(root / config_file)])
    for lf in targets:
        cmd.extend(["-L", str(lf)])

    t0 = time.perf_counter()
    res = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s)
    dt = round(time.perf_counter() - t0, 3)

    findings = _parse_vulns(res.stdout)
    if res.returncode not in (0, 1) and not findings:
        err = (res.stderr or res.stdout or f"exit={res.returncode}").strip()
        return AuditGateResult("osv_scanner", False, errors=1, duration_s=dt, summary=f"osv-scanner error (exit={res.returncode})", details=[err[:240]])

    ok = res.returncode == 0 and len(findings) == 0
    return AuditGateResult(
        gate="osv_scanner", passed=ok, errors=0 if ok else max(1, len(findings)),
        duration_s=dt, summary=f"clean ({len(targets)} lockfile(s))" if ok else f"vulnerabilities={max(1, len(findings))}",
        details=findings[:15],
    )
