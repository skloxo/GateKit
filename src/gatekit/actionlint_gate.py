"""GateKit builtin adapter for rhysd/actionlint (GitHub Actions workflow linter)."""
from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Any


def _discover_workflows(root: Path, targets: list[str] | None) -> list[Path]:
    if targets:
        out: list[Path] = []
        for t in targets:
            p = root / t
            if p.is_file():
                out.append(p)
            elif p.is_dir():
                out.extend(sorted(p.glob("*.yml")))
                out.extend(sorted(p.glob("*.yaml")))
        return out
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return []
    return sorted([*wf_dir.glob("*.yml"), *wf_dir.glob("*.yaml")])


def _parse_findings(raw: str) -> list[str]:
    text = (raw or "").strip()
    if not text.startswith("["):
        return []
    try:
        items = json.loads(text)
    except json.JSONDecodeError:
        return []
    findings: list[str] = []
    for it in items:
        if not isinstance(it, dict):
            continue
        kind = str(it.get("kind") or "actionlint")
        fname = Path(str(it.get("filepath") or "")).name
        ln = int(it.get("line", 0) or 0)
        msg = str(it.get("message") or "").strip().splitlines()[0] if it.get("message") else ""
        findings.append(f"[{kind}] {fname}:{ln} -> {msg}")
    return findings


def run_actionlint_gate(
    project_root: Path,
    *,
    targets: list[str] | None = None,
    ignore: list[str] | None = None,
    strict: bool = False,
    timeout_s: float = 30.0,
) -> Any:
    """Run actionlint against .github/workflows/*.yml and return AuditGateResult."""
    from .audit_gates import AuditGateResult, find_tool_binary

    binary = find_tool_binary("actionlint", "actionlint", "ACTIONLINT_BIN")
    if binary is None:
        return AuditGateResult(
            gate="actionlint", passed=not strict, errors=1 if strict else 0,
            skipped=not strict, skip_reason="" if strict else "actionlint binary not installed",
            summary="missing actionlint binary" if strict else "",
        )

    root = Path(project_root).resolve()
    files = _discover_workflows(root, targets)
    if not files:
        return AuditGateResult(
            gate="actionlint", passed=not strict, errors=1 if strict else 0,
            skipped=not strict, skip_reason="" if strict else "no workflow files found",
            summary="no workflow files found" if strict else "",
        )

    cmd = [str(binary), "-format", "{{json .}}"]
    for pat in ignore or []:
        cmd.extend(["-ignore", str(pat)])
    cmd.extend(str(f) for f in files)

    t0 = time.perf_counter()
    res = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s)
    dt = round(time.perf_counter() - t0, 3)

    findings = _parse_findings(res.stdout)
    if res.returncode not in (0, 1) and not findings:
        err = (res.stderr or res.stdout or f"exit={res.returncode}").strip()
        return AuditGateResult("actionlint", False, errors=1, duration_s=dt, summary=f"actionlint error (exit={res.returncode})", details=[err[:240]])

    ok = res.returncode == 0 and len(findings) == 0
    return AuditGateResult(
        gate="actionlint", passed=ok, errors=0 if ok else max(1, len(findings)),
        duration_s=dt, summary=f"clean ({len(files)} workflow(s))" if ok else f"issues={max(1, len(findings))}",
        details=findings[:15],
    )
