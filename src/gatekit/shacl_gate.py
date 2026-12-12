"""W3C SHACL data validation gate via open-ontologies."""

from __future__ import annotations

import datetime
import json
import subprocess
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .audit_gates import AuditGateResult


def execute_shacl_gate(
    data_ttl: Path,
    shapes_ttl: Path,
    *,
    oo_bin: Path | None,
    strict: bool = False,
    explicit_shapes: bool = False,
) -> dict:
    """Run open-ontologies SHACL validation and return AuditGateResult kwargs."""
    if not shapes_ttl.is_file():
        if explicit_shapes or strict:
            return {"gate": "shacl", "passed": False, "errors": 1, "summary": f"missing shapes.ttl: {shapes_ttl.name}"}
        return {"gate": "shacl", "passed": True, "skipped": True, "skip_reason": "missing shapes.ttl"}
    if not data_ttl.is_file():
        if strict:
            return {"gate": "shacl", "passed": False, "errors": 1, "summary": f"missing data.ttl: {data_ttl.name}"}
        return {"gate": "shacl", "passed": True, "skipped": True, "skip_reason": "missing data.ttl"}
    if oo_bin is None:
        if strict:
            return {"gate": "shacl", "passed": False, "errors": 1, "summary": "open-ontologies binary not installed"}
        return {"gate": "shacl", "passed": True, "skipped": True, "skip_reason": "open-ontologies binary not installed"}

    data_mtime = datetime.datetime.fromtimestamp(data_ttl.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="gk_shacl_") as td:
        batch = f"load {data_ttl.resolve().as_posix()}\nshacl {shapes_ttl.resolve().as_posix()}\n"
        res = subprocess.run(
            [str(oo_bin), "batch", "--no-connect", "--data-dir", td, "--json", "-"],
            input=batch,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
    dt = round(time.perf_counter() - t0, 3)
    lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    if len(lines) < 2:
        return {"gate": "shacl", "passed": False, "errors": 1, "duration_s": dt, "summary": "engine error", "details": [res.stderr[:300]]}
    shacl_obj = json.loads(lines[1]).get("result", {})
    items = shacl_obj.get("violations", []) or []
    viols = [v for v in items if str(v.get("severity", "Violation")).lower() == "violation"]
    warns = [v for v in items if str(v.get("severity", "")).lower() == "warning"]
    details = [f"[{v.get('severity')}] {str(v.get('focus_node','')).split('#')[-1]} -> {v.get('message')}" for v in viols[:15]]
    return {
        "gate": "shacl",
        "passed": len(viols) == 0,
        "errors": len(viols),
        "warnings": len(warns),
        "duration_s": dt,
        "summary": f"violations={len(viols)}, warnings={len(warns)}, focus_nodes={shacl_obj.get('focus_nodes', 0)} (data_mtime={data_mtime})",
        "details": details,
    }
