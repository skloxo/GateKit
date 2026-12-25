"""GateKit universal database schema & FK lint gate powered by k1LoW/tbls.

Supports SQLite (via read-only snapshot or build command), PostgreSQL, MySQL, etc.
Missing `tbls` binary gracefully degrades to `skipped` unless `strict=True`.
"""
from __future__ import annotations

import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .audit_gates import AuditGateResult

_DETECTED_RE = re.compile(r"^\d+\s+detected$", re.IGNORECASE)

_DEFAULT_TBLS_CONFIG = """\
lint:
  requireTableComment:
    enabled: false
  requireColumnComment:
    enabled: false
  unrelatedTable:
    enabled: true
    allOrNothing: true
"""


def _snapshot_sqlite(src: Path, dst: Path) -> None:
    """Create an isolated copy of a SQLite DB without locking or modifying the source."""
    uri = f"file:{src.resolve().as_posix()}?mode=ro"
    try:
        src_conn = sqlite3.connect(uri, uri=True, timeout=5.0)
        try:
            dst_conn = sqlite3.connect(str(dst))
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
        finally:
            src_conn.close()
    except sqlite3.Error:
        shutil.copy2(src, dst)


def _resolve_cmd_executable(cmd0: str) -> str:
    if cmd0 in ("python", "python3"):
        return sys.executable
    return shutil.which(cmd0) or cmd0


def _build_temp_db(
    project_root: Path,
    db_cmd: list[str],
    tmp_db: Path,
    timeout_s: float,
) -> tuple[bool, str]:
    cmd = [_resolve_cmd_executable(db_cmd[0])] + [
        arg.replace("{db_path}", str(tmp_db)) for arg in db_cmd[1:]
    ]
    env = os.environ.copy()
    env.setdefault("PYTHONUTF8", "1")
    env.setdefault("PYTHONIOENCODING", "utf-8")
    res = subprocess.run(
        cmd,
        cwd=str(project_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        env=env,
    )
    if res.returncode != 0:
        err = (res.stderr or res.stdout or f"exit={res.returncode}").strip()
        return False, f"db_cmd failed (exit={res.returncode}): {err[:240]}"
    if not tmp_db.is_file():
        return False, f"db_cmd exited 0 but did not create {tmp_db.name}"
    return True, ""


def _parse_lint_findings(stdout: str) -> list[str]:
    findings: list[str] = []
    for raw in (stdout or "").splitlines():
        line = raw.strip()
        if not line or _DETECTED_RE.match(line):
            continue
        findings.append(line)
    return findings


def run_tbls_gate(
    project_root: Path,
    *,
    dsn: str | None = None,
    db_path: str | None = None,
    db_cmd: list[str] | None = None,
    config_file: str | None = None,
    er_output: str | None = None,
    strict: bool = False,
    timeout_s: float = 60.0,
) -> AuditGateResult:
    """Run `tbls lint` against a SQLite snapshot, built schema DB, or DSN."""
    from .audit_gates import AuditGateResult, find_tool_binary

    root = Path(project_root).resolve()
    tbls = find_tool_binary("tbls", "tbls", "TBLS_BIN")
    if tbls is None:
        return AuditGateResult(
            gate="tbls",
            passed=not strict,
            errors=1 if strict else 0,
            skipped=not strict,
            skip_reason="" if strict else "tbls binary not installed",
            summary="tbls binary not installed" if strict else "",
        )

    explicit_cfg = config_file is not None
    cfg_rel = config_file or ".tbls.yml"
    cfg_path = (root / cfg_rel).resolve() if not Path(cfg_rel).is_absolute() else Path(cfg_rel)
    if explicit_cfg and not cfg_path.is_file():
        return AuditGateResult("tbls", False, errors=1, summary=f"missing config: {cfg_rel}")

    if not dsn and not db_path and not db_cmd:
        return AuditGateResult(
            gate="tbls",
            passed=not strict,
            errors=1 if strict else 0,
            skipped=not strict,
            skip_reason="" if strict else "no dsn, db_path, or db_cmd configured",
            summary="tbls requires dsn, db_path, or db_cmd" if strict else "",
        )

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="gatekit_tbls_") as td:
        tmp_dir = Path(td)
        target_dsn: str
        if db_cmd:
            tmp_db = tmp_dir / "schema.db"
            ok_build, err_build = _build_temp_db(root, db_cmd, tmp_db, timeout_s)
            if not ok_build:
                dt = round(time.perf_counter() - t0, 3)
                return AuditGateResult("tbls", False, errors=1, duration_s=dt, summary=err_build)
            target_dsn = f"sqlite://{tmp_db.resolve().as_posix()}"
        elif db_path:
            src_db = (root / db_path).resolve() if not Path(db_path).is_absolute() else Path(db_path)
            if not src_db.is_file():
                dt = round(time.perf_counter() - t0, 3)
                if strict:
                    return AuditGateResult("tbls", False, errors=1, duration_s=dt, summary=f"missing database: {db_path}")
                return AuditGateResult(
                    "tbls", True, skipped=True, skip_reason=f"database not found: {db_path}", duration_s=dt
                )
            snap_db = tmp_dir / src_db.name
            _snapshot_sqlite(src_db, snap_db)
            target_dsn = f"sqlite://{snap_db.resolve().as_posix()}"
        else:
            target_dsn = str(dsn)

        if cfg_path.is_file():
            effective_cfg = cfg_path
        else:
            effective_cfg = tmp_dir / ".tbls.yml"
            effective_cfg.write_text(_DEFAULT_TBLS_CONFIG, encoding="utf-8")

        lint_cmd = [str(tbls), "lint", target_dsn, "-c", str(effective_cfg)]
        res = subprocess.run(
            lint_cmd,
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
        )
        findings = _parse_lint_findings(res.stdout)

        if er_output:
            er_res = subprocess.run(
                [str(tbls), "out", target_dsn, "-c", str(effective_cfg), "-t", "mermaid"],
                cwd=str(root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
            )
            if er_res.returncode == 0 and er_res.stdout.strip():
                out_path = (root / er_output).resolve() if not Path(er_output).is_absolute() else Path(er_output)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(er_res.stdout, encoding="utf-8")

    dt = round(time.perf_counter() - t0, 3)
    ok = res.returncode == 0
    if not ok and not findings:
        err_msg = (res.stderr or res.stdout or f"exit={res.returncode}").strip()
        return AuditGateResult(
            gate="tbls",
            passed=False,
            errors=1,
            duration_s=dt,
            summary=f"tbls lint error (exit={res.returncode})",
            details=[err_msg[:300]],
        )
    return AuditGateResult(
        gate="tbls",
        passed=ok,
        errors=0 if ok else len(findings),
        duration_s=dt,
        summary="schema clean (0 lint violations)" if ok else f"violations={len(findings)}",
        details=findings[:15],
    )
