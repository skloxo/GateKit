"""Generic Alembic SQLite migration dry-run gate on an isolated temp copy (zero external deps)."""

from __future__ import annotations

import importlib.util
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


def _find_alembic_cmd() -> list[str] | None:
    from .audit_gates import find_tool_binary

    abin = find_tool_binary("alembic", "alembic", "ALEMBIC_BIN")
    if abin:
        return [str(abin)]
    if importlib.util.find_spec("alembic") is not None:
        return [sys.executable, "-m", "alembic"]
    return None


def _check_sqlite_invariants(
    db_file: Path,
    *,
    check_foreign_keys: bool,
    required_tables: list[str] | None,
) -> tuple[bool, str, list[str]]:
    if not db_file.is_file():
        return False, "migrated sqlite db not created", [f"missing db: {db_file.name}"]
    issues: list[str] = []
    conn = sqlite3.connect(str(db_file))
    try:
        qc = conn.execute("PRAGMA quick_check;").fetchone()
        if not qc or str(qc[0]).lower() != "ok":
            issues.append(f"PRAGMA quick_check failed: {qc}")
        if check_foreign_keys:
            fk = conn.execute("PRAGMA foreign_key_check;").fetchall()
            if fk:
                issues.append(f"PRAGMA foreign_key_check violations={len(fk)}: {fk[:3]}")
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        for tbl in (required_tables or []):
            if tbl not in tables:
                issues.append(f"missing required table: {tbl}")
        head_ver = "N/A"
        if "alembic_version" in tables:
            row = conn.execute("SELECT version_num FROM alembic_version LIMIT 1").fetchone()
            if row:
                head_ver = str(row[0])
    finally:
        conn.close()
    if issues:
        return False, f"sqlite invariant failures={len(issues)}", issues
    return True, f"head={head_ver}, quick_check=ok, tables={len(tables)}", []


def run_alembic_dry_run_gate(
    project_root: Path,
    *,
    cwd: str = ".",
    alembic_ini: str = "alembic.ini",
    source_db: str | None = None,
    db_env_var: str = "DATABASE_URL",
    pre_upgrade_cmd: list[str] | None = None,
    check_downgrade: bool = False,
    check_foreign_keys: bool = True,
    required_tables: list[str] | None = None,
    timeout_s: float = 120.0,
    strict: bool = False,
) -> Any:
    """Run Alembic upgrade head against an isolated temporary SQLite copy (never touches source DB)."""
    from .audit_gates import AuditGateResult

    t0 = time.perf_counter()
    root = Path(project_root).resolve()
    work_dir = (root / cwd).resolve()
    ini_path = work_dir / alembic_ini
    if not ini_path.is_file():
        return AuditGateResult(
            gate="alembic_dry_run",
            passed=not strict,
            errors=1 if strict else 0,
            skipped=not strict,
            skip_reason="" if strict else f"missing {alembic_ini}",
            summary=f"missing {alembic_ini}" if strict else "",
        )

    cmd_base = _find_alembic_cmd()
    if cmd_base is None:
        return AuditGateResult(
            gate="alembic_dry_run",
            passed=not strict,
            errors=1 if strict else 0,
            skipped=not strict,
            skip_reason="" if strict else "alembic not installed",
            summary="alembic not installed" if strict else "",
        )

    with tempfile.TemporaryDirectory(prefix="gatekit_alembic_") as td:
        tmp_db = Path(td) / "dry_run.db"
        mode = "fresh"
        if source_db:
            src_path = root / source_db
            if src_path.is_file():
                shutil.copy2(src_path, tmp_db)
                mode = "copy"

        env = os.environ.copy()
        env[db_env_var] = f"sqlite:///{tmp_db.as_posix()}"
        env.setdefault("PYTHONUTF8", "1")

        steps: list[tuple[str, list[str]]] = []
        if pre_upgrade_cmd:
            steps.append(("pre_upgrade", list(pre_upgrade_cmd)))
        steps.append(("upgrade", [*cmd_base, "-c", str(ini_path), "upgrade", "head"]))
        if check_downgrade:
            steps.append(("downgrade", [*cmd_base, "-c", str(ini_path), "downgrade", "-1"]))
            steps.append(("reupgrade", [*cmd_base, "-c", str(ini_path), "upgrade", "head"]))

        for label, cmd in steps:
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
            if res.returncode != 0:
                dt = round(time.perf_counter() - t0, 3)
                err = (res.stderr or res.stdout or f"exit={res.returncode}").strip()
                return AuditGateResult(
                    gate="alembic_dry_run",
                    passed=False,
                    errors=1,
                    duration_s=dt,
                    summary=f"{label} failed (exit={res.returncode})",
                    details=[err[-300:]],
                )

        ok, summary, issues = _check_sqlite_invariants(
            tmp_db,
            check_foreign_keys=check_foreign_keys,
            required_tables=required_tables,
        )
        dt = round(time.perf_counter() - t0, 3)
        return AuditGateResult(
            gate="alembic_dry_run",
            passed=ok,
            errors=0 if ok else len(issues),
            duration_s=dt,
            summary=f"[{mode}] {summary}",
            details=issues,
        )
