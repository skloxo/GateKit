"""Unit tests for orphan_script_guard and orphan_table_guard builtin gates."""

from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path

import pytest

from gatekit.builtin_gates import resolve_builtin_gate
from gatekit.manifest import ManifestError, validate_manifest
from gatekit.orphan_guard_gate import run_orphan_script_gate, run_orphan_table_gate
from gatekit.scheduler import GateRunContext


def test_manifest_validates_orphan_guards():
    m = validate_manifest({
        "schema_version": 1,
        "project": {"name": "demo"},
        "domains": {"backend": ["backend/**"]},
        "gates": [
            {"id": "orphan-scripts", "builtin": "orphan_script_guard", "config": {"scan_dirs": ["scripts"]}},
            {"id": "orphan-tables", "builtin": "orphan_table_guard", "config": {"db_path": "app.db"}},
        ],
    })
    assert [g["builtin"] for g in m["gates"]] == ["orphan_script_guard", "orphan_table_guard"]

    with pytest.raises(ManifestError, match="db_path"):
        validate_manifest({
            "schema_version": 1,
            "project": {"name": "demo"},
            "domains": {"backend": ["backend/**"]},
            "gates": [{"id": "orphan-tables", "builtin": "orphan_table_guard", "config": {}}],
        })


def test_orphan_script_guard_detects_orphan_duplicate_stale_and_avoids_stem_false_positive(tmp_path: Path):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "backend" / "scripts").mkdir(parents=True)
    (tmp_path / "tests").mkdir()

    # 1. Referenced by filename in gate_manifest.json -> OK
    (tmp_path / "scripts" / "active_cli.ps1").write_text("Write-Host ok\n", encoding="utf-8")
    (tmp_path / "gate_manifest.json").write_text('{"cmd": ["pwsh", "scripts/active_cli.ps1"]}\n', encoding="utf-8")

    # 2. Referenced ONLY by Python module stem (no .py) -> MUST NOT false-positive!
    (tmp_path / "scripts" / "gate_report_builder.py").write_text("def build(): return 1\n", encoding="utf-8")
    (tmp_path / "tests" / "test_report.py").write_text("from gate_report_builder import build\n", encoding="utf-8")

    # 3. Zero-reference orphan script -> MUST flag [orphan_script]
    (tmp_path / "scripts" / "abandoned_tool.py").write_text("print('unused')\n", encoding="utf-8")

    # 4. Cross-directory duplicate script + stale one-off (>14d) -> MUST flag both
    old_ts = time.time() - 30 * 86400
    dup1 = tmp_path / "scripts" / "migrate_v0190_demo.py"
    dup2 = tmp_path / "backend" / "scripts" / "migrate_v0190_demo.py"
    for p in (dup1, dup2):
        p.write_text("print('migrate')\n", encoding="utf-8")
        os.utime(p, (old_ts, old_ts))

    # 5. Allowlisted script -> skipped
    (tmp_path / "scripts" / "manual_ops.sh").write_text("echo hi\n", encoding="utf-8")

    res = run_orphan_script_gate(
        tmp_path,
        scan_dirs=["scripts", "backend/scripts"],
        allowlist=["manual_ops.sh"],
        one_off_patterns=["migrate_v*"],
        one_off_max_age_days=14,
    )
    assert res.passed is False
    joined = "\n".join(res.details)
    assert "active_cli.ps1" not in joined
    assert "gate_report_builder.py" not in joined
    assert "manual_ops.sh" not in joined
    assert "[orphan_script] scripts/abandoned_tool.py" in joined
    assert "[duplicate_script] migrate_v0190_demo.py" in joined
    assert "[stale_one_off] scripts/migrate_v0190_demo.py" in joined

    # Ratchet ceiling allows existing debt without failing
    res_ratchet = run_orphan_script_gate(
        tmp_path,
        scan_dirs=["scripts", "backend/scripts"],
        allowlist=["manual_ops.sh"],
        max_count=res.errors + 1,
    )
    assert res_ratchet.passed is True
    assert "tighten" in res_ratchet.summary


def test_orphan_table_guard_detects_empty_unreferenced_table(tmp_path: Path):
    (tmp_path / "backend" / "app").mkdir(parents=True)
    (tmp_path / "backend" / "app" / "models.py").write_text(
        'class Reserved:\n    __tablename__ = "reserved_empty"\n',
        encoding="utf-8",
    )
    db_file = tmp_path / "demo.db"
    conn = sqlite3.connect(str(db_file))
    try:
        conn.execute("CREATE TABLE alembic_version (version_num TEXT)")
        conn.execute("CREATE TABLE active_users (id INTEGER PRIMARY KEY)")
        conn.execute("INSERT INTO active_users VALUES (1)")
        conn.execute("CREATE TABLE reserved_empty (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE allowlisted_future (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE legacy_unused_table (id INTEGER PRIMARY KEY)")
        conn.commit()
    finally:
        conn.close()

    res = run_orphan_table_gate(
        tmp_path,
        db_path="demo.db",
        code_dirs=["backend/app"],
        allowlist=["allowlisted_future"],
    )
    assert res.passed is False
    assert res.errors == 1
    assert res.details == ["[orphan_table] legacy_unused_table (0 rows, 0 code refs)"]

    # Builtin dispatch smoke check + missing db skip
    runner = resolve_builtin_gate("orphan_table_guard", {"db_path": "missing.db"}, strict=False)
    ctx = GateRunContext(repo_root=tmp_path, gate_id="t", cwd=tmp_path, tmp_root=tmp_path)
    assert runner(ctx).skipped is True
