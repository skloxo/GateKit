"""Unit tests for GateKit universal `tbls` schema & FK lint gate."""
from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from gatekit.audit_gates import find_tool_binary, run_project_audits
from gatekit.builtin_gates import resolve_builtin_gate
from gatekit.gate_runner import GateRunContext
from gatekit.manifest import validate_manifest
from gatekit.tbls_gate import run_tbls_gate

_HAS_TBLS = find_tool_binary("tbls", "tbls", "TBLS_BIN") is not None


def _create_sample_db(db_path: Path, *, with_orphan: bool = True) -> None:
    con = sqlite3.connect(str(db_path))
    try:
        con.execute("CREATE TABLE campuses (code TEXT PRIMARY KEY, name TEXT)")
        con.execute(
            "CREATE TABLE grids (id INTEGER PRIMARY KEY, campus_code TEXT REFERENCES campuses(code))"
        )
        if with_orphan:
            con.execute("CREATE TABLE orphan_tbl (id INTEGER PRIMARY KEY, note TEXT)")
        con.commit()
    finally:
        con.close()


def test_tbls_missing_binary_graceful_skip_and_strict_fail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("gatekit.audit_gates.find_tool_binary", lambda *a, **kw: None)
    r_skip = run_tbls_gate(tmp_path, db_path="app.db", strict=False)
    assert r_skip.passed is True
    assert r_skip.skipped is True
    assert "not installed" in r_skip.skip_reason

    r_strict = run_tbls_gate(tmp_path, db_path="app.db", strict=True)
    assert r_strict.passed is False
    assert r_strict.skipped is False
    assert r_strict.errors == 1


@pytest.mark.skipif(not _HAS_TBLS, reason="tbls binary not installed")
def test_tbls_detects_orphan_table_and_respects_whitelist_and_er_output(tmp_path: Path) -> None:
    db = tmp_path / "sample.db"
    _create_sample_db(db, with_orphan=True)

    # Without whitelist, orphan_tbl must be flagged
    r_fail = run_tbls_gate(tmp_path, db_path="sample.db")
    assert r_fail.passed is False
    assert r_fail.errors >= 1
    assert any("orphan_tbl" in d for d in r_fail.details)

    # With .tbls.yml ignoreTables whitelist, lint passes and Mermaid ER is emitted
    cfg = tmp_path / ".tbls.yml"
    cfg.write_text(
        "lint:\n"
        "  requireTableComment:\n"
        "    enabled: false\n"
        "  requireColumnComment:\n"
        "    enabled: false\n"
        "  unrelatedTable:\n"
        "    enabled: true\n"
        "    allOrNothing: true\n"
        "    exclude:\n"
        "      - orphan_tbl\n",
        encoding="utf-8",
    )
    r_pass = run_tbls_gate(
        tmp_path,
        db_path="sample.db",
        config_file=".tbls.yml",
        er_output="docs/schema_er.mmd",
    )
    assert r_pass.passed is True
    assert r_pass.errors == 0
    er_file = tmp_path / "docs" / "schema_er.mmd"
    assert er_file.is_file()
    er_text = er_file.read_text(encoding="utf-8")
    assert "erDiagram" in er_text
    assert "campuses" in er_text
    assert "grids" in er_text


@pytest.mark.skipif(not _HAS_TBLS, reason="tbls binary not installed")
def test_tbls_db_cmd_and_manifest_declarative_integration(tmp_path: Path) -> None:
    builder = tmp_path / "build_db.py"
    builder.write_text(
        "import sqlite3, sys\n"
        "con = sqlite3.connect(sys.argv[1])\n"
        "con.execute('CREATE TABLE a (id INTEGER PRIMARY KEY)')\n"
        "con.execute('CREATE TABLE b (id INTEGER PRIMARY KEY, a_id INTEGER REFERENCES a(id))')\n"
        "con.commit(); con.close()\n",
        encoding="utf-8",
    )
    manifest = validate_manifest(
        {
            "schema_version": 1,
            "project": {"name": "demo-sql", "stack": "pure_python"},
            "domains": {"backend": ["**/*.py"]},
            "gates": [
                {
                    "id": "schema_fk_lint",
                    "name": "Schema FK Lint",
                    "tier": "static",
                    "domains": ["backend"],
                    "builtin": "tbls",
                    "config": {
                        "db_cmd": ["python", "build_db.py", "{db_path}"],
                    },
                }
            ],
        }
    )

    # 1. Via resolve_builtin_gate (used by gatekit verify)
    gate_cfg = manifest["gates"][0]
    fn = resolve_builtin_gate("tbls", gate_cfg["config"])
    ctx = GateRunContext(gate_id="schema_fk_lint", repo_root=tmp_path, cwd=tmp_path, tmp_root=tmp_path)
    res = fn(ctx)
    assert res.passed is True
    assert res.gate == "tbls"

    # 2. Via run_project_audits (used by gatekit audit)
    audit_results = run_project_audits(tmp_path, manifest=manifest)
    tbls_res = [r for r in audit_results if r.gate == "tbls"]
    assert len(tbls_res) == 1
    assert tbls_res[0].passed is True
