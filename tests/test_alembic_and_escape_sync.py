"""Tests for builtin alembic_dry_run gate and runtime escape-sync CLI."""

from __future__ import annotations

import json
import sqlite3
import subprocess
from pathlib import Path

import pytest

from gatekit.alembic_dry_run_gate import run_alembic_dry_run_gate
from gatekit.builtin_gates import resolve_builtin_gate
from gatekit.cli import main
from gatekit.escape_sync import classify_escape_category
from gatekit.gate_runner import GateRunContext


def test_alembic_dry_run_skips_or_fails_when_ini_missing(tmp_path: Path):
    res_soft = run_alembic_dry_run_gate(tmp_path, strict=False)
    assert res_soft.passed is True and res_soft.skipped is True

    res_strict = run_alembic_dry_run_gate(tmp_path, strict=True)
    assert res_strict.passed is False and res_strict.skipped is False


def test_alembic_dry_run_migrates_temp_copy_and_preserves_source_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    backend = tmp_path / "backend"
    backend.mkdir()
    (backend / "alembic.ini").write_text("[alembic]\n", encoding="utf-8")
    src_db = backend / "prod.db"
    conn = sqlite3.connect(str(src_db))
    try:
        conn.execute("CREATE TABLE legacy (id INTEGER PRIMARY KEY)")
        conn.commit()
    finally:
        conn.close()
    before_bytes = src_db.read_bytes()

    seen_steps: list[list[str]] = []

    def fake_run(cmd, *, env=None, **kwargs):
        seen_steps.append(list(cmd))
        db_url = (env or {}).get("DATABASE_URL", "")
        db_path = Path(db_url.replace("sqlite:///", ""))
        c = sqlite3.connect(str(db_path))
        try:
            c.execute("CREATE TABLE IF NOT EXISTS alembic_version (version_num VARCHAR(32) NOT NULL)")
            c.execute("DELETE FROM alembic_version")
            c.execute("INSERT INTO alembic_version VALUES ('0042_head')")
            c.execute("CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY)")
            c.commit()
        finally:
            c.close()
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    monkeypatch.setattr("gatekit.alembic_dry_run_gate._find_alembic_cmd", lambda: ["alembic"])
    monkeypatch.setattr("gatekit.alembic_dry_run_gate.subprocess.run", fake_run)

    fn = resolve_builtin_gate(
        "alembic_dry_run",
        {
            "cwd": "backend",
            "source_db": "backend/prod.db",
            "check_downgrade": True,
            "required_tables": ["legacy", "orders"],
        },
    )
    ctx = GateRunContext(gate_id="alembic", repo_root=tmp_path, cwd=tmp_path, tmp_root=tmp_path / "tmp")
    res = fn(ctx)
    assert res.passed is True
    assert "[copy]" in res.summary
    assert "head=0042_head" in res.summary
    assert len(seen_steps) == 3  # upgrade -> downgrade -1 -> reupgrade
    assert src_db.read_bytes() == before_bytes


def test_classify_escape_category():
    assert classify_escape_category("sqlite3.OperationalError: no such column: x") == "db_migration"
    assert classify_escape_category("HTTP 422 ValidationError on /api/v1/items") == "api_contract"
    assert classify_escape_category("AttributeError: 'NoneType' object has no attribute 'id'") == "static_type_or_import"
    assert classify_escape_category("HTTP 403 Forbidden permission denied") == "auth_rbac"
    assert classify_escape_category("Unhandled ZeroDivisionError") == "runtime_500"


def test_escape_sync_cli_ingests_and_deduplicates(tmp_path: Path, capsys, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    issues_file = tmp_path / "issues.json"
    issues_file.write_text(
        json.dumps(
            [
                {"id": "101", "title": "OperationalError: no such column foo", "culprit": "app.db"},
                {"id": "102", "title": "AttributeError: missing attr", "culprit": "app.views"},
            ]
        ),
        encoding="utf-8",
    )
    state_file = tmp_path / "seen.json"
    metrics_file = tmp_path / "metrics.jsonl"

    rc1 = main(
        [
            "--no-auto-update",
            "escape-sync",
            "--project",
            "demo-app",
            "--from-file",
            str(issues_file),
            "--state-path",
            str(state_file),
            "--metrics-path",
            str(metrics_file),
            "--json",
        ]
    )
    assert rc1 == 0
    out1 = json.loads(capsys.readouterr().out)
    assert out1["fetched"] == 2
    assert out1["new_recorded"] == 2
    assert out1["skipped_seen"] == 0
    lines = [json.loads(ln) for ln in metrics_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 2
    assert {ln["escaped"] for ln in lines} == {"db_migration", "static_type_or_import"}

    # Second run is 100% idempotent
    rc2 = main(
        [
            "--no-auto-update",
            "escape-sync",
            "--project",
            "demo-app",
            "--from-file",
            str(issues_file),
            "--state-path",
            str(state_file),
            "--metrics-path",
            str(metrics_file),
            "--json",
        ]
    )
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["new_recorded"] == 0
    assert out2["skipped_seen"] == 2


def test_escape_sync_frontend_classification_and_ignore_patterns(tmp_path: Path, capsys, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    assert classify_escape_category("Cannot read properties of undefined (reading 'Tab')") == "static_type_or_import"
    assert classify_escape_category("ReferenceError: widget is not defined") == "static_type_or_import"
    assert classify_escape_category("Failed to fetch dynamically imported module: /assets/app.js") == "frontend_chunk_drift"
    assert classify_escape_category("ChunkLoadError: Loading chunk 42 failed") == "frontend_chunk_drift"

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "gate_manifest.json").write_text(
        json.dumps({"escape_sync": {"ignore_patterns": ["device offline"]}}),
        encoding="utf-8",
    )
    issues_file = tmp_path / "issues.json"
    issues_file.write_text(
        json.dumps([
            {"id": "201", "title": "HTTPException: sensor timeout - device offline"},
            {"id": "202", "title": "External gateway 503 maintenance"},
            {"id": "203", "title": "[Frontend] Cannot read properties of undefined (reading 'View')"},
            {"id": "204", "title": "Failed to fetch dynamically imported module: /assets/a.js"},
        ]),
        encoding="utf-8",
    )
    rc = main([
        "--no-auto-update",
        "escape-sync",
        "--project", "demo-app",
        "--repo", str(repo),
        "--from-file", str(issues_file),
        "--ignore-pattern", "gateway 503",
        "--state-path", str(tmp_path / "seen.json"),
        "--metrics-path", str(tmp_path / "metrics.jsonl"),
        "--dry-run",
        "--json",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["fetched"] == 4
    assert out["skipped_ignored"] == 2
    assert out["new_recorded"] == 2
    assert {it["category"] for it in out["items"]} == {"static_type_or_import", "frontend_chunk_drift"}


def test_escape_sync_does_not_distort_smoothness_in_digest_or_stats(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from gatekit.metrics import compute_stats, load_metrics
    from gatekit.telemetry_digest import compute_digest

    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    issues_file = tmp_path / "issues.json"
    issues_file.write_text(
        json.dumps([{"id": "301", "title": "ModuleNotFoundError: No module named foo"}]),
        encoding="utf-8",
    )
    metrics_file = tmp_path / "metrics.jsonl"
    # Pre-seed a legacy escape-sync row that had smoothness=3
    metrics_file.write_text(
        json.dumps({
            "ts": "2026-12-15T01:00:00+00:00",
            "command": "feedback",
            "project": "demo-app",
            "recall": 2,
            "fp": 0,
            "smoothness": 3,
            "escaped": "runtime_500",
            "note": "[escape-sync:demo-app:300] old error",
        }) + "\n",
        encoding="utf-8",
    )
    rc = main([
        "--no-auto-update",
        "escape-sync",
        "--project", "demo-app",
        "--from-file", str(issues_file),
        "--state-path", str(tmp_path / "seen.json"),
        "--metrics-path", str(metrics_file),
    ])
    assert rc == 0
    rows = load_metrics(metrics_file)
    assert "smoothness" not in rows[-1]
    assert rows[-1]["source"] == "escape_sync"
    digest = compute_digest(rows)
    gk_types = {a["type"] for a in digest["for_gatekit"]}
    assert "escaped_defect" in gk_types
    assert "low_recall" in gk_types
    assert "low_smoothness" not in gk_types
    stats = compute_stats(rows, metrics_path=metrics_file)
    assert stats["overall"]["avg_smoothness"] is None


def test_escape_sync_since_days_filters_stale_issues(tmp_path: Path, capsys, monkeypatch: pytest.MonkeyPatch):
    from datetime import datetime, timedelta, timezone

    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    old_ts = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    fresh_ts = datetime.now(timezone.utc).isoformat()
    issues_file = tmp_path / "issues.json"
    issues_file.write_text(
        json.dumps([
            {"id": "401", "title": "Old ModuleNotFoundError", "lastSeen": old_ts},
            {"id": "402", "title": "Fresh TypeError", "lastSeen": fresh_ts},
        ]),
        encoding="utf-8",
    )
    rc = main([
        "--no-auto-update",
        "escape-sync",
        "--project", "demo-app",
        "--from-file", str(issues_file),
        "--since-days", "7",
        "--state-path", str(tmp_path / "seen.json"),
        "--metrics-path", str(tmp_path / "metrics.jsonl"),
        "--dry-run",
        "--json",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["skipped_stale"] == 1
    assert out["new_recorded"] == 1
    assert out["items"][0]["key"] == "demo-app:402"
