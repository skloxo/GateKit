"""Tests for gatekit verify --static-only and --only filtering."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from gatekit.cli import main
from gatekit.diff_classifier import filter_gates_by_selection, parse_only_gate_ids


def _make_repo_with_manifest(tmp_path: Path) -> Path:
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
    py = sys.executable
    manifest = {
        "schema_version": 1,
        "project": {
            "name": "demo",
            "stack": "pure_python",
            "version_file": "pyproject.toml",
            "version_field": "project.version",
        },
        "domains": {"backend": ["src/**"]},
        "full_triggers": ["pyproject.toml"],
        "gates": [
            {"id": "s1", "name": "Static 1", "tier": "static", "domains": ["*"], "cmd": [py, "-c", "print('s1')"]},
            {"id": "s2", "name": "Static 2", "tier": "static", "domains": ["*"], "cmd": [py, "-c", "print('s2')"]},
            {"id": "h1", "name": "Heavy 1", "tier": "heavy", "domains": ["*"], "cmd": [py, "-c", "print('h1')"]},
            {
                "id": "opt1",
                "name": "Optional 1",
                "tier": "heavy",
                "domains": ["*"],
                "optional": True,
                "cmd": [py, "-c", "print('opt1')"],
            },
        ],
    }
    (tmp_path / "gate_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return tmp_path


def test_parse_only_gate_ids_preserves_order_and_deduplicates():
    assert parse_only_gate_ids(["s2, s1", "s2", "opt1,"]) == ["s2", "s1", "opt1"]
    assert parse_only_gate_ids(None) == []


def test_filter_gates_by_selection_errors_on_unknown_or_empty_intersection():
    gates = [
        {"id": "s1", "tier": "static"},
        {"id": "h1", "tier": "heavy"},
    ]
    try:
        filter_gates_by_selection(gates, gates, only_ids=["missing"])
        raise AssertionError("expected ValueError")
    except ValueError as exc:
        assert "Unknown gate id(s): missing" in str(exc)

    try:
        filter_gates_by_selection(gates, gates, only_ids=["h1"], static_only=True)
        raise AssertionError("expected ValueError")
    except ValueError as exc:
        assert "No static-tier gates" in str(exc)


def test_verify_static_only_skips_heavy_and_omits_qa_stamp(tmp_path: Path, capsys):
    repo = _make_repo_with_manifest(tmp_path)
    rc = main(["--no-auto-update", "verify", "--repo", str(repo), "--full", "--static-only", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    ids = [r["id"] for r in payload["schedule"]["results"]]
    assert ids == ["s1", "s2"]
    assert payload["qa_stamp"] is None
    assert payload["mode"] == "static_only"
    assert not (repo / ".gatekit_qa_summary.json").exists()


def test_verify_only_runs_explicit_optional_gate_and_omits_qa_stamp(tmp_path: Path, capsys):
    repo = _make_repo_with_manifest(tmp_path)
    rc = main(["--no-auto-update", "verify", "--repo", str(repo), "--only", "opt1,s1", "--only", "s1", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    ids = [r["id"] for r in payload["schedule"]["results"]]
    assert ids == ["opt1", "s1"]
    assert payload["qa_stamp"] is None
    assert payload["mode"] == "only"


def test_verify_only_unknown_id_fails_fast(tmp_path: Path, capsys):
    repo = _make_repo_with_manifest(tmp_path)
    rc = main(["--no-auto-update", "verify", "--repo", str(repo), "--only", "nope"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "Unknown gate id(s): nope" in err


def test_format_failure_log_renders_builtin_details_when_stdio_empty():
    from gatekit.cli import _format_failure_log
    from gatekit.gate_runner import GateResult

    res = GateResult(
        id="ruff",
        name="Ruff",
        tier="static",
        passed=False,
        details={"details": ["[F821] app.py:12:5 -> Undefined name `Tuple`"]},
    )
    lines = _format_failure_log(res)
    assert lines == ["    | [F821] app.py:12:5 -> Undefined name `Tuple`"]


def test_record_schedule_metric_falls_back_to_builtin_details_for_failure_log(tmp_path: Path, monkeypatch):
    from gatekit.gate_runner import GateResult
    from gatekit.scheduler import ScheduleResult
    from gatekit.telemetry_digest import record_schedule_metric, resolve_failures_path

    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    mpath = tmp_path / "metrics.jsonl"
    sched = ScheduleResult(
        all_passed=False,
        results=[
            GateResult(
                id="ruff",
                name="Ruff",
                tier="static",
                passed=False,
                message="issues=1",
                details={"details": ["[F821] mod.py:9:1 -> Undefined name `Foo`"]},
            )
        ],
        total_duration_s=0.05,
    )
    record_schedule_metric(sched, project="demo", mode="full", metrics_path=mpath)
    fail_rows = [json.loads(l) for l in resolve_failures_path(mpath).read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(fail_rows) == 1
    assert "Undefined name `Foo`" in fail_rows[0]["snippet"]
