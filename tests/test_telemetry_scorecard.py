"""Tests for objective 4-dimension telemetry scorecard and failure ring-log clustering."""

from __future__ import annotations

import json
from pathlib import Path

from gatekit.cli import main as cli_main
from gatekit.manifest import validate_manifest
from gatekit.metrics import load_metrics, record_feedback, record_metric
from gatekit.telemetry_digest import compute_digest, record_failure_event
from gatekit.telemetry_scorecard import (
    cluster_failure_causes,
    compute_objective_scorecard,
    format_scorecard_lines,
    load_failure_events,
)


def test_objective_scorecard_and_failure_clustering(tmp_path: Path, capsys, monkeypatch):
    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    mpath = tmp_path / "metrics_node_win.jsonl"

    # Run 1 fails pytest, Run 2 passes pytest (1 effective catch) + 1 non-cascading skip of tbls
    record_metric(
        command="verify",
        project="proj_a",
        passed=False,
        duration_s=12.0,
        static_duration_s=1.0,
        heavy_duration_s=11.0,
        failed_gates=["pytest"],
        gate_durations={"ruff": 0.2, "pytest": 11.0},
        metrics_path=mpath,
    )
    record_metric(
        command="verify",
        project="proj_a",
        passed=True,
        duration_s=10.0,
        static_duration_s=1.0,
        heavy_duration_s=9.0,
        skipped_gates=["tbls"],
        gate_durations={"ruff": 0.2, "pytest": 9.0},
        metrics_path=mpath,
    )
    # 1 hook block
    record_metric(command="hook", project="proj_a", passed=False, duration_s=0.05, metrics_path=mpath)
    record_feedback(project="proj_a", recall=2, fp=1, smoothness=None, escaped="api_contract", source="escape_sync", metrics_path=mpath)

    for _ in range(3):
        record_failure_event(
            project="proj_a",
            command="verify",
            gate_id="pytest",
            message="exit code 1",
            snippet="AssertionError: expected 200",
            metrics_path=mpath,
        )
    record_failure_event(
        project="proj_a",
        command="verify",
        gate_id="ruff",
        message="issues=1",
        snippet="[F821] app.py:4 -> Undefined name",
        metrics_path=mpath,
    )

    records = load_metrics(mpath)
    failures = load_failure_events(mpath)
    digest = compute_digest(records)
    sc = compute_objective_scorecard(records, digest, failures)

    assert sc["coverage"]["active_projects"] == 1
    assert sc["coverage"]["distinct_gates"] == 2
    assert sc["coverage"]["hook_projects"] == 1
    assert sc["noise"]["fp_count"] == 1
    assert sc["noise"]["skip_rate"] == 0.2  # 1 skip / (4 execs + 1 skip)
    assert sc["efficiency"]["hook_shift_left_ratio"] == 0.5  # 1 hook block / (1 hook + 1 failed run)
    assert sc["accuracy"]["effective_catches"] == 1
    assert sc["accuracy"]["escaped_defects_14d"] == 1
    assert sc["accuracy"]["avg_rework_turns"] == 1.0

    clusters = cluster_failure_causes(failures)
    assert clusters[0] == {"project": "proj_a", "gate": "pytest", "cause": "AssertionError", "count": 3}
    assert clusters[1] == {"project": "proj_a", "gate": "ruff", "cause": "F821", "count": 1}

    text = "\n".join(format_scorecard_lines(sc))
    assert "Objective Scorecard (Machine-Measured):" in text
    assert "Top Failure Clusters:" in text

    rc = cli_main(["--no-auto-update", "stats", "--metrics-path", str(mpath), "--digest", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["scorecard"]["accuracy"]["effective_catches"] == 1


def test_manifest_preserves_advisory_ignore_reason():
    m = validate_manifest({
        "schema_version": 1,
        "project": {"name": "demo"},
        "domains": {"backend": ["src/**"]},
        "gates": [{
            "id": "geo_mig",
            "cmd": ["python", "scripts/migration_dry_run.py"],
            "advisory_ignore": True,
            "advisory_ignore_reason": "Includes SHACL and geo topology invariants",
        }],
    })
    assert m["gates"][0]["advisory_ignore"] is True
    assert "SHACL" in m["gates"][0]["advisory_ignore_reason"]
