"""Unit tests for GateKit Telemetry v2: failure ring log, advise signals, rule heatmaps & --digest."""

from __future__ import annotations

import json
from pathlib import Path

from gatekit.cli import main as cli_main
from gatekit.metrics import load_metrics, record_feedback, record_metric
from gatekit.telemetry_digest import (
    compute_digest,
    extract_rule_hits,
    record_advise_signals,
    record_failure_event,
    redact_snippet,
)


def test_redact_snippet_masks_secrets_and_bounds_length():
    raw = "prefix ghp_1234567890abcdefghij1234567890 " + ("x" * 700)
    redacted = redact_snippet(raw, max_chars=120)
    assert "ghp_" not in redacted
    assert len(redacted) <= 120


def test_failure_ring_buffer_caps_at_max_entries(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    mpath = tmp_path / "metrics_node_win.jsonl"
    for i in range(8):
        fpath = record_failure_event(
            project="demo",
            command="verify",
            gate_id="pytest",
            message=f"fail {i}",
            snippet=f"AssertionError {i}",
            metrics_path=mpath,
            max_entries=5,
        )
    assert fpath is not None and fpath.name == "failures_node_win.jsonl"
    lines = fpath.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 5
    assert json.loads(lines[-1])["message"] == "fail 7"


def test_digest_detects_skip_migrate_feedback_drop_and_latency_regression(tmp_path: Path, capsys, monkeypatch):
    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    mpath = tmp_path / "metrics.jsonl"

    # 3 skips of ast_grep + rule hits + latency regression (6 baseline @ 10s, 5 recent @ 25s)
    for dur in [10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 25.0, 25.0, 25.0, 25.0, 25.0]:
        record_metric(
            command="verify",
            project="proj_a",
            passed=True,
            duration_s=dur,
            heavy_duration_s=dur,
            skipped_gates=["ast_grep"] if dur == 10.0 else None,
            rule_hits={"no-raw-table": 1} if dur == 25.0 else None,
            metrics_path=mpath,
        )

    # Cross-project migrate_to_gk hotspot across 2 projects
    record_advise_signals(
        project="proj_a",
        stack="fullstack_python_vite",
        items=[{"category": "migrate_to_gk", "target": "gate:openapi_sync"}],
        metrics_path=mpath,
    )
    record_advise_signals(
        project="proj_b",
        stack="fullstack_python_vite",
        items=[{"category": "migrate_to_gk", "target": "gate:check_openapi"}],
        metrics_path=mpath,
    )

    # Feedback recall drop + false positive
    for score, fp in [(5, 0), (5, 0), (4, 0), (4, 0), (4, 0), (3, 1), (3, 0)]:
        record_feedback(project="proj_a", recall=score, fp=fp, friction=4, metrics_path=mpath)

    rows = load_metrics(mpath)
    digest = compute_digest(rows)
    gk_types = {a["type"] for a in digest["for_gatekit"]}
    proj_types = {a["type"] for a in digest["for_projects"]}
    assert {"frequent_skip", "migrate_hotspot", "false_positive"}.issubset(gk_types)
    assert "latency_regression" in proj_types
    assert digest["top_rule_hits"][0] == ("no-raw-table", 5)

    rc = cli_main(["stats", "--metrics-path", str(mpath), "--digest", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["for_gatekit"]) >= 3

    rc_txt = cli_main(["stats", "--metrics-path", str(mpath), "--digest"])
    assert rc_txt == 0
    out = capsys.readouterr().out
    assert "GateKit Telemetry Digest" in out
    assert "Top Rule Hits: no-raw-table=5" in out


def test_extract_rule_hits_parses_bracketed_rule_ids():
    hits = extract_rule_hits([
        "[ui-data-table] src/a.tsx:10 -> reuse DataTable",
        "[ui-data-table] src/b.tsx:20 -> reuse DataTable",
        "[no-pdb] app.py:3 -> remove",
        "plain detail without tag",
    ])
    assert hits == {"ui-data-table": 2, "no-pdb": 1}


def test_digest_reads_smoothness_and_legacy_friction(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    mpath = tmp_path / "metrics.jsonl"
    record_feedback(project="smooth_ok", recall=5, fp=0, smoothness=5, metrics_path=mpath)
    record_feedback(project="smooth_low", recall=5, fp=0, smoothness=2, metrics_path=mpath)
    # Legacy row with only `friction` key
    with mpath.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"ts": "2026-12-14T00:00:00+00:00", "command": "feedback", "project": "legacy_low", "recall": 5, "fp": 0, "friction": 2}) + "\n")

    digest = compute_digest(load_metrics(mpath))
    low_targets = {a["target"] for a in digest["for_gatekit"] if a["type"] == "low_smoothness"}
    assert low_targets == {"smooth_low", "legacy_low"}
