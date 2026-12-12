"""Unit tests for GateKit local telemetry (`metrics.py`) and `gatekit stats`."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from gatekit.cli import main as cli_main
from gatekit.metrics import compute_stats, load_metrics, record_metric


def test_record_and_load_metrics_filters_and_disables(tmp_path: Path, monkeypatch):
    mpath = tmp_path / "metrics.jsonl"
    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    monkeypatch.setenv("GATEKIT_METRICS_PATH", str(mpath))

    record_metric(
        command="verify",
        project="proj_a",
        mode="full",
        passed=True,
        duration_s=4.2,
        static_duration_s=1.1,
        heavy_duration_s=3.1,
        gates_total=3,
        gates_passed=3,
    )
    record_metric(
        command="audit",
        project="proj_b",
        mode="default",
        passed=False,
        duration_s=2.0,
        gates_total=2,
        gates_passed=1,
        gates_failed=1,
    )

    # Corrupt line + old line should be handled gracefully
    old_ts = (datetime.now(timezone.utc) - timedelta(days=40)).isoformat(timespec="seconds")
    with mpath.open("a", encoding="utf-8") as fh:
        fh.write("not-json\n")
        fh.write(json.dumps({"ts": old_ts, "command": "verify", "project": "proj_a", "passed": True, "duration_s": 9.0}) + "\n")

    all_rows = load_metrics()
    assert len(all_rows) == 3

    recent_a = load_metrics(project="proj_a", days=7)
    assert len(recent_a) == 1
    assert recent_a[0]["static_duration_s"] == 1.1

    monkeypatch.setenv("GATEKIT_DISABLE_METRICS", "1")
    assert record_metric(command="verify", project="proj_a", passed=True, duration_s=1.0) is None
    assert len(load_metrics()) == 3


def test_compute_stats_and_cli_stats_json(tmp_path: Path, capsys, monkeypatch):
    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    mpath = tmp_path / "metrics.jsonl"
    for dur, ok in [(1.0, True), (2.0, True), (3.0, False), (10.0, True)]:
        record_metric(
            command="verify",
            project="demo",
            mode="auto",
            passed=ok,
            duration_s=dur,
            static_duration_s=0.5,
            heavy_duration_s=dur - 0.5,
            metrics_path=mpath,
        )

    rows = load_metrics(mpath)
    stats = compute_stats(rows, metrics_path=mpath)
    assert stats["overall"]["runs"] == 4
    assert stats["overall"]["pass_rate"] == 0.75
    assert stats["overall"]["p50_duration_s"] == 2.0
    assert stats["overall"]["p95_duration_s"] == 10.0
    assert stats["by_project"][0]["project"] == "demo"
    assert stats["by_project"][0]["p50_static_s"] == 0.5

    rc = cli_main(["stats", "--metrics-path", str(mpath), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["overall"]["runs"] == 4

    rc2 = cli_main(["stats", "--metrics-path", str(mpath)])
    assert rc2 == 0
    text_out = capsys.readouterr().out
    assert "Overall: runs=4 pass=3 (75.0%)" in text_out


def test_record_metric_concurrent_appends_intact(tmp_path: Path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    mpath = tmp_path / "metrics.jsonl"

    def _write_one(idx: int) -> None:
        record_metric(
            command="verify",
            project=f"proj_{idx % 3}",
            mode="auto",
            passed=True,
            duration_s=0.1 * idx,
            metrics_path=mpath,
        )

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(_write_one, range(20)))

    rows = load_metrics(mpath)
    assert len(rows) == 20
