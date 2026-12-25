"""Unit tests for GateKit Telemetry v2: failure ring log, advise signals, rule heatmaps & --digest."""

from __future__ import annotations

import json
from pathlib import Path

from gatekit.cli import main as cli_main
from gatekit.metrics import load_metrics, record_feedback, record_metric
from gatekit.telemetry_digest import (
    compute_digest,
    extract_rule_hits,
    format_digest_text,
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


def test_digest_low_pass_rate_auto_clears_on_recovery_and_uses_recent_window():
    # 1. Recovered project (out-of-order shards: 2 early fails + 2 latest passes) -> auto-cleared
    rows = [
        {"ts": "2026-12-14T03:15:00+00:00", "command": "verify", "project": "recovered", "passed": True, "duration_s": 1.0},
        {"ts": "2026-12-14T02:49:00+00:00", "command": "verify", "project": "recovered", "passed": False, "duration_s": 1.0},
        {"ts": "2026-12-14T03:01:00+00:00", "command": "verify", "project": "recovered", "passed": True, "duration_s": 1.0},
        {"ts": "2026-12-14T02:50:00+00:00", "command": "verify", "project": "recovered", "passed": False, "duration_s": 1.0},
        # 2. Still-failing project (F, T, F) -> still alerts
        {"ts": "2026-12-14T01:00:00+00:00", "command": "verify", "project": "flaky", "passed": False, "duration_s": 1.0},
        {"ts": "2026-12-14T02:00:00+00:00", "command": "verify", "project": "flaky", "passed": True, "duration_s": 1.0},
        {"ts": "2026-12-14T03:00:00+00:00", "command": "verify", "project": "flaky", "passed": False, "duration_s": 1.0},
    ]
    # 3. Old failures pushed out of recent 10-run window (5 old fails + 9 passes + 1 fail = 9/10 >= 80%)
    for i in range(5):
        rows.append({"ts": f"2026-12-10T0{i}:00:00+00:00", "command": "verify", "project": "windowed", "passed": False, "duration_s": 1.0})
    for i in range(9):
        rows.append({"ts": f"2026-12-14T0{i}:00:00+00:00", "command": "verify", "project": "windowed", "passed": True, "duration_s": 1.0})
    rows.append({"ts": "2026-12-14T10:00:00+00:00", "command": "verify", "project": "windowed", "passed": False, "duration_s": 1.0})

    digest = compute_digest(rows)
    low_projs = {a["project"] for a in digest["for_projects"] if a["type"] == "low_pass_rate"}
    assert low_projs == {"flaky"}


def test_digest_gate_durations_yield_and_zombie_gate(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    mpath = tmp_path / "metrics.jsonl"

    # 10 runs: pytest fails twice in a row then passes (1 effective catch), slow_lint runs 10x @ 20s with 0 fails (zombie)
    for i in range(10):
        py_failed = i in (2, 3)
        record_metric(
            command="verify",
            project="proj_z",
            passed=not py_failed,
            duration_s=95.0,
            heavy_duration_s=75.0,
            failed_gates=["pytest"] if py_failed else None,
            gate_durations={"pytest": 75.0, "slow_lint": 20.0, "ruff": 0.2},
            metrics_path=mpath,
        )

    digest = compute_digest(load_metrics(mpath))
    profiles = {p["gate"]: p for p in digest["gate_profiles"]["proj_z"]}
    assert profiles["pytest"]["p50_s"] == 75.0
    assert profiles["pytest"]["fails"] == 2
    assert profiles["pytest"]["catches"] == 1
    assert profiles["pytest"]["yield_rate"] == 0.1
    assert digest["slowest_gates"][0]["gate"] == "pytest"

    zombies = [a for a in digest["for_projects"] if a["type"] == "zombie_gate"]
    assert len(zombies) == 1 and zombies[0]["gate"] == "slow_lint"

    slow_alerts = [a for a in digest["for_projects"] if a["type"] == "slow_heavy"]
    assert slow_alerts and "slowest: pytest=75.0s" in slow_alerts[0]["message"]

    text = format_digest_text(digest)
    assert "Slowest Gates (P50):" in text
    assert "proj_z:pytest=75.0s(catches=1/10)" in text


def test_digest_surfaces_escaped_defect_alert(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    mpath = tmp_path / "metrics.jsonl"
    record_feedback(project="proj_e", recall=3, fp=0, smoothness=5, escaped="tsc", note="missed type error", metrics_path=mpath)

    digest = compute_digest(load_metrics(mpath))
    esc = [a for a in digest["for_gatekit"] if a["type"] == "escaped_defect"]
    assert len(esc) == 1
    assert esc[0]["target"] == "proj_e"
    assert esc[0]["categories"] == ["tsc"]


def test_digest_low_smoothness_prefers_explicit_smoothness_over_legacy_friction():
    # Mixed legacy inverted friction=1 + explicit smoothness=5 (out-of-order across shards) -> no false alert
    records = [
        {"ts": "2026-12-14T08:00:00+00:00", "command": "feedback", "project": "mixed", "recall": 5, "fp": 0, "smoothness": 5, "friction": 5},
        {"ts": "2026-12-14T03:00:00+00:00", "command": "feedback", "project": "mixed", "recall": 5, "fp": 0, "friction": 1},
        # Legacy-only project with low friction=2 still alerts
        {"ts": "2026-12-14T03:00:00+00:00", "command": "feedback", "project": "legacy_low", "recall": 5, "fp": 0, "friction": 2},
        # Explicit low smoothness=2 alerts
        {"ts": "2026-12-14T08:00:00+00:00", "command": "feedback", "project": "explicit_low", "recall": 5, "fp": 0, "smoothness": 2},
    ]
    digest = compute_digest(records)
    low_targets = {a["target"] for a in digest["for_gatekit"] if a["type"] == "low_smoothness"}
    assert "mixed" not in low_targets
    assert "legacy_low" in low_targets
    assert "explicit_low" in low_targets


def test_record_schedule_metric_emits_gate_durations_and_failures(tmp_path, monkeypatch):
    from gatekit.gate_runner import GateResult
    from gatekit.scheduler import ScheduleResult
    from gatekit.telemetry_digest import record_schedule_metric, resolve_failures_path

    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    mpath = tmp_path / "metrics.jsonl"
    sched = ScheduleResult(
        all_passed=False,
        results=[
            GateResult(id="ruff", name="Ruff", tier="static", passed=True, duration_s=0.42),
            GateResult(id="pytest", name="Pytest", tier="heavy", passed=False, duration_s=12.5, stderr="assert 1 == 2"),
            GateResult(id="e2e", name="E2E", tier="e2e", passed=True, skipped=True, skip_reason="optional"),
        ],
        total_duration_s=12.92,
    )
    written = record_schedule_metric(sched, project="demo", mode="full", metrics_path=mpath)
    assert written == mpath
    rec = json.loads(mpath.read_text(encoding="utf-8").splitlines()[-1])
    assert rec["gate_durations"] == {"ruff": 0.42, "pytest": 12.5}
    assert rec["failed_gates"] == ["pytest"]
    assert rec["skipped_gates"] == ["e2e"]
    assert rec["skip_reasons"] == {"e2e": "optional"}
    assert rec["static_duration_s"] == 0.42
    assert rec["heavy_duration_s"] == 12.5

    fpath = resolve_failures_path(mpath)
    assert fpath.exists()
    fail_rows = [json.loads(line) for line in fpath.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(fail_rows) == 1
    assert fail_rows[0]["gate"] == "pytest"


def test_digest_filtered_runs_do_not_auto_clear_low_pass_rate():
    rows = [
        {"ts": "2026-12-14T08:00:00+00:00", "command": "verify", "project": "p1", "mode": "full", "passed": False},
        {"ts": "2026-12-14T08:01:00+00:00", "command": "verify", "project": "p1", "mode": "full", "passed": False},
        {"ts": "2026-12-14T08:02:00+00:00", "command": "verify", "project": "p1", "mode": "full", "passed": True},
        {"ts": "2026-12-14T08:03:00+00:00", "command": "verify", "project": "p1", "mode": "static_only", "passed": True},
        {"ts": "2026-12-14T08:04:00+00:00", "command": "verify", "project": "p1", "mode": "only", "passed": True},
    ]
    d1 = compute_digest(rows)
    assert any(a["project"] == "p1" and a["type"] == "low_pass_rate" for a in d1["for_projects"])

    rows.append({"ts": "2026-12-14T08:05:00+00:00", "command": "verify", "project": "p1", "mode": "full", "passed": True})
    d2 = compute_digest(rows)
    assert not any(a["project"] == "p1" and a["type"] == "low_pass_rate" for a in d2["for_projects"])


def test_digest_excludes_cascading_fail_fast_skips_from_frequent_skip():
    rows = []
    # 4 runs with explicit cascading skip_reasons + 1 genuine missing-binary skip in the same failed run
    for i in range(4):
        rows.append({
            "ts": f"2026-12-15T01:0{i}:00+00:00",
            "command": "verify",
            "project": "proj_a",
            "mode": "full",
            "passed": False,
            "failed_gates": ["code_bloat"],
            "skipped_gates": ["pytest", "tsc", "e2e", "ast_grep"],
            "skip_reasons": {
                "pytest": "fail_fast_static_failed",
                "tsc": "dependency_failed:code_bloat",
                "e2e": "unsatisfied_dependencies",
                "ast_grep": "ast-grep binary not installed",
            },
        })
    # 4 legacy failed runs without skip_reasons (historical fail-fast records)
    for i in range(4):
        rows.append({
            "ts": f"2026-12-14T17:0{i}:00+00:00",
            "command": "verify",
            "project": "proj_legacy",
            "mode": "full",
            "passed": False,
            "failed_gates": ["code_bloat"],
            "skipped_gates": ["vitest", "api_contract"],
        })
    # 3 legacy passed runs without skip_reasons (genuine optional binary skip)
    for i in range(3):
        rows.append({
            "ts": f"2026-12-14T18:0{i}:00+00:00",
            "command": "verify",
            "project": "proj_legacy",
            "mode": "full",
            "passed": True,
            "skipped_gates": ["tbls"],
        })

    digest = compute_digest(rows)
    skip_targets = {a["target"] for a in digest["for_gatekit"] if a["type"] == "frequent_skip"}
    assert skip_targets == {"ast_grep", "tbls"}
    assert dict(digest["top_skipped_gates"]) == {"ast_grep": 4, "tbls": 3}


def test_digest_frequent_skip_auto_clears_per_shard_on_two_consecutive_runs():
    rows = [
        # 1. Recovered shard (out-of-order): 3 skips followed by 2 consecutive actual runs -> auto-cleared
        {"ts": "2026-12-15T04:00:00+00:00", "_shard": "metrics_wsl", "command": "verify", "project": "gk", "passed": True, "gate_durations": {"ast_grep": 0.4}},
        {"ts": "2026-12-15T03:01:00+00:00", "_shard": "metrics_wsl", "command": "verify", "project": "gk", "passed": True, "skipped_gates": ["ast_grep"]},
        {"ts": "2026-12-15T03:02:00+00:00", "_shard": "metrics_wsl", "command": "verify", "project": "gk", "passed": True, "skipped_gates": ["ast_grep"]},
        {"ts": "2026-12-15T03:03:00+00:00", "_shard": "metrics_wsl", "command": "verify", "project": "gk", "passed": True, "skipped_gates": ["ast_grep"]},
        {"ts": "2026-12-15T03:55:00+00:00", "_shard": "metrics_wsl", "command": "verify", "project": "gk", "passed": True, "gate_durations": {"ast_grep": 0.5}},
        # 2. Cross-shard isolation: win runs tbls 3x, but wsl skipped tbls 3x -> MUST still alert
        {"ts": "2026-12-15T03:01:00+00:00", "_shard": "metrics_wsl", "command": "verify", "project": "gk", "passed": True, "skipped_gates": ["tbls"]},
        {"ts": "2026-12-15T03:02:00+00:00", "_shard": "metrics_wsl", "command": "verify", "project": "gk", "passed": True, "skipped_gates": ["tbls"]},
        {"ts": "2026-12-15T03:03:00+00:00", "_shard": "metrics_wsl", "command": "verify", "project": "gk", "passed": True, "skipped_gates": ["tbls"]},
        {"ts": "2026-12-15T04:01:00+00:00", "_shard": "metrics_win", "command": "verify", "project": "gk", "passed": True, "gate_durations": {"tbls": 0.2}},
        {"ts": "2026-12-15T04:02:00+00:00", "_shard": "metrics_win", "command": "verify", "project": "gk", "passed": True, "gate_durations": {"tbls": 0.2}},
        # 3. Only 1 run after 3 skips -> not yet cleared
        {"ts": "2026-12-15T03:01:00+00:00", "_shard": "metrics_wsl", "command": "verify", "project": "gk", "passed": True, "skipped_gates": ["knip"]},
        {"ts": "2026-12-15T03:02:00+00:00", "_shard": "metrics_wsl", "command": "verify", "project": "gk", "passed": True, "skipped_gates": ["knip"]},
        {"ts": "2026-12-15T03:03:00+00:00", "_shard": "metrics_wsl", "command": "verify", "project": "gk", "passed": True, "skipped_gates": ["knip"]},
        {"ts": "2026-12-15T04:01:00+00:00", "_shard": "metrics_wsl", "command": "verify", "project": "gk", "passed": True, "gate_durations": {"knip": 0.3}},
        # 4. Relapse after recovery: 3 skips -> 2 runs -> 1 skip -> re-alerts
        {"ts": "2026-12-15T03:01:00+00:00", "_shard": "metrics_wsl", "command": "verify", "project": "gk", "passed": True, "skipped_gates": ["vulture"]},
        {"ts": "2026-12-15T03:02:00+00:00", "_shard": "metrics_wsl", "command": "verify", "project": "gk", "passed": True, "skipped_gates": ["vulture"]},
        {"ts": "2026-12-15T03:03:00+00:00", "_shard": "metrics_wsl", "command": "verify", "project": "gk", "passed": True, "skipped_gates": ["vulture"]},
        {"ts": "2026-12-15T03:10:00+00:00", "_shard": "metrics_wsl", "command": "verify", "project": "gk", "passed": True, "gate_durations": {"vulture": 0.2}},
        {"ts": "2026-12-15T03:11:00+00:00", "_shard": "metrics_wsl", "command": "verify", "project": "gk", "passed": True, "gate_durations": {"vulture": 0.2}},
        {"ts": "2026-12-15T03:12:00+00:00", "_shard": "metrics_wsl", "command": "verify", "project": "gk", "passed": True, "skipped_gates": ["vulture"]},
    ]
    digest = compute_digest(rows)
    skip_targets = {a["target"] for a in digest["for_gatekit"] if a["type"] == "frequent_skip"}
    assert "ast_grep" not in skip_targets
    assert skip_targets == {"tbls", "knip", "vulture"}
    # Historical top_skipped_gates still retains ast_grep
    assert dict(digest["top_skipped_gates"])["ast_grep"] == 3


def test_digest_exempts_build_gates_from_zombie_and_windows_escaped_defects():
    from datetime import datetime, timedelta, timezone

    old_ts = (datetime.now(timezone.utc) - timedelta(days=20)).isoformat(timespec="seconds")
    fresh_ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    rows = [
        {"ts": old_ts, "command": "feedback", "project": "old_proj", "recall": 2, "fp": 0, "escaped": "runtime_500"},
        {"ts": fresh_ts, "command": "feedback", "project": "fresh_proj", "recall": 2, "fp": 0, "escaped": "api_contract"},
    ]
    for i in range(12):
        rows.append({
            "ts": f"2026-12-15T01:{i:02d}:00+00:00",
            "command": "verify",
            "project": "p_build",
            "passed": True,
            "gate_durations": {"gate_5_frontend_build": 25.0, "tsc": 18.0, "slow_custom_lint": 20.0},
        })
    digest = compute_digest(rows)
    esc_targets = {a["target"] for a in digest["for_gatekit"] if a["type"] == "escaped_defect"}
    assert esc_targets == {"fresh_proj"}
    zombie_gates = {a["gate"] for a in digest["for_projects"] if a["type"] == "zombie_gate"}
    assert zombie_gates == {"slow_custom_lint"}


def test_digest_latency_regression_isolated_per_shard():
    rows = []
    # WSL runs fast (~5.5s), Windows runs slower (~50s) -> cross-OS mixing MUST NOT trigger alert
    for i in range(5):
        rows.append({
            "ts": f"2026-12-15T01:0{i}:00+00:00",
            "_shard": "metrics_wsl",
            "command": "verify",
            "project": "gk",
            "passed": True,
            "heavy_duration_s": 5.5,
        })
    for i in range(5):
        rows.append({
            "ts": f"2026-12-15T02:0{i}:00+00:00",
            "_shard": "metrics_win",
            "command": "verify",
            "project": "gk",
            "passed": True,
            "heavy_duration_s": 50.0,
        })
    digest = compute_digest(rows)
    assert not any(a["type"] == "latency_regression" for a in digest["for_projects"])
