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


def test_feedback_cli_and_hook_telemetry_in_stats(tmp_path: Path, capsys, monkeypatch):
    import subprocess
    from gatekit.hooks import ast_guard_hook

    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    mpath = tmp_path / "metrics.jsonl"
    monkeypatch.setenv("GATEKIT_METRICS_PATH", str(mpath))

    # 1. Record 1 verify run + 2 feedback entries
    record_metric(command="verify", project="grid", mode="auto", passed=True, duration_s=3.5, metrics_path=mpath)
    rc_fb = cli_main([
        "feedback",
        "--project", "grid",
        "--recall", "5",
        "--fp", "1",
        "--friction", "4",
        "--note", "caught tsc issue",
        "--json",
    ])
    assert rc_fb == 0
    fb_out = json.loads(capsys.readouterr().out)
    assert fb_out["recorded"] is True

    # 2. Simulate ast_guard_hook post-tool violation
    proj_dir = tmp_path / "grid"
    proj_dir.mkdir()
    (proj_dir / "sgconfig.yml").write_text("ruleDirs: []\n", encoding="utf-8")
    target_py = proj_dir / "app.py"
    target_py.write_text("x = 1\n", encoding="utf-8")

    monkeypatch.setattr(ast_guard_hook, "_find_ast_grep", lambda: Path("/usr/bin/ast-grep"))
    monkeypatch.setattr(
        ast_guard_hook.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(
            a[0], 0,
            stdout=json.dumps([{"severity": "error", "ruleId": "no-raw", "range": {"start": {"line": 0}}, "message": "bad"}]),
            stderr="",
        ),
    )
    ast_guard_hook.handle_post_tool({
        "conversationId": f"fb-{tmp_path.name}",
        "toolCall": {"name": "edit_file", "arguments": {"Path": str(target_py)}},
    })

    rc_st = cli_main(["stats", "--project", "grid", "--json"])
    assert rc_st == 0
    stats = json.loads(capsys.readouterr().out)
    ov = stats["overall"]
    assert ov["runs"] == 1
    assert ov["pass_rate"] == 1.0
    assert ov["hook_events"] == 1
    assert ov["hook_blocked"] == 1
    assert ov["feedback_count"] == 1
    assert ov["avg_recall"] == 5.0
    assert ov["total_fp"] == 1
    assert ov["avg_smoothness"] == 4.0
    assert ov["avg_friction"] == 4.0
    assert ov["latest_note"] == "caught tsc issue"


def test_feedback_smoothness_flag_and_legacy_jsonl_compat(tmp_path: Path, capsys, monkeypatch):
    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    mpath = tmp_path / "metrics.jsonl"
    monkeypatch.setenv("GATEKIT_METRICS_PATH", str(mpath))

    # Legacy JSONL record containing only `friction` (no `smoothness`)
    mpath.write_text(
        json.dumps({"ts": "2026-12-14T00:00:00+00:00", "command": "feedback", "project": "demo", "recall": 5, "fp": 0, "friction": 3}) + "\n",
        encoding="utf-8",
    )

    rc_new = cli_main([
        "feedback",
        "--project", "demo",
        "--recall", "5",
        "--fp", "0",
        "--smoothness", "5",
        "--note", "very smooth",
        "--json",
    ])
    assert rc_new == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["smoothness"] == 5
    assert payload["friction"] == 5

    rc_st = cli_main(["stats", "--project", "demo", "--json"])
    assert rc_st == 0
    ov = json.loads(capsys.readouterr().out)["overall"]
    assert ov["feedback_count"] == 2
    assert ov["avg_smoothness"] == 4.0
    assert ov["avg_friction"] == 4.0


def test_escaped_feedback_rework_turns_and_hook_intercept_ratio(tmp_path: Path, capsys, monkeypatch):
    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    mpath = tmp_path / "metrics.jsonl"
    monkeypatch.setenv("GATEKIT_METRICS_PATH", str(mpath))

    # Loop 1: 2 fails -> 1 pass (rework=2); Loop 2: 1 fail -> 1 pass (rework=1) -> avg=1.5
    rows = [
        {"ts": "2026-12-14T01:00:00+00:00", "command": "verify", "project": "p1", "passed": False, "duration_s": 1.0},
        {"ts": "2026-12-14T01:01:00+00:00", "command": "verify", "project": "p1", "passed": False, "duration_s": 1.0},
        {"ts": "2026-12-14T01:02:00+00:00", "command": "verify", "project": "p1", "passed": True, "duration_s": 1.0},
        {"ts": "2026-12-14T02:00:00+00:00", "command": "verify", "project": "p1", "passed": False, "duration_s": 1.0},
        {"ts": "2026-12-14T02:01:00+00:00", "command": "verify", "project": "p1", "passed": True, "duration_s": 1.0},
        {"ts": "2026-12-14T02:02:00+00:00", "command": "hook", "project": "p1", "passed": False, "duration_s": 0.05},
    ]
    mpath.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    rc_fb = cli_main([
        "feedback",
        "--project", "p1",
        "--recall", "3",
        "--fp", "0",
        "--smoothness", "5",
        "--escaped", "api_contract",
        "--note", "missed dead endpoint",
        "--json",
    ])
    assert rc_fb == 0
    fb_out = json.loads(capsys.readouterr().out)
    assert fb_out["escaped"] == "api_contract"

    rc_st = cli_main(["stats", "--project", "p1", "--json"])
    assert rc_st == 0
    ov = json.loads(capsys.readouterr().out)["overall"]
    assert ov["escaped_count"] == 1
    assert ov["avg_rework_turns"] == 1.5
    # 1 hook block / (1 hook block + 3 failed runs) = 0.25
    assert ov["hook_intercept_ratio"] == 0.25


def test_gk_proof_receipt_and_hook_banner(tmp_path: Path, capsys):
    from gatekit.hooks import ast_guard_hook

    # 1. Verify [GK-PROOF] in verify stdout
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "proofdemo"\nversion = "0.1.0"\n', encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
    cli_main(["init", "--repo", str(tmp_path), "--name", "proofdemo"])
    capsys.readouterr()

    rc = cli_main(["verify", "--repo", str(tmp_path), "--full"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "[GK-PROOF] proofdemo v0.1.0 | mode=full | PASS" in out
    assert "--smoothness <1-5>" in out
    assert "(5=best)" in out

    # 2. Verify [GK-HOOK] banner in pre-invocation
    payload = {"conversationId": f"proof-{tmp_path.name}"}
    sp = ast_guard_hook._session_state_path(payload)
    ast_guard_hook._atomic_write_json(sp, {str(tmp_path / "src" / "a.py"): ["[no-raw] a.py:1 -> bad"]})
    res = ast_guard_hook.handle_pre_invocation(payload)
    msg = res["injectSteps"][0]["systemMessage"]["systemMessage"]
    assert "[GK-HOOK] GateKit ast-grep 拦截到 1 处违规" in msg


def test_stats_merges_extra_metrics_and_deduplicates(tmp_path: Path, capsys, monkeypatch):
    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    m1 = tmp_path / "wsl_metrics.jsonl"
    m2 = tmp_path / "win_metrics.jsonl"
    record_metric(command="verify", project="alpha", mode="full", passed=True, duration_s=2.0, metrics_path=m1)
    record_metric(command="verify", project="beta", mode="auto", passed=True, duration_s=5.0, metrics_path=m2)

    rc = cli_main([
        "stats",
        "--metrics-path", str(m1),
        "--extra-metrics", str(m2),
        "--extra-metrics", str(m1),
        "--json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["metrics_paths"]) == 2
    assert payload["overall"]["runs"] == 2
    projs = {p["project"] for p in payload["by_project"]}
    assert projs == {"alpha", "beta"}

    rc_txt = cli_main(["stats", "--metrics-path", str(m1), "--extra-metrics", str(m2)])
    assert rc_txt == 0
    out = capsys.readouterr().out
    assert "(2 sources)" in out
    assert "Sources:" in out


def test_discover_extra_metrics_paths_skips_system_users(tmp_path: Path):
    from gatekit.metrics import discover_extra_metrics_paths

    for uname in ("Public", "Default", "Alice"):
        p = tmp_path / uname / ".gemini" / "gatekit" / "metrics.jsonl"
        p.parent.mkdir(parents=True)
        p.write_text('{"command":"verify","project":"p","passed":true,"duration_s":1.0}\n', encoding="utf-8")

    found = discover_extra_metrics_paths(wsl_users_root=tmp_path)
    assert len(found) == 1
    assert found[0].parts[-4] == "Alice"


def test_shared_metrics_dir_sharding_and_aggregation(tmp_path: Path, capsys, monkeypatch):
    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    monkeypatch.delenv("GATEKIT_METRICS_PATH", raising=False)
    monkeypatch.setenv("GATEKIT_METRICS_DIR", str(tmp_path))

    # Simulate another node's pre-existing shard in the same synced directory
    peer_shard = tmp_path / "metrics_node-b_win.jsonl"
    peer_shard.write_text(
        json.dumps({"ts": "2026-12-14T00:00:00+00:00", "command": "verify", "project": "grid", "passed": True, "duration_s": 3.0}) + "\n",
        encoding="utf-8",
    )

    written = record_metric(command="verify", project="vk", mode="full", passed=True, duration_s=5.0)
    assert written is not None
    assert written.parent == tmp_path
    assert written.name.startswith("metrics_") and written.name.endswith(".jsonl")

    rc = cli_main(["stats", "--no-auto-discover", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    projs = {p["project"] for p in payload["by_project"]}
    assert {"grid", "vk"}.issubset(projs)
