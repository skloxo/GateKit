"""Unit tests for the Vulture Python dead-code audit gate."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from gatekit.audit_gates import run_vulture_gate
from gatekit.cli import main as cli_main


def test_vulture_gate_missing_binary_skips_or_fails(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("gatekit.audit_gates._find_vulture_cmd", lambda: None)

    res_skip = run_vulture_gate(tmp_path, strict=False)
    assert res_skip.passed is True
    assert res_skip.skipped is True

    res_fail = run_vulture_gate(tmp_path, strict=True)
    assert res_fail.passed is False
    assert res_fail.errors == 1


def test_vulture_gate_parses_findings_and_cli_flag(tmp_path: Path, monkeypatch, capsys):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("def dead_fn():\n    return 1\n", encoding="utf-8")

    seen_cmds: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        seen_cmds.append(list(cmd))
        return subprocess.CompletedProcess(
            cmd,
            1,
            stdout="src/app.py:1: unused function 'dead_fn' (60% confidence)\n",
            stderr="",
        )

    monkeypatch.setattr("gatekit.audit_gates._find_vulture_cmd", lambda: ["vulture"])
    monkeypatch.setattr("gatekit.audit_gates.subprocess.run", fake_run)

    res = run_vulture_gate(tmp_path, min_confidence=70, ignore_names=["test_*"])
    assert res.passed is False
    assert res.errors == 1
    assert res.summary == "unused_items=1"
    assert any("--min-confidence" in c and "70" in c for c in seen_cmds)
    assert any("--ignore-names" in c and "test_*" in c for c in seen_cmds)

    rc = cli_main(["audit", "--repo", str(tmp_path), "--vulture", "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    v_gates = [g for g in payload["gates"] if g["gate"] == "vulture"]
    assert len(v_gates) == 1 and v_gates[0]["passed"] is False
