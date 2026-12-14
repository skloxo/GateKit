"""Unit tests for the Deptry Python dependency hygiene gate."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from gatekit.cli import main as cli_main
from gatekit.deptry_gate import run_deptry_gate


def test_deptry_gate_missing_binary_skips_or_fails(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("gatekit.deptry_gate._find_deptry_cmd", lambda: None)

    res_skip = run_deptry_gate(tmp_path, strict=False)
    assert res_skip.passed is True
    assert res_skip.skipped is True

    res_fail = run_deptry_gate(tmp_path, strict=True)
    assert res_fail.passed is False
    assert res_fail.errors == 1


def test_deptry_gate_parses_json_findings_and_cli_flag(tmp_path: Path, monkeypatch, capsys):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "dep"\nversion = "0.1.0"\n', encoding="utf-8")

    def fake_run(cmd, **kwargs):
        out_idx = cmd.index("--json-output") + 1
        Path(cmd[out_idx]).write_text(
            json.dumps([
                {
                    "error": {"code": "DEP001", "message": "'requests' imported but missing from dependencies"},
                    "module": "requests",
                    "location": {"file": "src/app.py", "line": 3},
                }
            ]),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

    monkeypatch.setattr("gatekit.deptry_gate._find_deptry_cmd", lambda: ["deptry"])
    monkeypatch.setattr("gatekit.deptry_gate.subprocess.run", fake_run)

    res = run_deptry_gate(tmp_path, ignore=["DEP002"])
    assert res.passed is False
    assert res.errors == 1
    assert "[DEP001] requests (app.py:3)" in res.details[0]

    rc = cli_main(["audit", "--repo", str(tmp_path), "--deptry", "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert any(g["gate"] == "deptry" and g["passed"] is False for g in payload["gates"])
