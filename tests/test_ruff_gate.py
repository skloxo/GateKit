"""Unit tests for the Ruff Python static syntax & undefined-name gate."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from gatekit.cli import main as cli_main
from gatekit.ruff_gate import run_ruff_gate


def test_ruff_gate_missing_binary_skips_or_fails(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("gatekit.ruff_gate._find_ruff_cmd", lambda: None)

    res_skip = run_ruff_gate(tmp_path, strict=False)
    assert res_skip.passed is True
    assert res_skip.skipped is True

    res_fail = run_ruff_gate(tmp_path, strict=True)
    assert res_fail.passed is False
    assert res_fail.errors == 1


def test_ruff_gate_parses_json_findings_and_cli_flag(tmp_path: Path, monkeypatch, capsys):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("logging.info('hi')\n", encoding="utf-8")

    seen_cmds: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        seen_cmds.append(list(cmd))
        return subprocess.CompletedProcess(
            cmd,
            1,
            stdout=json.dumps([
                {
                    "code": "F821",
                    "filename": str(tmp_path / "src" / "app.py"),
                    "location": {"row": 1, "column": 1},
                    "message": "Undefined name `logging`",
                }
            ]),
            stderr="",
        )

    monkeypatch.setattr("gatekit.ruff_gate._find_ruff_cmd", lambda: ["ruff"])
    monkeypatch.setattr("gatekit.ruff_gate.subprocess.run", fake_run)

    res = run_ruff_gate(tmp_path, ignore=["F401"])
    assert res.passed is False
    assert res.errors == 1
    assert res.summary == "issues=1"
    assert "[F821] app.py:1:1" in res.details[0]
    assert any("--select" in c and "E9,F821,F401" in c for c in seen_cmds)
    assert any("--ignore" in c and "F401" in c for c in seen_cmds)

    rc = cli_main(["audit", "--repo", str(tmp_path), "--ruff", "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert any(g["gate"] == "ruff" and g["passed"] is False for g in payload["gates"])


def test_ruff_gate_inherits_pyproject_ignore_for_fastapi_depends(tmp_path: Path):
    from gatekit.ruff_gate import _find_ruff_cmd, _load_project_ruff_ignores

    (tmp_path / "src").mkdir()
    (tmp_path / "pyproject.toml").write_text(
        '[tool.ruff.lint]\nignore = ["B008", "E501"]\nextend-ignore = ["B904"]\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "router.py").write_text(
        "def Depends(x):\n    return x\n\ndef endpoint(dep=Depends(1)):\n    return dep\n",
        encoding="utf-8",
    )
    assert _load_project_ruff_ignores(tmp_path) == ["B008", "E501", "B904"]

    if _find_ruff_cmd() is not None:
        res = run_ruff_gate(tmp_path, targets=["src"], select=["E9", "F821", "B"])
        assert res.passed is True, res.details
