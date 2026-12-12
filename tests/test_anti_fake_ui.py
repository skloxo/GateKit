"""Unit tests for bundled Anti-Fake-UI ast-grep ruleset and scaffold integration."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from gatekit.audit_gates import run_ast_grep_gate
from gatekit.cli import main as cli_main
from gatekit.scaffold import scaffold_project


def test_bundled_anti_fake_ui_rules_present():
    rules_root = Path(__file__).resolve().parents[1] / "src" / "gatekit" / "rules" / "anti_fake_ui"
    assert (rules_root / "sgconfig.yml").is_file()
    ymls = {p.name for p in (rules_root / "rules").glob("*.yml")}
    assert {
        "no-empty-catch-ts.yml",
        "no-empty-catch-tsx.yml",
        "no-noop-onclick-tsx.yml",
        "no-stub-toast-onclick-tsx.yml",
        "no-window-alert-tsx.yml",
    }.issubset(ymls)


def test_anti_fake_ui_preset_exclude_and_cli_flag(tmp_path: Path, monkeypatch, capsys):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Page.tsx").write_text("export const P = () => <button onClick={() => {}} />;\n", encoding="utf-8")

    monkeypatch.setattr("gatekit.audit_gates.find_tool_binary", lambda *a, **kw: Path("/usr/bin/ast-grep"))
    monkeypatch.setattr(
        "gatekit.audit_gates.subprocess.run",
        lambda cmd, **kw: subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps([
                {
                    "severity": "error",
                    "ruleId": "no-noop-onclick-tsx",
                    "file": "src/Page.tsx",
                    "range": {"start": {"line": 0}},
                    "message": "Dead no-op onClick handler detected",
                }
            ]),
            stderr="",
        ),
    )

    res = run_ast_grep_gate(tmp_path, preset="anti_fake_ui")
    assert res.gate == "ast_grep:anti_fake_ui"
    assert res.passed is False
    assert res.errors == 1

    res_ex = run_ast_grep_gate(tmp_path, preset="anti_fake_ui", exclude=["src/Page.tsx"])
    assert res_ex.passed is True
    assert res_ex.errors == 0

    rc = cli_main(["audit", "--repo", str(tmp_path), "--anti-fake-ui", "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert any(g["gate"] == "ast_grep:anti_fake_ui" and g["passed"] is False for g in payload["gates"])


def test_scaffold_node_ts_generates_anti_fake_ui_rules(tmp_path: Path):
    (tmp_path / "package.json").write_text('{"name":"web","version":"1.0.0"}\n', encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "App.tsx").write_text("export const App = () => null;\n", encoding="utf-8")

    scaffold_project(tmp_path)
    assert (tmp_path / "scripts" / "ast_rules" / "no-empty-catch-tsx.yml").is_file()
    assert (tmp_path / "scripts" / "ast_rules" / "no-noop-onclick-tsx.yml").is_file()
