"""Tests for #640 Fail-Open Antigravity AST guard hook & symmetric installer."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from gatekit.audit_gates import find_tool_binary
from gatekit.cli import main as cli_main
from gatekit.hook_installer import PLUGIN_NAME, install_antigravity_hook, uninstall_antigravity_hook

HOOK_SCRIPT = Path(__file__).resolve().parents[1] / "src" / "gatekit" / "hooks" / "ast_guard_hook.py"


def _run_hook(event: str, payload: str) -> tuple[int, dict]:
    res = subprocess.run(
        [sys.executable, "-X", "utf8", "-E", "-s", "-S", str(HOOK_SCRIPT), event],
        input=payload,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=5,
    )
    return res.returncode, json.loads(res.stdout.strip())


def test_hook_fail_open_on_malformed_input():
    rc, out = _run_hook("post-tool", "NOT_JSON\n")
    assert rc == 0 and out == {}

    rc2, out2 = _run_hook("pre-invocation", "{}\n")
    assert rc2 == 0 and out2 == {}


def test_hook_post_tool_and_pre_invocation_real_ast_grep(tmp_path: Path):
    if find_tool_binary("ast-grep", "ast-grep", "AST_GREP_BIN") is None:
        pytest.skip("ast-grep binary not installed")

    rules_dir = tmp_path / "scripts" / "ast_rules"
    rules_dir.mkdir(parents=True)
    (tmp_path / "sgconfig.yml").write_text("ruleDirs:\n  - scripts/ast_rules\n", encoding="utf-8")
    (rules_dir / "no-bp.yml").write_text(
        "id: no-pdb-breakpoint\nlanguage: python\nseverity: error\n"
        "message: Remove breakpoint()\nrule:\n  pattern: breakpoint($$$A)\n",
        encoding="utf-8",
    )
    bad_file = tmp_path / "demo.py"
    bad_file.write_text("def f():\n    breakpoint()\n", encoding="utf-8")

    session_anchor = str(tmp_path / "brain" / "conv-test-640")
    post_payload = json.dumps({
        "artifactDirectoryPath": session_anchor,
        "toolCall": {"name": "edit_file", "arguments": {"Path": str(bad_file)}},
    }) + "\n"
    rc1, out1 = _run_hook("post-tool", post_payload)
    assert rc1 == 0 and out1 == {}

    pre_payload = json.dumps({"artifactDirectoryPath": session_anchor}) + "\n"
    rc2, out2 = _run_hook("pre-invocation", pre_payload)
    assert rc2 == 0
    steps = out2.get("injectSteps") or []
    assert len(steps) == 1
    assert "no-pdb-breakpoint" in steps[0]["ephemeralMessage"]
    assert "demo.py:2" in steps[0]["ephemeralMessage"]

    # Consumed after injection -> second PreInvocation is silent
    rc3, out3 = _run_hook("pre-invocation", pre_payload)
    assert rc3 == 0 and out3 == {}


def test_hook_installer_symmetric_install_and_uninstall(tmp_path: Path, capsys):
    cfg_dir = tmp_path / ".gemini" / "config"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "config.json").write_text(json.dumps({"plugins": {}}), encoding="utf-8")

    res = install_antigravity_hook(gemini_config_dir=cfg_dir)
    assert res.dry_run_passed is True
    assert res.config_updated is True
    plugin_dir = cfg_dir / "plugins" / PLUGIN_NAME
    assert (plugin_dir / "plugin.json").is_file()
    assert (plugin_dir / "hooks.json").is_file()
    assert (plugin_dir / "scripts" / "ast_guard_hook.py").is_file()
    assert (plugin_dir / "rules" / "AGENTS.md").is_file()
    rules_txt = (plugin_dir / "rules" / "AGENTS.md").read_text(encoding="utf-8")
    assert "Mandatory Diff-Check" in rules_txt
    assert "Repo-vs-Engine Boundary Triage" in rules_txt
    assert "O4-KR1" not in rules_txt

    cfg_after = json.loads((cfg_dir / "config.json").read_text(encoding="utf-8"))
    assert PLUGIN_NAME in cfg_after["plugins"]
    assert cfg_after["plugins"][PLUGIN_NAME]["enabled"] is True

    # Uninstall via CLI
    rc = cli_main(["hook", "uninstall", "--config-dir", str(cfg_dir), "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["action"] == "uninstall"
    assert not plugin_dir.exists()
    cfg_final = json.loads((cfg_dir / "config.json").read_text(encoding="utf-8"))
    assert PLUGIN_NAME not in cfg_final["plugins"]
