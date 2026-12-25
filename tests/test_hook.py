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
    injected = steps[0]["systemMessage"]["systemMessage"]
    assert "no-pdb-breakpoint" in injected
    assert "demo.py:2" in injected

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
    hooks_cfg = json.loads((plugin_dir / "hooks.json").read_text(encoding="utf-8"))
    post_groups = hooks_cfg[f"{PLUGIN_NAME}-post-tool"]["PostToolUse"]
    assert isinstance(post_groups, list) and post_groups[0]["matcher"] == "*" and post_groups[0]["hooks"]
    pre_handlers = hooks_cfg[f"{PLUGIN_NAME}-pre-invocation"]["PreInvocation"]
    assert isinstance(pre_handlers, list) and "matcher" not in pre_handlers[0] and pre_handlers[0]["type"] == "command"
    assert (plugin_dir / "scripts" / "ast_guard_hook.py").is_file()
    assert (plugin_dir / "scripts" / "hook_checks.py").is_file()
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


def test_hook_shared_registry_and_single_file_ruff_with_sharded_telemetry(tmp_path: Path, monkeypatch):
    from gatekit.hooks import ast_guard_hook

    monkeypatch.delenv("GATEKIT_DISABLE_METRICS", raising=False)
    monkeypatch.delenv("GATEKIT_METRICS_PATH", raising=False)
    monkeypatch.delenv("GATEKIT_METRICS_DIR", raising=False)

    telemetry_dir = tmp_path / ".agents" / "gatekit" / "telemetry"
    telemetry_dir.mkdir(parents=True)
    proj = tmp_path / "demo_repo"
    (proj / "src").mkdir(parents=True)
    (proj / "gate_manifest.json").write_text(
        json.dumps({
            "project": {"name": "demo-proj"},
            "shared_registry": [{
                "id": "no-utcnow",
                "component": "datetime.now(timezone.utc)",
                "paths": ["src/**/*.py"],
                "forbid_patterns": ["datetime\\.utcnow\\s*\\("],
                "message": "Use timezone-aware UTC",
            }],
        }),
        encoding="utf-8",
    )
    bad_py = proj / "src" / "app.py"
    bad_py.write_text("from datetime import datetime\nx = datetime.utcnow()\ny = undefined_var + 1\n", encoding="utf-8")

    monkeypatch.setattr(ast_guard_hook, "_find_ruff", lambda: Path("/usr/bin/ruff"))
    monkeypatch.setattr(
        ast_guard_hook.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(
            a[0], 1,
            stdout=json.dumps([{"code": "F821", "message": "Undefined name `undefined_var`", "location": {"row": 3, "column": 5}}]),
            stderr="",
        ),
    )

    conv_id = f"hook-723-{tmp_path.name}"
    ast_guard_hook.handle_post_tool({
        "conversationId": conv_id,
        "toolCall": {"name": "edit_file", "arguments": {"Path": str(bad_py)}},
    })
    out = ast_guard_hook.handle_pre_invocation({"conversationId": conv_id})
    msg = ((out.get("injectSteps") or [{}])[0].get("systemMessage") or {}).get("systemMessage", "")
    assert "[no-utcnow]" in msg
    assert "[ruff:F821]" in msg

    # Verify namespaced tool name + AbsolutePath extraction
    extracted = ast_guard_hook._extract_edited_path({
        "toolCall": {"name": "default_api:write_to_file", "args": {"AbsolutePath": str(bad_py)}},
    })
    assert extracted == bad_py

    shards = list(telemetry_dir.glob("metrics_*.jsonl"))
    assert len(shards) == 1
    row = json.loads(shards[0].read_text(encoding="utf-8").splitlines()[-1])
    assert row["command"] == "hook"
    assert row["project"] == "demo-proj"
    assert row["passed"] is False
    assert row["gates_failed"] == 2


def test_hook_code_bloat_ratchet_and_manifest_ruff_config(tmp_path: Path, monkeypatch):
    from gatekit.hooks import ast_guard_hook

    proj = tmp_path / "repo_bloat"
    (proj / "src").mkdir(parents=True)
    (proj / "tests").mkdir(parents=True)
    (proj / "bloat_ratchet.json").write_text(json.dumps({"src/legacy.py": 12}), encoding="utf-8")
    (proj / "gate_manifest.json").write_text(
        json.dumps({
            "project": {"name": "bloat-proj"},
            "gates": [
                {
                    "id": "code_bloat",
                    "builtin": "code_bloat",
                    "config": {"scan_dirs": ["src"], "hard_cap": 5, "ratchet": "bloat_ratchet.json"},
                },
                {
                    "id": "ruff",
                    "builtin": "ruff",
                    "config": {"targets": ["src"], "select": ["E9", "F82", "B", "S"], "ignore": ["B008"]},
                },
            ],
        }),
        encoding="utf-8",
    )

    # 1. File over hard_cap (8 > 5) without ratchet -> blocked
    bloated = proj / "src" / "big.py"
    bloated.write_text("\n".join(f"x_{i} = {i}" for i in range(8)) + "\n", encoding="utf-8")
    # 2. Legacy ratcheted file (10 <= 12) -> allowed; once bumped to 13 -> blocked
    legacy = proj / "src" / "legacy.py"
    legacy.write_text("\n".join(f"y_{i} = {i}" for i in range(10)) + "\n", encoding="utf-8")
    # 3. File outside targets ("tests/") -> skipped by both code_bloat and ruff
    outside = proj / "tests" / "test_big.py"
    outside.write_text("\n".join(f"z_{i} = {i}" for i in range(10)) + "\n", encoding="utf-8")

    seen_cmds: list[list[str]] = []
    monkeypatch.setattr(ast_guard_hook, "_find_ruff", lambda: Path("/usr/bin/ruff"))

    def _fake_run(cmd, *a, **kw):
        seen_cmds.append(list(cmd))
        return subprocess.CompletedProcess(
            cmd, 1,
            stdout=json.dumps([{"code": "B006", "message": "Mutable default arg", "location": {"row": 1}}]),
            stderr="",
        )

    monkeypatch.setattr(ast_guard_hook.subprocess, "run", _fake_run)

    conv_id = f"hook-791-{tmp_path.name}"
    ast_guard_hook.handle_post_tool({"conversationId": conv_id, "toolCall": {"name": "edit_file", "arguments": {"Path": str(bloated)}}})
    out = ast_guard_hook.handle_pre_invocation({"conversationId": conv_id})
    msg = ((out.get("injectSteps") or [{}])[0].get("systemMessage") or {}).get("systemMessage", "")
    assert "[code_bloat] big.py:8" in msg
    assert "[ruff:B006]" in msg
    assert "--select" in seen_cmds[0] and "E9,F82,B,S" in seen_cmds[0]
    assert "--ignore" in seen_cmds[0] and "B008" in seen_cmds[0]

    # Ratcheted file within limit -> no code_bloat hit
    seen_cmds.clear()
    monkeypatch.setattr(ast_guard_hook.subprocess, "run", lambda cmd, *a, **kw: subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr=""))
    ast_guard_hook.handle_post_tool({"conversationId": conv_id, "toolCall": {"name": "edit_file", "arguments": {"Path": str(legacy)}}})
    assert ast_guard_hook.handle_pre_invocation({"conversationId": conv_id}) == {}

    # Outside scan_dirs / targets -> neither code_bloat nor ruff runs
    ast_guard_hook.handle_post_tool({"conversationId": conv_id, "toolCall": {"name": "edit_file", "arguments": {"Path": str(outside)}}})
    assert ast_guard_hook.handle_pre_invocation({"conversationId": conv_id}) == {}


def test_hook_ruff_inherits_pyproject_ignore_without_manifest_duplication(tmp_path: Path, monkeypatch):
    from gatekit.hooks import ast_guard_hook

    proj = tmp_path / "fastapi_repo"
    (proj / "src").mkdir(parents=True)
    (proj / "pyproject.toml").write_text('[tool.ruff.lint]\nignore = ["B008", "E501"]\n', encoding="utf-8")
    target = proj / "src" / "skills.py"
    target.write_text("def Depends(x): return x\ndef get_skill(x=Depends(1)): return x\n", encoding="utf-8")

    manifest_data = {"gates": [{"id": "ruff", "builtin": "ruff", "config": {"targets": ["src"], "select": ["E9", "F82", "B"]}}]}
    seen: list[list[str]] = []
    monkeypatch.setattr(ast_guard_hook, "_find_ruff", lambda: Path("/usr/bin/ruff"))

    def _fake(cmd, *a, **kw):
        seen.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")

    monkeypatch.setattr(ast_guard_hook.subprocess, "run", _fake)
    assert ast_guard_hook._check_ruff_file(target, proj, manifest_data) == []
    assert "--ignore" in seen[0]
    ign_idx = seen[0].index("--ignore")
    assert "B008" in seen[0][ign_idx + 1] and "E501" in seen[0][ign_idx + 1]


def test_hook_changelog_guard_shift_left_for_changelog_and_version_json(tmp_path: Path):
    from gatekit.hooks import ast_guard_hook

    proj = tmp_path / "cl_repo"
    proj.mkdir(parents=True)
    (proj / "gate_manifest.json").write_text(
        json.dumps({
            "project": {"name": "cl-proj"},
            "gates": [{
                "id": "changelog_guard",
                "builtin": "changelog_guard",
                "config": {
                    "changelog_path": "CHANGELOG.md",
                    "require_title": True,
                    "title_max_len": 20,
                    "item_max_len": 30,
                    "plain_language": True,
                    "forbidden_terms": ["内部重构"],
                    "extra_text_fields": [{"path": "version.json", "field": "summary", "max_len": 20}],
                },
            }],
        }),
        encoding="utf-8",
    )

    cl = proj / "CHANGELOG.md"
    cl.write_text(
        "## [1.0.0] - 2026-12-25 (这是一个明显超过二十个字限制的版本标题啊啊啊)\n"
        "- 修复了 `foo.py` 中的内部重构问题\n",
        encoding="utf-8",
    )
    conv_id = f"hook-911-{tmp_path.name}"
    ast_guard_hook.handle_post_tool({
        "conversationId": conv_id,
        "toolCall": {"name": "edit_file", "arguments": {"Path": str(cl)}},
    })
    out = ast_guard_hook.handle_pre_invocation({"conversationId": conv_id})
    msg = ((out.get("injectSteps") or [{}])[0].get("systemMessage") or {}).get("systemMessage", "")
    assert "changelog_guard" in msg
    assert "CHANGELOG.md" in msg

    ver_json = proj / "version.json"
    ver_json.write_text(json.dumps({"version": "1.0.0", "summary": "包含内部重构说明"}), encoding="utf-8")
    ast_guard_hook.handle_post_tool({
        "conversationId": conv_id,
        "toolCall": {"name": "write_file", "arguments": {"Path": str(ver_json)}},
    })
    out2 = ast_guard_hook.handle_pre_invocation({"conversationId": conv_id})
    msg2 = ((out2.get("injectSteps") or [{}])[0].get("systemMessage") or {}).get("systemMessage", "")
    assert "changelog_guard:forbidden_term" in msg2
    assert "version.json:summary" in msg2

    # Unrelated markdown/json files stay completely silent
    readme = proj / "README.md"
    readme.write_text("内部重构 `foo.py` long line " * 5 + "\n", encoding="utf-8")
    ast_guard_hook.handle_post_tool({
        "conversationId": conv_id,
        "toolCall": {"name": "edit_file", "arguments": {"Path": str(readme)}},
    })
    assert ast_guard_hook.handle_pre_invocation({"conversationId": conv_id}) == {}
