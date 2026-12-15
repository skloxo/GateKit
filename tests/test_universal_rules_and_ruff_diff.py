"""Tests for bundled universal ast-grep preset and ruff changed_only incremental scanning."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from gatekit.audit_gates import find_tool_binary, run_ast_grep_gate
from gatekit.builtin_gates import resolve_builtin_gate
from gatekit.diff_classifier import ChangesetResult
from gatekit.gate_runner import GateRunContext
from gatekit.ruff_gate import run_ruff_gate


def test_ast_grep_unknown_preset_fails_closed(tmp_path: Path):
    res = run_ast_grep_gate(tmp_path, preset="nonexistent_pack")
    assert res.passed is False
    assert "unknown preset" in res.summary


def test_ast_grep_builtin_forwards_preset_and_exclude(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    captured: dict[str, object] = {}

    def fake_ast(repo_root, *, targets=None, config_file=None, preset=None, exclude=None, strict=False, **_extra):
        captured.update(
            repo_root=repo_root,
            targets=targets,
            config_file=config_file,
            preset=preset,
            exclude=exclude,
            strict=strict,
        )
        return ("ok",)

    monkeypatch.setattr("gatekit.audit_gates.run_ast_grep_gate", fake_ast)
    fn = resolve_builtin_gate(
        "ast_grep",
        {"targets": ["src"], "preset": "universal", "exclude": ["src/generated/**"]},
        strict=True,
    )
    ctx = GateRunContext(gate_id="ast", repo_root=tmp_path, cwd=tmp_path, tmp_root=tmp_path / "tmp")
    fn(ctx)
    assert captured == {
        "repo_root": tmp_path,
        "targets": ["src"],
        "config_file": None,
        "preset": "universal",
        "exclude": ["src/generated/**"],
        "strict": True,
    }


def test_ast_grep_universal_preset_catches_python_violations(tmp_path: Path):
    if find_tool_binary("ast-grep", "ast-grep", "AST_GREP_BIN") is None:
        pytest.skip("ast-grep binary not installed")
    src = tmp_path / "src"
    src.mkdir()
    (src / "bad.py").write_text(
        "from datetime import datetime\n"
        "def f(x):\n"
        "    try:\n"
        "        return eval(x), datetime.utcnow()\n"
        "    except:\n"
        "        return None\n",
        encoding="utf-8",
    )
    res = run_ast_grep_gate(tmp_path, targets=["src"], preset="universal")
    assert res.gate == "ast_grep:universal"
    assert res.passed is False
    joined = "\n".join(res.details)
    assert "no-py-eval-exec" in joined
    assert "no-py-naive-utcnow" in joined
    assert "no-py-bare-except" in joined


def test_ruff_changed_only_scans_only_changed_py_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    src = tmp_path / "src"
    src.mkdir()
    old_bad = src / "legacy_bad.py"
    old_bad.write_text("x = unknown_var\n", encoding="utf-8")
    new_ok = src / "changed_ok.py"
    new_ok.write_text("x = 1\n", encoding="utf-8")

    seen_cmds: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        seen_cmds.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")

    monkeypatch.setattr("gatekit.ruff_gate._find_ruff_cmd", lambda: ["ruff"])
    monkeypatch.setattr("gatekit.ruff_gate.subprocess.run", fake_run)
    monkeypatch.setattr(
        "gatekit.diff_classifier.collect_changeset",
        lambda root, base_ref=None: ChangesetResult(files=["src/changed_ok.py", "README.md"]),
    )

    res = run_ruff_gate(tmp_path, targets=["src"], select=["B", "S"], changed_only=True)
    assert res.passed is True
    assert res.skipped is False
    assert len(seen_cmds) == 1
    assert str(new_ok.resolve()) in seen_cmds[0]
    assert str(old_bad.resolve()) not in seen_cmds[0]


def test_ruff_changed_only_zero_changed_files_passes_without_skip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("x = 1\n", encoding="utf-8")

    monkeypatch.setattr("gatekit.ruff_gate._find_ruff_cmd", lambda: ["ruff"])
    monkeypatch.setattr(
        "gatekit.diff_classifier.collect_changeset",
        lambda root, base_ref=None: ChangesetResult(files=["docs/guide.md"]),
    )

    res = run_ruff_gate(tmp_path, targets=["src"], select=["B", "S"], changed_only=True)
    assert res.passed is True
    assert res.skipped is False
    assert "0 changed .py" in res.summary


def test_universal_preset_catches_urlopen_without_timeout_and_allows_timeout(tmp_path: Path):
    if find_tool_binary("ast-grep", "ast-grep", "AST_GREP_BIN") is None:
        pytest.skip("ast-grep binary not installed")
    src = tmp_path / "src"
    src.mkdir()
    (src / "net.py").write_text(
        "import urllib.request\n"
        "def bad(url):\n"
        "    return urllib.request.urlopen(url)\n"
        "def good(url):\n"
        "    return urllib.request.urlopen(url, timeout=5)\n",
        encoding="utf-8",
    )
    res = run_ast_grep_gate(tmp_path, targets=["src"], preset="universal")
    assert res.passed is False
    assert res.errors == 1
    assert any("no-py-urlopen-without-timeout" in d and ":3" in d for d in res.details)


def test_ruff_max_complexity_passes_mccabe_config_and_enables_c901(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    src = tmp_path / "src"
    src.mkdir()
    (src / "cx.py").write_text("def f(x):\n    return x\n", encoding="utf-8")

    seen_cmds: list[list[str]] = []
    monkeypatch.setattr("gatekit.ruff_gate._find_ruff_cmd", lambda: ["ruff"])
    monkeypatch.setattr(
        "gatekit.ruff_gate.subprocess.run",
        lambda cmd, **kw: (seen_cmds.append(list(cmd)) or subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")),
    )
    res = run_ruff_gate(tmp_path, targets=["src"], select=["E9", "S113"], max_complexity=10)
    assert res.passed is True
    assert "--select" in seen_cmds[0] and "C901" in seen_cmds[0][seen_cmds[0].index("--select") + 1]
    assert "lint.mccabe.max-complexity=10" in seen_cmds[0]
