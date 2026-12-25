"""Tests for external single-binary gate adapters (#923-#927)."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from gatekit.actionlint_gate import run_actionlint_gate
from gatekit.builtin_gates import resolve_builtin_gate
from gatekit.gitleaks_gate import run_gitleaks_gate
from gatekit.lychee_gate import run_lychee_gate
from gatekit.manifest import SUPPORTED_BUILTINS
from gatekit.osv_scanner_gate import run_osv_scanner_gate
from gatekit.oxlint_gate import run_oxlint_gate


@pytest.mark.parametrize("name", ["oxlint", "osv_scanner", "gitleaks", "lychee", "actionlint"])
def test_external_builtins_registered_and_resolvable(name: str):
    assert name in SUPPORTED_BUILTINS
    runner = resolve_builtin_gate(name, {})
    assert callable(runner)


def test_oxlint_skip_and_json_parse(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("gatekit.oxlint_gate._find_oxlint_cmd", lambda: None)
    assert run_oxlint_gate(tmp_path, strict=False).skipped is True
    assert run_oxlint_gate(tmp_path, strict=True).passed is False

    (tmp_path / "src").mkdir()
    monkeypatch.setattr("gatekit.oxlint_gate._find_oxlint_cmd", lambda: ["/bin/oxlint"])
    fake_out = json.dumps({"diagnostics": [{"code": "eslint(no-unused-vars)", "filename": "src/a.ts", "message": "unused x"}]})
    monkeypatch.setattr("gatekit.oxlint_gate.subprocess.run", lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, stdout=fake_out, stderr=""))
    res = run_oxlint_gate(tmp_path, targets=["src"])
    assert res.passed is False and res.errors == 1
    assert "no-unused-vars" in res.details[0]


def test_osv_scanner_skip_and_vuln_parse(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("gatekit.audit_gates.find_tool_binary", lambda *a, **kw: None)
    assert run_osv_scanner_gate(tmp_path, strict=False).skipped is True
    assert run_osv_scanner_gate(tmp_path, strict=True).passed is False

    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr("gatekit.audit_gates.find_tool_binary", lambda *a, **kw: Path("/bin/osv-scanner"))
    fake_out = json.dumps({
        "results": [{
            "source": {"path": "package-lock.json"},
            "packages": [{"package": {"name": "lodash", "version": "4.17.15"}, "vulnerabilities": [{"id": "GHSA-1234", "summary": "Prototype Pollution"}]}],
        }]
    })
    monkeypatch.setattr("gatekit.osv_scanner_gate.subprocess.run", lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, stdout=fake_out, stderr=""))
    res = run_osv_scanner_gate(tmp_path, offline=True)
    assert res.passed is False and res.errors == 1
    assert "GHSA-1234" in res.details[0] and "lodash@4.17.15" in res.details[0]


def test_gitleaks_skip_and_redacted_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("gatekit.audit_gates.find_tool_binary", lambda *a, **kw: None)
    assert run_gitleaks_gate(tmp_path, strict=False).skipped is True
    assert run_gitleaks_gate(tmp_path, strict=True).passed is False

    monkeypatch.setattr("gatekit.audit_gates.find_tool_binary", lambda *a, **kw: Path("/bin/gitleaks"))

    def _fake_run(cmd, *a, **kw):
        assert "--redact" in cmd
        rp = Path(cmd[cmd.index("--report-path") + 1])
        rp.write_text(json.dumps([{
            "RuleID": "generic-api-key",
            "File": "config.py",
            "StartLine": 12,
            "Description": "Detected API key",
            "Secret": "SUPER_SECRET_NEVER_PRINT_12345",
        }]), encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

    monkeypatch.setattr("gatekit.gitleaks_gate.subprocess.run", _fake_run)
    res = run_gitleaks_gate(tmp_path, mode="dir")
    assert res.passed is False and res.errors == 1
    assert "SUPER_SECRET_NEVER_PRINT_12345" not in "\n".join(res.details)
    assert "generic-api-key" in res.details[0] and "redacted" in res.details[0]


def test_lychee_skip_and_broken_link_parse(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("gatekit.audit_gates.find_tool_binary", lambda *a, **kw: None)
    assert run_lychee_gate(tmp_path, strict=False).skipped is True
    assert run_lychee_gate(tmp_path, strict=True).passed is False

    (tmp_path / "README.md").write_text("[bad](./missing.md)\n", encoding="utf-8")
    monkeypatch.setattr("gatekit.audit_gates.find_tool_binary", lambda *a, **kw: Path("/bin/lychee"))
    fake_out = json.dumps({"error_map": {"README.md": [{"url": "./missing.md", "status": {"text": "File not found"}}]}})

    def _fake_run(cmd, *a, **kw):
        assert "--offline" in cmd
        return subprocess.CompletedProcess(cmd, 2, stdout=fake_out, stderr="")

    monkeypatch.setattr("gatekit.lychee_gate.subprocess.run", _fake_run)
    res = run_lychee_gate(tmp_path)
    assert res.passed is False and res.errors == 1
    assert "./missing.md" in res.details[0]


def test_actionlint_skip_and_json_parse(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("gatekit.audit_gates.find_tool_binary", lambda *a, **kw: None)
    assert run_actionlint_gate(tmp_path, strict=False).skipped is True
    assert run_actionlint_gate(tmp_path, strict=True).passed is False

    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text("name: CI\n", encoding="utf-8")
    monkeypatch.setattr("gatekit.audit_gates.find_tool_binary", lambda *a, **kw: Path("/bin/actionlint"))
    fake_out = json.dumps([{"kind": "syntax-check", "filepath": ".github/workflows/ci.yml", "line": 4, "message": "unexpected key"}])
    monkeypatch.setattr("gatekit.actionlint_gate.subprocess.run", lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, stdout=fake_out, stderr=""))
    res = run_actionlint_gate(tmp_path)
    assert res.passed is False and res.errors == 1
    assert "syntax-check" in res.details[0] and "ci.yml:4" in res.details[0]
