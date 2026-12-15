"""Unit tests for the optional Schemathesis OpenAPI contract fuzzing gate."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from gatekit.manifest import ManifestError, validate_manifest
from gatekit.schemathesis_gate import _find_schemathesis_cmd, run_schemathesis_gate


def test_manifest_validates_schemathesis_config():
    m = validate_manifest({
        "schema_version": 1,
        "project": {"name": "api"},
        "domains": {"backend": ["backend/**"]},
        "gates": [{
            "id": "openapi-fuzz",
            "builtin": "schemathesis",
            "tier": "e2e",
            "config": {"schema": "/openapi.json", "app": "app.main:app"},
        }],
    })
    assert m["gates"][0]["optional"] is True

    with pytest.raises(ManifestError, match="schema"):
        validate_manifest({
            "schema_version": 1,
            "project": {"name": "api"},
            "domains": {"backend": ["backend/**"]},
            "gates": [{"id": "openapi-fuzz", "builtin": "schemathesis", "config": {}}],
        })


def test_find_schemathesis_cmd_user_base_and_cli_fallback(tmp_path: Path, monkeypatch):
    import sys

    monkeypatch.setattr("gatekit.audit_gates.find_tool_binary", lambda *a, **kw: None)
    sub = "Scripts" if sys.platform == "win32" else "bin"
    exe = "schemathesis.exe" if sys.platform == "win32" else "schemathesis"
    bin_path = tmp_path / sub / exe
    bin_path.parent.mkdir(parents=True)
    bin_path.write_text("", encoding="utf-8")
    monkeypatch.setattr("gatekit.schemathesis_gate.site.getuserbase", lambda: str(tmp_path))
    assert _find_schemathesis_cmd() == [str(bin_path)]

    bin_path.unlink()
    monkeypatch.setattr("gatekit.schemathesis_gate.importlib.util.find_spec", lambda name: object())
    cmd = _find_schemathesis_cmd()
    assert cmd is not None and cmd[1] == "-c" and "schemathesis.cli" in cmd[2]
    assert "-m" not in cmd


def test_schemathesis_gate_missing_binary_and_v3_asgi_invocation(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("gatekit.schemathesis_gate._find_schemathesis_cmd", lambda: None)
    assert run_schemathesis_gate(tmp_path, schema="/openapi.json", strict=False).skipped is True
    assert run_schemathesis_gate(tmp_path, schema="/openapi.json", strict=True).passed is False

    seen: list[tuple[list[str], str | None]] = []

    def fake_run(cmd, **kwargs):
        if "--version" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="schemathesis 3.39.16\n", stderr="")
        seen.append((list(cmd), kwargs.get("env", {}).get("HYPOTHESIS_DATABASE_DIRECTORY")))
        return subprocess.CompletedProcess(cmd, 0, stdout="100% passed\n", stderr="")

    monkeypatch.setattr("gatekit.schemathesis_gate._find_schemathesis_cmd", lambda: ["schemathesis"])
    monkeypatch.setattr("gatekit.schemathesis_gate.subprocess.run", fake_run)

    res = run_schemathesis_gate(
        tmp_path,
        schema="/openapi.json",
        app="app.main:app",
        base_url="http://127.0.0.1:8000",
        max_examples=15,
        extra_args=["--workers", "2"],
    )
    assert res.passed is True
    assert res.summary == "contract clean"
    argv = seen[0][0]
    assert "--app" in argv and "app.main:app" in argv
    assert "--hypothesis-max-examples" in argv and "15" in argv
    assert "--base-url" in argv and "http://127.0.0.1:8000" in argv
    assert "--experimental=openapi-3.1" in argv
    assert argv[-2:] == ["--workers", "2"]
    assert seen[0][1] is not None


def test_schemathesis_gate_v4_cli_flags(tmp_path: Path, monkeypatch):
    seen: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        if "--version" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="Schemathesis 4.1.0\n", stderr="")
        seen.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")

    monkeypatch.setattr("gatekit.schemathesis_gate._find_schemathesis_cmd", lambda: ["schemathesis"])
    monkeypatch.setattr("gatekit.schemathesis_gate.subprocess.run", fake_run)

    res = run_schemathesis_gate(
        tmp_path,
        schema="/openapi.json",
        base_url="http://127.0.0.1:8000",
        max_examples=10,
    )
    assert res.passed is True
    argv = seen[0]
    assert "--max-examples" in argv and "10" in argv
    assert "--url" in argv and "http://127.0.0.1:8000" in argv
    assert "--hypothesis-max-examples" not in argv
    assert "--experimental=openapi-3.1" not in argv
