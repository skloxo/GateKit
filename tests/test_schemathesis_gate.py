"""Unit tests for the optional Schemathesis OpenAPI contract fuzzing gate."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from gatekit.manifest import ManifestError, validate_manifest
from gatekit.schemathesis_gate import run_schemathesis_gate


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


def test_schemathesis_gate_missing_binary_and_asgi_invocation(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("gatekit.schemathesis_gate._find_schemathesis_cmd", lambda: None)
    assert run_schemathesis_gate(tmp_path, schema="/openapi.json", strict=False).skipped is True
    assert run_schemathesis_gate(tmp_path, schema="/openapi.json", strict=True).passed is False

    seen: list[tuple[list[str], str | None]] = []

    def fake_run(cmd, **kwargs):
        seen.append((list(cmd), kwargs.get("env", {}).get("HYPOTHESIS_DATABASE_DIRECTORY")))
        return subprocess.CompletedProcess(cmd, 0, stdout="100% passed\n", stderr="")

    monkeypatch.setattr("gatekit.schemathesis_gate._find_schemathesis_cmd", lambda: ["schemathesis"])
    monkeypatch.setattr("gatekit.schemathesis_gate.subprocess.run", fake_run)

    res = run_schemathesis_gate(tmp_path, schema="/openapi.json", app="app.main:app", max_examples=15)
    assert res.passed is True
    assert res.summary == "contract clean"
    assert "--app" in seen[0][0] and "app.main:app" in seen[0][0]
    assert "--hypothesis-max-examples" in seen[0][0] and "15" in seen[0][0]
    assert seen[0][1] is not None
