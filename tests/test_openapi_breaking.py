"""Unit tests for `builtin: "openapi_breaking"` (oasdiff adapter + stdlib structural fallback)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from gatekit.builtin_gates import resolve_builtin_gate
from gatekit.gate_runner import GateRunContext
from gatekit.manifest import validate_manifest
from gatekit.openapi_breaking_gate import run_openapi_breaking_gate


def test_openapi_breaking_stdlib_catches_removed_endpoint_param_and_field(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("gatekit.audit_gates.find_tool_binary", lambda *a, **kw: None)
    base = {
        "paths": {
            "/api/items": {
                "get": {
                    "parameters": [],
                    "responses": {"200": {"content": {"application/json": {"schema": {"properties": {"id": {}, "name": {}}}}}}},
                },
                "delete": {},
            },
            "/api/legacy": {"get": {}},
        }
    }
    rev = {
        "paths": {
            "/api/items": {
                "get": {
                    "parameters": [{"name": "tenant", "in": "query", "required": True}],
                    "responses": {"200": {"content": {"application/json": {"schema": {"properties": {"id": {}, "extra": {}}}}}}},
                },
            },
        }
    }
    (tmp_path / "base.json").write_text(json.dumps(base), encoding="utf-8")
    (tmp_path / "rev.json").write_text(json.dumps(rev), encoding="utf-8")

    manifest = validate_manifest({
        "schema_version": 1,
        "project": {"name": "demo"},
        "domains": {"backend": ["src/**"]},
        "gates": [{
            "id": "oas_break",
            "builtin": "openapi_breaking",
            "config": {"base_file": "base.json", "openapi_file": "rev.json"},
        }],
    })
    g = manifest["gates"][0]
    res = resolve_builtin_gate(g["builtin"], g["config"])(
        GateRunContext(repo_root=tmp_path, gate_id="oas_break", cwd=tmp_path, tmp_root=tmp_path)
    )
    assert res.passed is False
    assert res.errors == 4
    joined = "\n".join(res.details)
    assert "[endpoint-removed] /api/legacy" in joined
    assert "[endpoint-removed] DELETE /api/items" in joined
    assert "[required-param-added] GET /api/items" in joined
    assert "[response-field-removed] GET /api/items removed response field 'name'" in joined


def test_openapi_breaking_oasdiff_adapter_and_ignore_checks(tmp_path: Path, monkeypatch):
    spec = {"paths": {"/api/ok": {"get": {}}}}
    (tmp_path / "base.json").write_text(json.dumps(spec), encoding="utf-8")
    (tmp_path / "rev.json").write_text(json.dumps(spec), encoding="utf-8")

    monkeypatch.setattr("gatekit.audit_gates.find_tool_binary", lambda *a, **kw: Path("/usr/bin/oasdiff"))
    monkeypatch.setattr(
        "gatekit.openapi_breaking_gate.subprocess.run",
        lambda cmd, **kw: subprocess.CompletedProcess(
            cmd,
            1,
            stdout=json.dumps([
                {"id": "endpoint-removed", "operation": "DELETE", "path": "/api/ok", "text": "endpoint deleted"},
                {"id": "response-optional", "operation": "GET", "path": "/api/ok", "text": "optional"},
            ]),
            stderr="",
        ),
    )
    res = run_openapi_breaking_gate(
        tmp_path,
        engine="oasdiff",
        base_file="base.json",
        openapi_file="rev.json",
        ignore_checks=["response-optional"],
    )
    assert res.passed is False
    assert res.errors == 1
    assert "[endpoint-removed]" in res.details[0]

    # Missing explicit oasdiff skips cleanly when strict=False
    monkeypatch.setattr("gatekit.audit_gates.find_tool_binary", lambda *a, **kw: None)
    assert run_openapi_breaking_gate(tmp_path, engine="oasdiff", base_file="base.json", openapi_file="rev.json", strict=False).skipped is True
