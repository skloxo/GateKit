"""Unit tests for the generic frontend-backend API contract cross-check gate."""

from __future__ import annotations

import json
from pathlib import Path

from gatekit.audit_gates import run_api_contract_gate, run_project_audits
from gatekit.manifest import validate_manifest


def test_api_contract_detects_phantom_and_zombie_routes(tmp_path: Path):
    fe = tmp_path / "frontend" / "src"
    fe.mkdir(parents=True)
    (fe / "users.ts").write_text(
        "export async function getUser(id: string) {\n"
        "  await fetch(`/api/users/${id}?full=1`);\n"
        "  await fetch('/api/ghost');\n"
        "}\n",
        encoding="utf-8",
    )
    openapi = {
        "paths": {
            "/api/users/{user_id}": {"get": {}},
            "/api/legacy": {"get": {}},
            "/api/health": {"get": {}},
        }
    }
    (tmp_path / "openapi.json").write_text(json.dumps(openapi), encoding="utf-8")

    manifest = validate_manifest({
        "schema_version": 1,
        "project": {"name": "demo"},
        "domains": {"frontend": ["frontend/**"]},
        "gates": [{
            "id": "api-contract",
            "builtin": "api_contract",
            "config": {
                "frontend_dir": "frontend/src",
                "openapi_file": "openapi.json",
                "ignore_paths": ["/api/health"],
            },
        }],
    })

    results = run_project_audits(tmp_path, manifest=manifest)
    res = results[0]
    assert res.gate == "api_contract"
    assert res.passed is False
    assert res.errors == 1
    assert res.warnings == 1
    assert "matched=1, phantom=1, zombie=1" in res.summary
    assert any("[phantom_call] /api/ghost" in d for d in res.details)
    assert any("[zombie_route] /api/legacy" in d for d in res.details)


def test_api_contract_passes_when_all_routes_match(tmp_path: Path):
    fe = tmp_path / "frontend" / "src"
    fe.mkdir(parents=True)
    (fe / "items.ts").write_text("fetch('/api/items');\n", encoding="utf-8")
    (tmp_path / "openapi.json").write_text(json.dumps({"paths": {"/api/items": {"get": {}}}}), encoding="utf-8")

    res = run_api_contract_gate(tmp_path, openapi_file="openapi.json")
    assert res.passed is True
    assert res.errors == 0
    assert res.warnings == 0


def test_api_contract_skips_frontend_test_files_by_default(tmp_path: Path):
    fe = tmp_path / "frontend" / "src"
    (fe / "__tests__").mkdir(parents=True)
    (fe / "items.ts").write_text("fetch('/api/items');\n", encoding="utf-8")
    (fe / "items.test.ts").write_text("fetch('/api/items/mock-id-1');\n", encoding="utf-8")
    (fe / "items.spec.tsx").write_text("fetch('/api/items/mock-spec');\n", encoding="utf-8")
    (fe / "__tests__" / "helper.ts").write_text("fetch('/api/items/mock-dir');\n", encoding="utf-8")
    (tmp_path / "openapi.json").write_text(json.dumps({"paths": {"/api/items": {"get": {}}}}), encoding="utf-8")

    res_default = run_api_contract_gate(tmp_path, openapi_file="openapi.json")
    assert res_default.passed is True
    assert res_default.errors == 0

    res_with_tests = run_api_contract_gate(tmp_path, openapi_file="openapi.json", include_tests=True)
    assert res_with_tests.passed is False
    assert res_with_tests.errors == 3


def test_api_contract_handles_openapi_cmd_timeout(tmp_path: Path, monkeypatch):
    import subprocess
    from gatekit import api_contract

    fe = tmp_path / "frontend" / "src"
    fe.mkdir(parents=True)
    (fe / "a.ts").write_text("fetch('/api/a');\n", encoding="utf-8")

    seen: list[float] = []

    def _fake_run(*_a, **kw):
        seen.append(float(kw.get("timeout", 0)))
        raise subprocess.TimeoutExpired(cmd=["fake"], timeout=kw["timeout"])

    monkeypatch.setattr(api_contract.subprocess, "run", _fake_run)
    res = run_api_contract_gate(tmp_path, openapi_cmd=["fake"], timeout_s=45.0)
    assert res.passed is False
    assert seen == [45.0]
    assert "timed out after 45s" in res.summary


def test_api_contract_detects_http_method_mismatch(tmp_path: Path):
    fe = tmp_path / "frontend" / "src"
    fe.mkdir(parents=True)
    (fe / "orders.ts").write_text(
        "export async function run(id: string) {\n"
        "  await api.get('/api/orders');\n"
        "  await api.delete('/api/orders');\n"
        "  await fetch(`/api/orders/${id}`, {\n"
        "    method: 'PUT',\n"
        "  });\n"
        "}\n",
        encoding="utf-8",
    )
    openapi = {
        "paths": {
            "/api/orders": {"get": {}, "post": {}},
            "/api/orders/{id}": {"get": {}, "patch": {}},
        }
    }
    (tmp_path / "openapi.json").write_text(json.dumps(openapi), encoding="utf-8")

    res = run_api_contract_gate(tmp_path, openapi_file="openapi.json")
    assert res.passed is False
    assert res.errors == 2
    assert "method_mismatch=2" in res.summary
    assert any("[method_mismatch] DELETE /api/orders" in d for d in res.details)
    assert any("[method_mismatch] PUT /api/orders/{}" in d for d in res.details)
