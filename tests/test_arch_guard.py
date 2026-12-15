"""Unit tests for `builtin: "arch_guard"` (tach / import-linter / depcruise + stdlib AST SCC)."""

from __future__ import annotations

import subprocess
from pathlib import Path

from gatekit.arch_guard_gate import run_arch_guard_gate
from gatekit.builtin_gates import resolve_builtin_gate
from gatekit.gate_runner import GateRunContext
from gatekit.manifest import validate_manifest


def test_arch_guard_python_ast_catches_circular_fanout_and_forbidden_edges(tmp_path: Path):
    pkg = tmp_path / "src" / "app"
    (pkg / "models").mkdir(parents=True)
    (pkg / "api").mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "models" / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "api" / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "models" / "user.py").write_text("from app.api import routes\n", encoding="utf-8")
    (pkg / "api" / "routes.py").write_text("from app.models import user\n", encoding="utf-8")
    (pkg / "hub.py").write_text(
        "from app.models import user\nfrom app.api import routes\n",
        encoding="utf-8",
    )

    manifest = validate_manifest({
        "schema_version": 1,
        "project": {"name": "demo"},
        "domains": {"backend": ["src/**"]},
        "gates": [{
            "id": "arch",
            "builtin": "arch_guard",
            "config": {
                "engine": "python_ast",
                "targets": ["src/app"],
                "check_circular": True,
                "max_fan_out": 1,
                "forbidden_edges": [{"from": "app.models.*", "to": "app.api.*"}],
            },
        }],
    })
    g = manifest["gates"][0]
    fn = resolve_builtin_gate(g["builtin"], g["config"])
    res = fn(GateRunContext(repo_root=tmp_path, gate_id="arch", cwd=tmp_path, tmp_root=tmp_path))
    assert res.passed is False
    joined = "\n".join(res.details)
    assert "[circular_import]" in joined
    assert "[high_fan_out] app.hub" in joined
    assert "[forbidden_edge] app.models.user -> app.api.routes" in joined


def test_arch_guard_external_adapters_tach_and_depcruise(tmp_path: Path, monkeypatch):
    seen: list[list[str]] = []

    def fake_run(cmd, **kw):
        seen.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")

    monkeypatch.setattr("gatekit.arch_guard_gate.subprocess.run", fake_run)
    monkeypatch.setattr("gatekit.arch_guard_gate._find_python_cli", lambda *a: ["tach"])
    res_tach = run_arch_guard_gate(tmp_path, engine="tach")
    assert res_tach.passed is True
    assert seen[0] == ["tach", "check"]

    monkeypatch.setattr("gatekit.audit_gates._find_node_tool_cmd", lambda *a: ["depcruise"])
    res_dc = run_arch_guard_gate(tmp_path, engine="depcruise", targets=["frontend/src"])
    assert res_dc.passed is True
    assert seen[1][:3] == ["depcruise", "--output-type", "err"] and "frontend/src" in seen[1]

    # Missing external tool skips gracefully when strict=False
    monkeypatch.setattr("gatekit.arch_guard_gate._find_python_cli", lambda *a: None)
    assert run_arch_guard_gate(tmp_path, engine="import_linter", strict=False).skipped is True
    assert run_arch_guard_gate(tmp_path, engine="import_linter", strict=True).passed is False
