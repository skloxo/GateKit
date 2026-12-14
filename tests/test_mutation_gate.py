"""Unit tests for the opt-in mutation testing gate (mutmut / stryker)."""

from __future__ import annotations

import subprocess
from pathlib import Path

from gatekit.manifest import validate_manifest
from gatekit.mutation_gate import run_mutation_gate


def test_manifest_defaults_mutation_gate_to_optional():
    m = validate_manifest({
        "schema_version": 1,
        "project": {"name": "core"},
        "domains": {"backend": ["src/**"]},
        "gates": [{
            "id": "mut",
            "builtin": "mutation",
            "tier": "heavy",
            "config": {"engine": "mutmut", "paths_to_mutate": ["src/core.py"]},
        }],
    })
    assert m["gates"][0]["optional"] is True


def test_mutation_gate_missing_and_invocation(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("gatekit.mutation_gate._find_mutmut_cmd", lambda: None)
    assert run_mutation_gate(tmp_path, engine="mutmut", strict=False).skipped is True
    assert run_mutation_gate(tmp_path, engine="mutmut", strict=True).passed is False

    seen: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        seen.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="all mutants killed\n", stderr="")

    monkeypatch.setattr("gatekit.mutation_gate._find_mutmut_cmd", lambda: ["mutmut"])
    monkeypatch.setattr("gatekit.mutation_gate.subprocess.run", fake_run)
    res = run_mutation_gate(tmp_path, engine="mutmut", paths_to_mutate=["src/a.py"])
    assert res.passed is True
    assert res.gate == "mutation:mutmut"
    assert "--paths-to-mutate" in seen[0] and "src/a.py" in seen[0]

    monkeypatch.setattr("gatekit.mutation_gate._find_stryker_cmd", lambda root: ["stryker"])
    res_js = run_mutation_gate(tmp_path, engine="stryker", paths_to_mutate=["src/a.ts"])
    assert res_js.passed is True
    assert res_js.gate == "mutation:stryker"
    assert "--mutate" in seen[1] and "src/a.ts" in seen[1]
