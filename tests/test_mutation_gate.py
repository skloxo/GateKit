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
    monkeypatch.setattr("gatekit.mutation_gate._detect_mutmut_major", lambda cmd, cwd: 2)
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


def test_mutation_gate_mutmut3_positional_and_min_score(tmp_path: Path, monkeypatch):
    seen: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        seen.append(list(cmd))
        out = (
            "🎉 pkg.mod.x_fn__mutmut_1\n"
            "🎉 pkg.mod.x_fn__mutmut_2\n"
            "🎉 pkg.mod.x_fn__mutmut_3\n"
            "🙁 pkg.mod.x_fn__mutmut_4\n"
        )
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    monkeypatch.setattr("gatekit.mutation_gate._find_mutmut_cmd", lambda: ["mutmut"])
    monkeypatch.setattr("gatekit.mutation_gate._detect_mutmut_major", lambda cmd, cwd: 3)
    monkeypatch.setattr("gatekit.mutation_gate.subprocess.run", fake_run)

    # 3/4 = 75% >= 70% -> PASS
    res_ok = run_mutation_gate(tmp_path, engine="mutmut", mutant_names=["pkg.mod.*"], max_children=4, min_score=0.70)
    assert res_ok.passed is True
    assert "killed=3/4 (75.0%" in res_ok.summary
    assert "--max-children" in seen[0] and "pkg.mod.*" in seen[0]
    assert "--paths-to-mutate" not in seen[0]

    # 3/4 = 75% < 90% -> FAIL even though mutmut 3.x returned exit 0
    res_low = run_mutation_gate(tmp_path, engine="mutmut", mutant_names=["pkg.mod.*"], min_score=0.90)
    assert res_low.passed is False
    assert res_low.errors == 1
    assert any("[survived] pkg.mod.x_fn__mutmut_4" in d for d in res_low.details)
