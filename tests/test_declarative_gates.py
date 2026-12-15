"""Tests for #638 declarative builtin_gates & audit_gates in gate_manifest.json."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from gatekit.audit_gates import run_knip_gate, run_project_audits, run_shacl_gate
from gatekit.builtin_gates import check_code_bloat, check_i18n_parity
from gatekit.cli import main as cli_main
from gatekit.manifest import ManifestError, validate_manifest
from gatekit.scheduler import run_gates_parallel


def _base_manifest(gates: list[dict]) -> dict:
    return {
        "schema_version": 1,
        "project": {"name": "demo-app", "stack": "pure_python"},
        "domains": {"backend": ["src/**"], "docs_only": ["docs/**"]},
        "full_triggers": ["gate_manifest.json"],
        "gates": gates,
    }


def test_manifest_validates_builtin_and_cmd_mutual_exclusion():
    m = validate_manifest(
        _base_manifest([
            {"id": "secrets", "builtin": "secrets_guard"},
            {"id": "bloat", "builtin": "code_bloat", "config": {"hard_cap": 250}},
        ])
    )
    assert m["gates"][0]["tier"] == "static"
    assert m["gates"][0]["cmd"] is None
    assert m["gates"][0]["builtin"] == "secrets_guard"

    with pytest.raises(ManifestError, match="cannot specify both"):
        validate_manifest(_base_manifest([{"id": "x", "cmd": ["echo"], "builtin": "secrets_guard"}]))

    with pytest.raises(ManifestError, match="must specify either"):
        validate_manifest(_base_manifest([{"id": "x"}]))

    with pytest.raises(ManifestError, match="builtin invalid"):
        validate_manifest(_base_manifest([{"id": "x", "builtin": "unknown_gate"}]))

    with pytest.raises(ManifestError, match="primary_file"):
        validate_manifest(_base_manifest([{"id": "i18n", "builtin": "i18n_parity", "config": {}}]))

    with pytest.raises(ManifestError, match="data_ttl"):
        validate_manifest(_base_manifest([{"id": "sh", "builtin": "shacl", "config": {"shapes_ttl": "s.ttl"}}]))


def test_i18n_parity_json_and_empty_guard(tmp_path: Path):
    zh = tmp_path / "zh.json"
    en = tmp_path / "en.json"
    zh.write_text(json.dumps({"common": {"ok": "确认", "cancel": "取消"}}), encoding="utf-8")
    en.write_text(json.dumps({"common": {"ok": "OK", "cancel": "Cancel"}}), encoding="utf-8")
    ok, _, meta = check_i18n_parity(zh, en)
    assert ok and meta["i18n_keys"] == 2

    en.write_text(json.dumps({"common": {"ok": "OK"}}), encoding="utf-8")
    ok2, _, meta2 = check_i18n_parity(zh, en)
    assert not ok2 and meta2["diff_count"] == 1

    # Empty JSON must NOT false-pass
    zh.write_text("{}", encoding="utf-8")
    en.write_text("{}", encoding="utf-8")
    ok3, msg3, _ = check_i18n_parity(zh, en)
    assert not ok3 and "未提取" in msg3


def test_code_bloat_external_ratchet_file(tmp_path: Path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "legacy.py").write_text("a = 1\n" * 320, encoding="utf-8")
    ratchet_file = tmp_path / "bloat_ratchet.json"
    ratchet_file.write_text(json.dumps({"src/legacy.py": 325}), encoding="utf-8")

    ok, _, meta = check_code_bloat(tmp_path, [src], ratchet="bloat_ratchet.json")
    assert ok and meta["hard_failures"] == 0

    ok_missing, msg, _ = check_code_bloat(tmp_path, [src], ratchet="no_such_ratchet.json")
    assert not ok_missing and "缺失" in msg


def test_scheduler_runs_declarative_builtins_and_graceful_skip(tmp_path: Path):
    src = tmp_path / "src"
    src.mkdir()
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (src / "app.py").write_text("x = 1\n", encoding="utf-8")

    manifest = validate_manifest(
        _base_manifest([
            {"id": "bloat", "builtin": "code_bloat"},
            {"id": "secrets", "builtin": "secrets_guard"},
            {"id": "ast", "builtin": "ast_grep"},
            {"id": "knip", "builtin": "knip"},
            {"id": "jscpd", "builtin": "jscpd"},
        ])
    )
    sched = run_gates_parallel(manifest["gates"], tmp_path, serial=True)
    assert sched.all_passed is True
    assert sched.fail_fast_triggered is False
    by_id = {r.id: r for r in sched.results}
    assert by_id["bloat"].passed and not by_id["bloat"].skipped
    assert by_id["secrets"].passed and not by_id["secrets"].skipped
    assert by_id["ast"].passed and by_id["ast"].skipped
    assert by_id["knip"].passed and by_id["knip"].skipped
    assert by_id["jscpd"].passed and by_id["jscpd"].skipped

    # Strict mode upgrades missing config/tools from SKIP to FAIL
    sched_strict = run_gates_parallel(manifest["gates"], tmp_path, serial=True, strict=True)
    assert sched_strict.all_passed is False
    strict_by_id = {r.id: r for r in sched_strict.results}
    assert not strict_by_id["ast"].passed and not strict_by_id["ast"].skipped


def test_shacl_explicit_missing_shapes_fails_and_knip_skips(tmp_path: Path):
    res = run_shacl_gate(tmp_path / "data.ttl", tmp_path / "missing_shapes.ttl", explicit_shapes=True)
    assert not res.passed and not res.skipped

    knip_res = run_knip_gate(tmp_path)
    assert knip_res.passed and knip_res.skipped

    knip_strict = run_knip_gate(tmp_path, strict=True)
    assert not knip_strict.passed and not knip_strict.skipped


def test_audit_cli_reads_manifest_and_json_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    manifest_data = _base_manifest([
        {"id": "ast", "builtin": "ast_grep"},
        {"id": "knip", "builtin": "knip"},
        {"id": "jscpd", "builtin": "jscpd"},
    ])
    (tmp_path / "gate_manifest.json").write_text(json.dumps(manifest_data), encoding="utf-8")

    rc = cli_main(["audit", "--repo", str(tmp_path), "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["passed"] is True
    assert [g["gate"] for g in out["gates"]] == ["ast_grep", "knip", "jscpd"]

    # Strict audit fails when configs are absent
    rc_strict = cli_main(["audit", "--repo", str(tmp_path), "--strict", "--json"])
    assert rc_strict == 1
    out_strict = json.loads(capsys.readouterr().out)
    assert out_strict["passed"] is False

    # Direct API check with manifest
    api_res = run_project_audits(tmp_path, manifest=validate_manifest(manifest_data))
    assert len(api_res) == 3


def test_cli_version_flag(capsys: pytest.CaptureFixture[str]):
    from pathlib import Path
    from gatekit import __version__, read_local_version

    repo_root = Path(__file__).resolve().parents[1]
    assert __version__ == read_local_version(repo_root, "pyproject.toml", "project.version")

    with pytest.raises(SystemExit) as exc:
        cli_main(["--version"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert f"gatekit {__version__}" in out


def test_tree_fingerprint_is_commit_invariant(tmp_path: Path):
    import subprocess
    from gatekit import compute_tree_fingerprint, find_git_executable

    git = find_git_executable()
    subprocess.run([git, "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run([git, "config", "user.email", "t@example.com"], cwd=tmp_path, check=True)
    subprocess.run([git, "config", "user.name", "Test"], cwd=tmp_path, check=True)
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run([git, "add", "app.py"], cwd=tmp_path, check=True)
    subprocess.run([git, "commit", "-m", "init"], cwd=tmp_path, check=True, capture_output=True)

    # Edit file, compute fingerprint BEFORE commit, then commit without changing file bytes
    (tmp_path / "app.py").write_text("x = 2\n", encoding="utf-8")
    fp_before_commit = compute_tree_fingerprint(tmp_path)
    subprocess.run([git, "add", "app.py"], cwd=tmp_path, check=True)
    subprocess.run([git, "commit", "-m", "update"], cwd=tmp_path, check=True, capture_output=True)
    fp_after_commit = compute_tree_fingerprint(tmp_path)
    assert fp_before_commit == fp_after_commit


def test_ast_grep_invalid_yaml_fails_instead_of_silent_pass(tmp_path: Path):
    from gatekit.audit_gates import find_tool_binary, run_ast_grep_gate

    if find_tool_binary("ast-grep", "ast-grep", "AST_GREP_BIN") is None:
        pytest.skip("ast-grep binary not installed")
    rules = tmp_path / "rules"
    rules.mkdir()
    (tmp_path / "sgconfig.yml").write_text("ruleDirs:\n  - rules\n", encoding="utf-8")
    (rules / "broken.yml").write_text("id: broken\nrule: [invalid_yaml\n", encoding="utf-8")
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")

    res = run_ast_grep_gate(tmp_path, targets=["."])
    assert res.passed is False and not res.skipped


def test_projects_json_discovery_and_workspace_root_resolution(tmp_path: Path):
    from gatekit.release_guard import discover_projects_json, drift_watch

    ws = tmp_path / "ws"
    reg = ws / ".agents" / "gatekit" / "projects.json"
    reg.parent.mkdir(parents=True)
    sub = ws / "coding" / "demo"
    sub.mkdir(parents=True)
    reg.write_text(
        json.dumps({"projects": [{"name": "demo", "path": "coding/demo"}, {"name": "gone", "path": "coding/gone"}]}),
        encoding="utf-8",
    )
    found = discover_projects_json(start_dir=sub)
    assert found == reg.resolve()

    rep = drift_watch(reg)
    by_name = {e.name: e for e in rep.entries}
    assert by_name["demo"].status != "missing_repo"
    assert by_name["gone"].status == "missing_repo"
    assert by_name["gone"].has_drift is True
    assert rep.any_drift is True


def test_dynamic_pyproject_version_fallback_and_wsl_cache_path(tmp_path: Path):
    from gatekit.manifest import read_local_version
    from gatekit.scheduler import GateSpec, _build_gate_runtime

    (tmp_path / "pyproject.toml").write_text('[project]\nname = "vk"\ndynamic = ["version"]\n', encoding="utf-8")
    (tmp_path / "package.json").write_text('{"name": "vk", "version": "0.4.9"}\n', encoding="utf-8")
    assert read_local_version(tmp_path, "pyproject.toml", "project.version") == "0.4.9"

    spec = GateSpec(
        id="wsl_pytest",
        cmd=["wsl", "-d", "Ubuntu", "pytest", "tests"],
        isolated_pytest_cache=True,
        isolated_hypothesis=True,
    )
    ctx, cmd_exec, inj = _build_gate_runtime(spec, tmp_path, tmp_path / "tmp")
    assert cmd_exec is not None
    assert any(arg.startswith("cache_dir=/tmp/gatekit_pytest_") for arg in cmd_exec)
    assert inj["HYPOTHESIS_DATABASE_DIRECTORY"].startswith("/tmp/gatekit_hyp_")


def test_verify_prints_failed_gate_tail_and_verbose(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    import subprocess
    from gatekit import find_git_executable

    git = find_git_executable()
    subprocess.run([git, "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run([git, "config", "user.email", "t@example.com"], cwd=tmp_path, check=True)
    subprocess.run([git, "config", "user.name", "T"], cwd=tmp_path, check=True)

    manifest = {
        "schema_version": 1,
        "project": {"name": "faildemo", "stack": "pure_python", "version_file": "pyproject.toml", "version_field": "project.version"},
        "domains": {"backend": ["**"]},
        "gates": [
            {
                "id": "fail_gate",
                "tier": "static",
                "domains": ["*"],
                "cmd": ["python", "-c", "import sys; print('\\n'.join(f'line_{i}' for i in range(1, 26))); sys.exit(1)"],
            }
        ],
    }
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "faildemo"\nversion = "0.1.0"\n', encoding="utf-8")
    (tmp_path / "gate_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    rc = cli_main(["verify", "--repo", str(tmp_path), "--full"])
    assert rc == 1
    out_tail = capsys.readouterr().out
    assert "showing tail; pass --verbose for full output" in out_tail
    assert "line_25" in out_tail
    assert "line_1\n" not in out_tail

    rc_v = cli_main(["verify", "--repo", str(tmp_path), "--full", "--verbose"])
    assert rc_v == 1
    out_full = capsys.readouterr().out
    assert "showing tail" not in out_full
    assert "line_1" in out_full
    assert "line_25" in out_full


def test_audit_and_runner_resolve_symlink_or_junction_realpath(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import os
    import subprocess
    from gatekit.audit_gates import run_knip_gate
    from gatekit.gate_runner import GateSpec, _build_gate_runtime

    real_dir = tmp_path / "RealRepo"
    (real_dir / "frontend").mkdir(parents=True)
    (real_dir / "frontend" / "knip.json").write_text('{"entry": ["src/index.ts"]}', encoding="utf-8")
    link_dir = tmp_path / "LinkRepo"
    try:
        os.symlink(real_dir, link_dir, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks require elevated privileges on this Windows host")

    captured_cwds: list[str] = []

    def fake_run(cmd, **kwargs):
        captured_cwds.append(kwargs.get("cwd", ""))
        return subprocess.CompletedProcess(cmd, 0, stdout='{"files": [], "issues": []}', stderr="")

    monkeypatch.setattr("gatekit.audit_gates._find_node_tool_cmd", lambda *a, **k: ["knip"])
    monkeypatch.setattr("gatekit.audit_gates.subprocess.run", fake_run)

    res = run_knip_gate(link_dir)
    assert res.passed is True
    assert captured_cwds == [str((real_dir / "frontend").resolve())]

    ctx, _, _ = _build_gate_runtime(GateSpec(id="g", cmd=["echo"]), link_dir, tmp_path / "tmp")
    assert ctx.repo_root == real_dir.resolve()
    assert ctx.cwd == real_dir.resolve()


def test_auto_pytest_xdist_injection_and_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from gatekit.gate_runner import GateSpec, _build_gate_runtime

    spec = GateSpec(id="pt", cmd=["python", "-m", "pytest", "tests"], auto_pytest_xdist=True)

    monkeypatch.setattr("gatekit.gate_runner.importlib.util.find_spec", lambda name: object() if name == "xdist" else None)
    _, cmd_with, _ = _build_gate_runtime(spec, tmp_path, tmp_path / "tmp1")
    assert cmd_with is not None and "-n" in cmd_with

    monkeypatch.setattr("gatekit.gate_runner.importlib.util.find_spec", lambda name: None)
    _, cmd_without, _ = _build_gate_runtime(spec, tmp_path, tmp_path / "tmp2")
    assert cmd_without is not None and "-n" not in cmd_without

    spec_explicit = GateSpec(id="pt2", cmd=["python", "-m", "pytest", "-n", "2", "tests"], auto_pytest_xdist=True)
    monkeypatch.setattr("gatekit.gate_runner.importlib.util.find_spec", lambda name: object())
    _, cmd_exp, _ = _build_gate_runtime(spec_explicit, tmp_path, tmp_path / "tmp3")
    assert cmd_exp is not None and cmd_exp.count("-n") == 1


def test_recommended_pytest_workers_caps_high_core_hosts(monkeypatch: pytest.MonkeyPatch):
    from gatekit.gate_runner import recommended_pytest_workers

    monkeypatch.setattr("gatekit.gate_runner.os.cpu_count", lambda: 32)
    monkeypatch.setattr("gatekit.gate_runner.sys.platform", "win32")
    assert recommended_pytest_workers(parallel=True) == 4
    assert recommended_pytest_workers(parallel=False) == 6

    monkeypatch.setattr("gatekit.gate_runner.sys.platform", "linux")
    assert recommended_pytest_workers(parallel=True) == 8
    assert recommended_pytest_workers(parallel=False) == 16
    assert recommended_pytest_workers(parallel=True, concurrent_gates=2) == 4
    assert recommended_pytest_workers(parallel=True, concurrent_gates=2, max_workers_cap=10) == 10

    monkeypatch.setattr("gatekit.gate_runner.os.cpu_count", lambda: 20)
    monkeypatch.setattr("gatekit.gate_runner.sys.platform", "win32")
    assert recommended_pytest_workers(parallel=True, concurrent_gates=2) == 2
    assert recommended_pytest_workers(parallel=True, concurrent_gates=2, max_workers_cap=8) == 8
    assert recommended_pytest_workers(parallel=True, concurrent_gates=3, max_workers_cap=10) == 6


def test_xdist_workers_and_scheduler_tier_budgeting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from gatekit.gate_runner import GateSpec, _build_gate_runtime
    from gatekit.scheduler import run_gates_parallel

    monkeypatch.setattr("gatekit.gate_runner.os.cpu_count", lambda: 20)
    monkeypatch.setattr("gatekit.gate_runner.sys.platform", "win32")
    monkeypatch.setattr("gatekit.gate_runner.importlib.util.find_spec", lambda name: object() if name == "xdist" else None)

    spec_fixed = GateSpec(id="pt_fixed", cmd=["python", "-m", "pytest", "tests"], xdist_workers=7)
    _, cmd_fixed, _ = _build_gate_runtime(spec_fixed, tmp_path, tmp_path / "t1")
    assert cmd_fixed is not None and cmd_fixed[-2:] == ["-n", "7"]

    spec_cap = GateSpec(
        id="pt_cap",
        cmd=["python", "-m", "pytest", "tests"],
        auto_pytest_xdist=True,
        xdist_max_workers=10,
    )
    _, cmd_cap, _ = _build_gate_runtime(spec_cap, tmp_path, tmp_path / "t2", concurrent_xdist_gates=2)
    assert cmd_cap is not None and cmd_cap[-2:] == ["-n", "10"]

    g1 = GateSpec(id="p1", tier="heavy", cmd=["python", "-c", "print('ok')"], auto_pytest_xdist=True)
    g2 = GateSpec(id="p2", tier="heavy", cmd=["python", "-c", "print('ok')"], auto_pytest_xdist=True)
    sched = run_gates_parallel([g1, g2], tmp_path, max_workers=4)
    assert sched.all_passed is True
    for r in sched.results:
        assert r.cmd_executed is not None and r.cmd_executed[-2:] == ["-n", "2"]


def test_vulture_builtin_gate_resolves_and_forwards_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from gatekit.audit_gates import AuditGateResult
    from gatekit.builtin_gates import resolve_builtin_gate
    from gatekit.gate_runner import GateRunContext

    captured: dict[str, object] = {}

    def fake_vulture(repo_root, *, targets=None, min_confidence=80, ignore_names=None, strict=False):
        captured.update(
            repo_root=repo_root,
            targets=targets,
            min_confidence=min_confidence,
            ignore_names=ignore_names,
            strict=strict,
        )
        return AuditGateResult(gate="vulture", passed=True, summary="clean")

    monkeypatch.setattr("gatekit.audit_gates.run_vulture_gate", fake_vulture)
    fn = resolve_builtin_gate(
        "vulture",
        {"targets": ["src"], "min_confidence": 85, "ignore_names": ["_*"]},
        strict=True,
    )
    ctx = GateRunContext(gate_id="vulture", repo_root=tmp_path, cwd=tmp_path, tmp_root=tmp_path / "tmp")
    res = fn(ctx)
    assert res.passed is True
    assert captured == {
        "repo_root": tmp_path,
        "targets": ["src"],
        "min_confidence": 85,
        "ignore_names": ["_*"],
        "strict": True,
    }


def test_git_safe_directory_flags_and_doctor_warning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import subprocess
    from gatekit.diff_classifier import _run_git as dc_git
    from gatekit.doctor import run_doctor
    from gatekit.release_guard import _run_git as rg_git
    from gatekit.stamp import _run_git_bytes as st_git

    seen_cmds: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        seen_cmds.append(list(cmd))
        if "rev-parse" in cmd and "--git-dir" in cmd:
            return subprocess.CompletedProcess(cmd, 128, stdout="", stderr="fatal: detected dubious ownership in repository")
        return subprocess.CompletedProcess(cmd, 0, stdout=b"" if not kwargs.get("text") else "", stderr=b"" if not kwargs.get("text") else "")

    monkeypatch.setattr("gatekit.git_utils.subprocess.run", fake_run)
    monkeypatch.setattr("gatekit.doctor.subprocess.run", fake_run)

    dc_git(tmp_path, ["status"])
    rg_git(tmp_path, ["status"])
    st_git(tmp_path, ["status"])
    assert all("safe.directory=*" in cmd for cmd in seen_cmds)

    (tmp_path / ".git").mkdir()
    rep = run_doctor(tmp_path)
    safe_checks = [c for c in rep.checks if c.name == "git-safe-directory"]
    assert len(safe_checks) == 1
    assert safe_checks[0].status == "warn"
    assert "safe.directory" in safe_checks[0].detail


def test_run_knip_gate_folds_summary_by_type(tmp_path: Path, monkeypatch):
    import subprocess
    from gatekit.audit_gates import run_knip_gate

    (tmp_path / "package.json").write_text('{"name":"web","version":"1.0.0"}\n', encoding="utf-8")
    (tmp_path / "knip.json").write_text('{"ignore":["public/**"]}\n', encoding="utf-8")
    payload = {
        "files": ["src/dead.ts"],
        "issues": [
            {
                "file": "src/a.ts",
                "exports": [{"name": "foo"}, {"name": "bar"}],
                "dependencies": [{"name": "unused-pkg"}],
            }
        ],
    }

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, stdout=json.dumps(payload), stderr="")

    monkeypatch.setattr("gatekit.audit_gates.shutil.which", lambda name: name)
    monkeypatch.setattr("gatekit.audit_gates.subprocess.run", fake_run)

    res = run_knip_gate(tmp_path)
    assert res.passed is False
    assert res.errors == 4
    assert res.summary == "files=1, exports=2, dependencies=1"
