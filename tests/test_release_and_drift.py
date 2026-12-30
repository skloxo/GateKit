"""Tests for C3/C5 version normalization, QA stamp, release guard, drift watch, and doctor."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from gatekit import (
    compute_tree_fingerprint,
    drift_watch,
    format_tag,
    normalize_version,
    read_qa_stamp,
    run_doctor,
    verify_qa_stamp,
    verify_release_readiness,
    write_qa_stamp,
)
from gatekit.cli import main as cli_main

from test_gatekit import _HealthServer, _base_manifest, _git, _init_git_repo


def test_c5_double_v_version_normalization():
    assert normalize_version("v0.2.57") == "0.2.57"
    assert normalize_version("vv0.2.57") == "0.2.57"
    assert normalize_version("V0.2.57") == "0.2.57"
    assert normalize_version("0.2.57") == "0.2.57"
    assert format_tag("v0.2.57") == "v0.2.57"
    assert format_tag("vv0.2.57") == "v0.2.57"
    assert format_tag("0.2.57") == "v0.2.57"


def test_c5_qa_stamp_fingerprint_freshness_and_mode_coverage(tmp_path: Path):
    repo = _init_git_repo(tmp_path)

    summary_file = repo / "reports" / "summary.json"
    summary_file.parent.mkdir(parents=True, exist_ok=True)
    summary_file.write_text(json.dumps({"existing_key": 42}), encoding="utf-8")

    fp1 = compute_tree_fingerprint(repo)
    now = 1_700_000_000.0
    write_qa_stamp(
        repo,
        mode="docs_only",
        domains=["docs_only"],
        all_passed=True,
        version="v0.2.57",
        generated_ts=now,
    )

    saved = json.loads(summary_file.read_text(encoding="utf-8"))
    assert saved["existing_key"] == 42
    assert read_qa_stamp(repo)["tree_fingerprint"] == fp1

    ok_res = verify_qa_stamp(
        repo, max_age_s=1800, required_mode="docs_only", required_domains=["docs_only"], now_ts=now + 60
    )
    assert ok_res.ok is True

    cov_res = verify_qa_stamp(
        repo, max_age_s=1800, required_mode="backend", required_domains=["backend"], now_ts=now + 60
    )
    assert cov_res.ok is False
    assert any("does not cover" in e for e in cov_res.errors)

    stale_res = verify_qa_stamp(
        repo, max_age_s=1800, required_mode="docs_only", required_domains=["docs_only"], now_ts=now + 1900
    )
    assert stale_res.ok is False
    assert any("expired" in e for e in stale_res.errors)

    (repo / "README.md").write_text("# Edited after QA\n", encoding="utf-8")
    fp_res = verify_qa_stamp(
        repo, max_age_s=1800, required_mode="docs_only", required_domains=["docs_only"], now_ts=now + 60
    )
    assert fp_res.ok is False
    assert any("tree_fingerprint mismatch" in e for e in fp_res.errors)

    ufile = repo / "backend" / "app" / "temp_untracked.py"
    ufile.write_text("v1\n", encoding="utf-8")
    fp_u1 = compute_tree_fingerprint(repo)
    ufile.write_text("v2\n", encoding="utf-8")
    fp_u2 = compute_tree_fingerprint(repo)
    assert fp_u1 != fp_u2


def test_c3_c5_release_guard_dirty_tree_docs_only_and_artifact_freshness(tmp_path: Path):
    repo = _init_git_repo(tmp_path, version="v0.2.58", tag="v0.2.57")

    freshness = [
        {
            "name": "manual_html",
            "sources": ["docs/guide.md"],
            "artifacts": ["frontend/public/readme.html"],
        }
    ]

    with _HealthServer({"version": "v0.2.57"}) as srv:
        manifest = _base_manifest(health_url=srv.url, freshness=freshness)
        (repo / "gate_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        _git(repo, "add", "gate_manifest.json")
        _git(repo, "commit", "-m", "update manifest with health_url")
        _git(repo, "tag", "-f", "v0.2.57")

        src = repo / "docs" / "guide.md"
        art = repo / "frontend" / "public" / "readme.html"
        src.write_text("guide v3\n", encoding="utf-8")
        _git(repo, "add", "docs/guide.md")
        _git(repo, "commit", "-m", "update guide only")
        now_t = time.time()
        os.utime(art, (now_t - 100, now_t - 100))
        os.utime(src, (now_t, now_t))

        write_qa_stamp(repo, mode="docs_only", domains=["docs_only"], all_passed=True, version="v0.2.58")
        stale_art_res = verify_release_readiness(repo, docs_only=True)
        assert stale_art_res.ok is False
        assert any("stale artifact" in e for e in stale_art_res.errors)

        os.utime(art, (now_t + 10, now_t + 10))
        ok_docs_res = verify_release_readiness(repo, docs_only=True)
        assert ok_docs_res.ok is True, ok_docs_res.errors
        assert ok_docs_res.live_version == "0.2.57"
        assert ok_docs_res.live_tag == "v0.2.57"

        (repo / "README.md").write_text("dirty change\n", encoding="utf-8")
        write_qa_stamp(repo, mode="docs_only", domains=["docs_only"], all_passed=True, version="v0.2.58")
        dirty_res = verify_release_readiness(repo, docs_only=True, allow_dirty=False)
        assert dirty_res.ok is False
        assert any("Dirty working tree" in e for e in dirty_res.errors)

        allow_dirty_res = verify_release_readiness(repo, docs_only=True, allow_dirty=True)
        assert allow_dirty_res.ok is True, allow_dirty_res.errors

        (repo / "backend" / "app" / "main.py").write_text("x = 99\n", encoding="utf-8")
        write_qa_stamp(repo, mode="full", domains=["backend", "frontend", "docs_only"], all_passed=True, version="v0.2.58")
        code_in_docs = verify_release_readiness(repo, docs_only=True, allow_dirty=True)
        assert code_in_docs.ok is False
        assert any("--docs-only rejected" in e for e in code_in_docs.errors)


def test_c5_health_unreachable_requires_offline_ok(tmp_path: Path):
    repo = _init_git_repo(tmp_path)
    manifest = _base_manifest(health_url="http://127.0.0.1:1/unreachable")
    manifest["release"]["health_timeout_s"] = 1.0
    (repo / "gate_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    _git(repo, "add", "gate_manifest.json")
    _git(repo, "commit", "-m", "bad health url")
    _git(repo, "tag", "-f", "v0.2.57")

    write_qa_stamp(repo, mode="full", domains=["backend", "frontend", "docs_only"], all_passed=True, version="v0.2.57")
    res_fail = verify_release_readiness(repo, offline_ok=False)
    assert res_fail.ok is False
    assert any("unreachable" in e for e in res_fail.errors)

    res_ok = verify_release_readiness(repo, offline_ok=True)
    assert res_ok.ok is True, res_ok.errors


def test_drift_watch_and_cli_exit_codes(tmp_path: Path):
    repo = _init_git_repo(tmp_path, version="v0.2.57", tag="v0.2.57")
    with _HealthServer({"version": "v0.2.57"}) as srv:
        manifest = _base_manifest(health_url=srv.url)
        (repo / "gate_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        _git(repo, "add", "gate_manifest.json")
        _git(repo, "commit", "-m", "set health url")
        _git(repo, "tag", "-f", "v0.2.57")

        projects_file = tmp_path / "projects.json"
        projects_file.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "workspace_root": str(tmp_path),
                    "projects": [{"name": "demo", "path": "repo"}],
                }
            ),
            encoding="utf-8",
        )

        rep_clean = drift_watch(projects_file)
        assert rep_clean.any_drift is False
        assert rep_clean.entries[0].status == "in_sync"
        assert cli_main(["drift-watch", "--projects", str(projects_file), "--fail-on-drift"]) == 0

        (repo / "backend" / "app" / "main.py").write_text("x = 123\n", encoding="utf-8")
        _git(repo, "add", "backend/app/main.py")
        _git(repo, "commit", "-m", "unreleased feature")

        rep_drift = drift_watch(projects_file)
        assert rep_drift.any_drift is True
        assert rep_drift.entries[0].commits_ahead == 1
        assert rep_drift.entries[0].status == "unreleased_changes"
        assert cli_main(["drift-watch", "--projects", str(projects_file)]) == 0
        assert cli_main(["drift-watch", "--projects", str(projects_file), "--fail-on-drift"]) == 2

        assert cli_main(["verify", "--repo", str(repo), "--auto"]) == 0
        assert cli_main(["release-check", "--repo", str(repo)]) == 0
        assert cli_main(["release-check", "--repo", str(repo), "--docs-only"]) == 1


def test_doctor_reports_core_checks_and_cli_json(tmp_path: Path, capsys):
    rep = run_doctor(tmp_path)
    assert rep.ok is True
    names = {c.name for c in rep.checks}
    assert {"python", "gatekit", "git", "ast-grep", "open-ontologies", "knip", "jscpd", "antigravity-hook"}.issubset(names)

    rc = cli_main(["doctor", "--repo", str(tmp_path), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True


def test_doctor_checks_path_metadata_drift_and_runtime_perf(tmp_path: Path, monkeypatch):
    import gatekit
    from importlib import metadata as importlib_metadata

    monkeypatch.setattr(gatekit, "__version__", "9.9.9")
    monkeypatch.setattr(importlib_metadata, "version", lambda name: "0.0.1")
    monkeypatch.setattr("gatekit.doctor.shutil.which", lambda name: None if name == "gatekit" else f"/usr/bin/{name}")

    rep = run_doctor(tmp_path)
    by_name = {c.name: c for c in rep.checks}
    assert by_name["gatekit-path"].status == "warn"
    assert "not on PATH" in by_name["gatekit-path"].detail
    assert by_name["dist-metadata"].status == "warn"
    assert "metadata=0.0.1 != source=9.9.9" in by_name["dist-metadata"].detail
    assert by_name["runtime-perf"].status == "ok"


def test_doctor_accepts_windows_scripts_dir_on_path(tmp_path: Path, monkeypatch):
    py_dir = tmp_path / "Python311"
    scripts_dir = py_dir / "Scripts"
    scripts_dir.mkdir(parents=True)
    fake_py = py_dir / "python.exe"
    fake_gk = scripts_dir / "gatekit.exe"
    fake_py.write_text("", encoding="utf-8")
    fake_gk.write_text("", encoding="utf-8")

    monkeypatch.setattr("gatekit.doctor.sys.platform", "win32")
    monkeypatch.setattr("gatekit.doctor.sys.executable", str(fake_py))
    monkeypatch.setattr("gatekit.doctor.shutil.which", lambda name: str(fake_gk) if name == "gatekit" else None)

    rep = run_doctor(tmp_path)
    by_name = {c.name: c for c in rep.checks}
    assert by_name["gatekit-path"].status == "ok"


def test_drift_watch_missing_tag_falls_back_to_version_commit(tmp_path: Path):
    repo = _init_git_repo(tmp_path, version="v0.2.57", tag="v0.2.57")
    with _HealthServer({"version": "v0.2.58"}) as srv:
        manifest = _base_manifest(health_url=srv.url)
        (repo / "gate_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        (repo / "version.json").write_text(json.dumps({"version": "0.2.58"}), encoding="utf-8")
        (repo / "backend" / "app" / "main.py").write_text("x = 2\n", encoding="utf-8")
        (repo / "frontend" / "src" / "app.ts").write_text("export const a = 2;\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "release v0.2.58 without tag")

        projects_file = tmp_path / "projects.json"
        projects_file.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "workspace_root": str(tmp_path),
                    "projects": [{"name": "demo", "path": "repo"}],
                }
            ),
            encoding="utf-8",
        )

        rep = drift_watch(projects_file)
        entry = rep.entries[0]
        assert rep.any_drift is False
        assert entry.has_drift is False
        assert entry.status == "synced_missing_tag"
        assert entry.commits_ahead == 0
        assert "missing_tag=v0.2.58" in entry.note

        # Subsequent backend-only commit should restore single-domain routing (not full)
        (repo / "backend" / "app" / "main.py").write_text("x = 3\n", encoding="utf-8")
        _git(repo, "add", "backend/app/main.py")
        _git(repo, "commit", "-m", "fix backend only")

        from gatekit.diff_classifier import classify_repo

        cls = classify_repo(repo)
        assert cls.mode == "backend"
        assert cls.domains == ["backend"]
        assert cls.base_ref != "v0.2.57"

        rep_after = drift_watch(projects_file)
        entry_after = rep_after.entries[0]
        assert rep_after.any_drift is True
        assert entry_after.status == "unreleased_changes"
        assert entry_after.commits_ahead == 1

        write_qa_stamp(repo, mode="backend", domains=["backend"], all_passed=True, version="v0.2.58")
        rel_res = verify_release_readiness(repo)
        assert rel_res.ok is True, rel_res.errors
        assert rel_res.base_ref != "v0.2.57"
        assert any("version_file commit" in w for w in rel_res.warnings)


def test_doctor_detects_antigravity_hook_drift(tmp_path: Path, monkeypatch):
    from gatekit.hook_installer import PLUGIN_NAME

    fake_home = tmp_path / "home"
    plugin_dir = fake_home / ".gemini" / "config" / "plugins" / PLUGIN_NAME
    scripts_dir = plugin_dir / "scripts"
    scripts_dir.mkdir(parents=True)
    (plugin_dir / "hooks.json").write_text("{}", encoding="utf-8")
    (scripts_dir / "ast_guard_hook.py").write_text("# stale copy\n", encoding="utf-8")
    monkeypatch.setattr("gatekit.doctor.Path.home", classmethod(lambda cls: fake_home))

    rep = run_doctor(tmp_path)
    hook_check = {c.name: c for c in rep.checks}["antigravity-hook"]
    assert hook_check.status == "warn"
    assert "outdated ast_guard_hook.py" in hook_check.detail
    assert "missing hook_checks.py" in hook_check.detail
