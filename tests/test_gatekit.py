"""Comprehensive pytest suite covering Munger guardrails C1-C5 and all 4 stack archetypes."""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

AGENTS_DIR = Path(__file__).resolve().parents[2]
if str(AGENTS_DIR) not in sys.path:
    sys.path.insert(0, str(AGENTS_DIR))

from gatekit import (  # noqa: E402
    GateSpec,
    check_artifact_freshness,
    classify_files,
    classify_repo,
    collect_changeset,
    compute_tree_fingerprint,
    drift_watch,
    fetch_live_version,
    format_tag,
    match_glob,
    normalize_version,
    read_qa_stamp,
    run_gates_parallel,
    validate_manifest,
    verify_qa_stamp,
    verify_release_readiness,
    write_qa_stamp,
)
from gatekit.cli import main as cli_main  # noqa: E402
from gatekit.diff_classifier import find_git_executable  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _git(repo: Path, *args: str) -> str:
    res = subprocess.run(
        [find_git_executable(), "-c", "core.quotepath=false", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return res.stdout.strip()


def _base_manifest(health_url: str | None = None, freshness: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "project": {
            "name": "sample-fullstack",
            "stack": "fullstack_python_vite",
            "version_file": "version.json",
            "tag_prefix": "v",
            "summary_path": "reports/summary.json",
        },
        "domains": {
            "docs_only": [
                "docs/**",
                "README.md",
                "CHANGELOG.md",
                "frontend/public/readme.html",
                "frontend/public/美丽园区网格化平台_使用手册.*",
            ],
            "backend": ["backend/app/**", "backend/tests/**"],
            "frontend": ["frontend/src/**", "frontend/public/diorama.html"],
        },
        "full_triggers": [
            "scripts/**",
            "pyproject.toml",
            "requirements*.txt",
            "package.json",
            "alembic.ini",
            "**/alembic/**",
            "vite.config.*",
            "gate_manifest.json",
        ],
        "gates": [
            {
                "id": "static_lint",
                "tier": "static",
                "domains": ["*"],
                "cmd": ["python", "-c", "print('static ok')"],
                "locks": [],
            },
            {
                "id": "backend_tests",
                "tier": "heavy",
                "domains": ["backend"],
                "cmd": ["python", "-c", "print('backend ok')"],
                "locks": [],
            },
            {
                "id": "frontend_build",
                "tier": "heavy",
                "domains": ["frontend"],
                "cmd": ["python", "-c", "print('frontend ok')"],
                "locks": [],
            },
        ],
        "artifact_freshness": freshness or [],
        "release": {
            "health_url": health_url,
            "version_field": "version",
            "require_clean_tree": True,
            "require_qa_stamp": True,
            "require_qa_stamp_max_age_s": 1800,
            "docs_only_deploy_allowlist_domain": "docs_only",
        },
    }


def _init_git_repo(tmp_path: Path, version: str = "v0.2.57", tag: str | None = "v0.2.57") -> Path:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test Bot")

    (repo / ".gitignore").write_text("reports/\n__pycache__/\n", encoding="utf-8")
    (repo / "version.json").write_text(json.dumps({"version": version}) + "\n", encoding="utf-8")
    (repo / "README.md").write_text("# Sample\n", encoding="utf-8")
    (repo / "docs").mkdir()
    (repo / "docs" / "guide.md").write_text("guide v1\n", encoding="utf-8")
    (repo / "backend" / "app").mkdir(parents=True)
    (repo / "backend" / "app" / "main.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "frontend" / "src").mkdir(parents=True)
    (repo / "frontend" / "src" / "App.tsx").write_text("export const A = 1;\n", encoding="utf-8")
    (repo / "frontend" / "public").mkdir(parents=True)
    (repo / "frontend" / "public" / "diorama.html").write_text("<html></html>\n", encoding="utf-8")
    (repo / "frontend" / "public" / "readme.html").write_text("<html>doc</html>\n", encoding="utf-8")
    (repo / "gate_manifest.json").write_text(
        json.dumps(_base_manifest(), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial commit")
    if tag:
        _git(repo, "tag", tag)
    return repo


class _HealthServer:
    """Minimal local HTTP server returning a JSON health payload."""

    def __init__(self, payload: dict[str, Any], status: int = 200) -> None:
        self.payload = payload
        self.status = status
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.url: str = ""

    def __enter__(self) -> _HealthServer:
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                body = json.dumps(outer.payload).encode("utf-8")
                self.send_response(outer.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{port}/api/v1/health"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()


# ---------------------------------------------------------------------------
# C1 & C2: Diff Classifier Tests
# ---------------------------------------------------------------------------


def test_glob_matching_and_windows_backslash_normalization():
    assert match_glob(r"docs\sub\manual.md", "docs/**")
    assert match_glob("alembic/env.py", "**/alembic/**")
    assert match_glob(r"backend\alembic\versions\001.py", "**/alembic/**")
    assert not match_glob("backend/myalembic/env.py", "**/alembic/**")
    assert match_glob(
        r"frontend\public\美丽园区网格化平台_使用手册.pdf",
        "frontend/public/美丽园区网格化平台_使用手册.*",
    )
    assert not match_glob("frontend/public/diorama.html", "docs/**")


def test_c1_four_source_union_includes_committed_staged_unstaged_and_untracked(tmp_path: Path):
    repo = _init_git_repo(tmp_path)

    # 1. Committed change after tag v0.2.57
    (repo / "docs" / "guide.md").write_text("guide v2\n", encoding="utf-8")
    _git(repo, "add", "docs/guide.md")
    _git(repo, "commit", "-m", "docs update")

    # 2. Staged change
    (repo / "README.md").write_text("# Sample v2\n", encoding="utf-8")
    _git(repo, "add", "README.md")

    # 3. Unstaged change
    (repo / "backend" / "app" / "main.py").write_text("x = 2\n", encoding="utf-8")

    # 4. Untracked file (including Chinese filename!)
    (repo / "frontend" / "public" / "美丽园区网格化平台_使用手册.pdf").write_bytes(b"%PDF-1.4")

    cs = collect_changeset(repo)
    assert cs.error is None
    assert cs.base_ref == "v0.2.57"
    assert "docs/guide.md" in cs.committed
    assert "README.md" in cs.staged
    assert "backend/app/main.py" in cs.unstaged
    assert "frontend/public/美丽园区网格化平台_使用手册.pdf" in cs.untracked
    assert set(cs.files) == {
        "docs/guide.md",
        "README.md",
        "backend/app/main.py",
        "frontend/public/美丽园区网格化平台_使用手册.pdf",
    }


def test_c1_untracked_code_file_prevents_docs_only_downgrade(tmp_path: Path):
    repo = _init_git_repo(tmp_path)
    (repo / "README.md").write_text("# Updated\n", encoding="utf-8")
    (repo / "backend" / "app" / "untracked_endpoint.py").write_text("def f(): pass\n", encoding="utf-8")

    res = classify_repo(repo)
    assert res.mode == "backend"
    assert "backend/app/untracked_endpoint.py" in res.files
    assert res.mode != "docs_only"


def test_c1_missing_base_tag_and_git_error_fail_closed_to_full(tmp_path: Path):
    # Missing base tag
    repo_no_tag = _init_git_repo(tmp_path / "notag", tag=None)
    (repo_no_tag / "README.md").write_text("edit\n", encoding="utf-8")
    res1 = classify_repo(repo_no_tag)
    assert res1.mode == "full"
    assert res1.escalated is True
    assert "missing_base_tag" in res1.reason

    # Non-git directory
    plain_dir = tmp_path / "not_a_repo"
    plain_dir.mkdir()
    (plain_dir / "gate_manifest.json").write_text(json.dumps(_base_manifest()), encoding="utf-8")
    res2 = classify_repo(plain_dir)
    assert res2.mode == "full"
    assert res2.escalated is True
    assert "git_error" in res2.reason


def test_c1_empty_changeset_strict_release_escalates_to_full(tmp_path: Path):
    repo = _init_git_repo(tmp_path)
    res = classify_repo(repo, strict_release=True)
    assert res.mode == "full"
    assert res.escalated is True
    assert "empty_changeset" in res.reason


def test_c2_strict_docs_only_allowlist_and_escalations():
    manifest = _base_manifest()
    domains = manifest["domains"]
    triggers = manifest["full_triggers"]

    # 100% docs_only (with Windows backslashes) -> docs_only
    r_doc = classify_files(
        [r"docs\user_manual\ch1.md", "README.md", r"frontend\public\readme.html"],
        domains,
        triggers,
    )
    assert r_doc.mode == "docs_only"
    assert r_doc.escalated is False

    # diorama.html is NOT docs_only -> routes to frontend
    r_diorama = classify_files(["frontend/public/diorama.html"], domains, triggers)
    assert r_diorama.mode == "frontend"
    assert r_diorama.escalated is False

    # full_triggers hit -> escalate to full
    r_trig = classify_files(["README.md", "backend/alembic/versions/001.py"], domains, triggers)
    assert r_trig.mode == "full"
    assert r_trig.escalated is True
    assert "backend/alembic/versions/001.py" in r_trig.full_trigger_hits

    # Unmatched unknown file -> fail-closed escalate to full
    r_unk = classify_files(["README.md", "docker-compose.override.yml"], domains, triggers)
    assert r_unk.mode == "full"
    assert r_unk.escalated is True
    assert "docker-compose.override.yml" in r_unk.unmatched_files

    # Both backend and frontend touched -> full
    r_both = classify_files(["backend/app/a.py", "frontend/src/App.tsx"], domains, triggers)
    assert r_both.mode == "full"
    assert r_both.escalated is False


def test_four_stack_archetypes_manifest_validation():
    archetypes = [
        ("fullstack_python_vite", {"docs_only": ["docs/**"], "backend": ["backend/**"], "frontend": ["frontend/**"]}),
        ("pure_python", {"docs_only": ["README.md"], "python": ["src/**", "tests/**"]}),
        ("node_ts_vite", {"docs_only": ["README.md"], "frontend": ["src/**"]}),
        ("go_docker", {"docs_only": ["README.md"], "go": ["cmd/**", "internal/**"], "docker": ["Dockerfile"]}),
    ]
    for stack, domains in archetypes:
        m = validate_manifest(
            {
                "schema_version": 1,
                "project": {"name": f"proj-{stack}", "stack": stack},
                "domains": domains,
                "full_triggers": ["gate_manifest.json"],
                "gates": [{"id": "g1", "cmd": ["python", "-c", "print(1)"]}],
            }
        )
        assert m["project"]["stack"] == stack


# ---------------------------------------------------------------------------
# C4: Resource-Lock Parallel DAG Scheduler Tests
# ---------------------------------------------------------------------------


def test_c4_shared_locks_serialize_while_lock_free_gates_run_in_parallel(tmp_path: Path):
    sleep_cmd = ["python", "-c", "import time; time.sleep(0.25)"]

    # 1. Shared lock -> strictly serialized (no time overlap)
    locked_gates = [
        GateSpec(id="db_a", tier="heavy", cmd=sleep_cmd, locks=["sqlite_db"]),
        GateSpec(id="db_b", tier="heavy", cmd=sleep_cmd, locks=["sqlite_db"]),
    ]
    res_locked = run_gates_parallel(locked_gates, tmp_path, max_workers=4)
    assert res_locked.all_passed is True
    r_a, r_b = res_locked.results
    no_overlap = (r_a.finished_monotonic <= r_b.started_monotonic + 0.02) or (
        r_b.finished_monotonic <= r_a.started_monotonic + 0.02
    )
    assert no_overlap, f"Shared-lock gates overlapped: A=({r_a.started_monotonic},{r_a.finished_monotonic}) B=({r_b.started_monotonic},{r_b.finished_monotonic})"

    # 2. Lock-free -> genuinely concurrent (overlapping intervals)
    free_gates = [
        GateSpec(id="free_a", tier="heavy", cmd=sleep_cmd, locks=[]),
        GateSpec(id="free_b", tier="heavy", cmd=sleep_cmd, locks=[]),
    ]
    res_free = run_gates_parallel(free_gates, tmp_path, max_workers=4)
    assert res_free.all_passed is True
    fa, fb = res_free.results
    overlapped = (fa.started_monotonic < fb.finished_monotonic) and (
        fb.started_monotonic < fa.finished_monotonic
    )
    assert overlapped, "Lock-free heavy gates did not run concurrently"


def test_c4_isolated_pytest_cache_and_hypothesis_env_injection_and_cleanup(tmp_path: Path):
    inspect_script = (
        "import json, os, sys; "
        "print(json.dumps({'argv': sys.argv[1:], 'hyp': os.environ.get('HYPOTHESIS_DATABASE_DIRECTORY')}))"
    )
    gates = [
        GateSpec(
            id="gate_4_pytest",
            tier="heavy",
            cmd=["python", "-c", inspect_script],
            isolated_pytest_cache=True,
            isolated_hypothesis=False,
        ),
        GateSpec(
            id="gate_4b_contract",
            tier="heavy",
            cmd=["python", "-c", inspect_script],
            isolated_pytest_cache=True,
            isolated_hypothesis=True,
        ),
    ]
    sched = run_gates_parallel(gates, tmp_path, max_workers=2)
    assert sched.all_passed is True
    assert sched.tmp_root_cleaned is True

    out_4 = json.loads(sched.results[0].stdout.strip())
    out_4b = json.loads(sched.results[1].stdout.strip())

    # Both received distinct isolated cache_dir args
    assert "-o" in out_4["argv"]
    cache_4 = [a for a in out_4["argv"] if a.startswith("cache_dir=")][0].split("=", 1)[1]
    cache_4b = [a for a in out_4b["argv"] if a.startswith("cache_dir=")][0].split("=", 1)[1]
    assert "pytest_gate_4_pytest" in cache_4
    assert "pytest_gate_4b_contract" in cache_4b
    assert cache_4 != cache_4b

    # Hypothesis env injected only for gate_4b
    assert out_4["hyp"] is None
    assert out_4b["hyp"] is not None
    assert "hyp_gate_4b_contract" in out_4b["hyp"]

    # Tmp directories cleaned up after run
    assert not Path(cache_4).exists()
    assert not Path(cache_4b).exists()
    assert not Path(out_4b["hyp"]).exists()


def test_c4_fail_fast_on_static_tier_and_no_fail_fast_override(tmp_path: Path):
    gates = [
        GateSpec(id="s_fail", tier="static", cmd=["python", "-c", "import sys; sys.exit(1)"]),
        GateSpec(id="h_ok", tier="heavy", cmd=["python", "-c", "print('ran')"]),
    ]

    # Fail-Fast default
    res_ff = run_gates_parallel(gates, tmp_path, no_fail_fast=False)
    assert res_ff.all_passed is False
    assert res_ff.fail_fast_triggered is True
    assert res_ff.results[1].skipped is True
    assert res_ff.results[1].skip_reason == "fail_fast_static_failed"

    # no_fail_fast=True runs heavy tier anyway
    res_noff = run_gates_parallel(gates, tmp_path, no_fail_fast=True)
    assert res_noff.all_passed is False
    assert res_noff.fail_fast_triggered is False
    assert res_noff.results[1].skipped is False
    assert res_noff.results[1].passed is True


def test_c4_dag_cycle_detection(tmp_path: Path):
    cyclic = [
        GateSpec(id="a", tier="heavy", cmd=["python", "-c", "pass"], depends_on=["b"]),
        GateSpec(id="b", tier="heavy", cmd=["python", "-c", "pass"], depends_on=["a"]),
    ]
    with pytest.raises(ValueError, match="Cyclic"):
        run_gates_parallel(cyclic, tmp_path)


# ---------------------------------------------------------------------------
# C3 & C5: Version Normalization, QA Stamp, Release Guard, Drift Watch
# ---------------------------------------------------------------------------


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

    # Pre-existing summary data must be preserved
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

    # Existing key preserved & fingerprint unaffected by writing summary.json
    saved = json.loads(summary_file.read_text(encoding="utf-8"))
    assert saved["existing_key"] == 42
    assert read_qa_stamp(repo)["tree_fingerprint"] == fp1

    # Valid for docs_only within max_age_s
    ok_res = verify_qa_stamp(
        repo, max_age_s=1800, required_mode="docs_only", required_domains=["docs_only"], now_ts=now + 60
    )
    assert ok_res.ok is True

    # Rejected: docs_only stamp cannot cover backend or full changes
    cov_res = verify_qa_stamp(
        repo, max_age_s=1800, required_mode="backend", required_domains=["backend"], now_ts=now + 60
    )
    assert cov_res.ok is False
    assert any("does not cover" in e for e in cov_res.errors)

    # Rejected: expired stamp
    stale_res = verify_qa_stamp(
        repo, max_age_s=1800, required_mode="docs_only", required_domains=["docs_only"], now_ts=now + 1900
    )
    assert stale_res.ok is False
    assert any("expired" in e for e in stale_res.errors)

    # Rejected: editing a file invalidates tree_fingerprint
    (repo / "README.md").write_text("# Edited after QA\n", encoding="utf-8")
    fp_res = verify_qa_stamp(
        repo, max_age_s=1800, required_mode="docs_only", required_domains=["docs_only"], now_ts=now + 60
    )
    assert fp_res.ok is False
    assert any("tree_fingerprint mismatch" in e for e in fp_res.errors)

    # Untracked file content change also changes fingerprint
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
        # Move tag v0.2.57 to this baseline commit so subsequent commits are cleanly measured
        _git(repo, "tag", "-f", "v0.2.57")

        # 1. Docs-only commit with STALE artifact -> rejected!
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

        # 2. Refresh artifact mtime >= source mtime -> docs-only release PASSES!
        os.utime(art, (now_t + 10, now_t + 10))
        ok_docs_res = verify_release_readiness(repo, docs_only=True)
        assert ok_docs_res.ok is True, ok_docs_res.errors
        assert ok_docs_res.live_version == "0.2.57"
        assert ok_docs_res.live_tag == "v0.2.57"

        # 3. Dirty tree blocked by default, allowed with allow_dirty=True
        (repo / "README.md").write_text("dirty change\n", encoding="utf-8")
        write_qa_stamp(repo, mode="docs_only", domains=["docs_only"], all_passed=True, version="v0.2.58")
        dirty_res = verify_release_readiness(repo, docs_only=True, allow_dirty=False)
        assert dirty_res.ok is False
        assert any("Dirty working tree" in e for e in dirty_res.errors)

        allow_dirty_res = verify_release_readiness(repo, docs_only=True, allow_dirty=True)
        assert allow_dirty_res.ok is True, allow_dirty_res.errors

        # 4. Touch a code file -> --docs-only MUST FAIL even with --allow-dirty and full stamp!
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

        # In sync
        rep_clean = drift_watch(projects_file)
        assert rep_clean.any_drift is False
        assert rep_clean.entries[0].status == "in_sync"
        assert cli_main(["drift-watch", "--projects", str(projects_file), "--fail-on-drift"]) == 0

        # Add an unreleased commit -> drift detected!
        (repo / "backend" / "app" / "main.py").write_text("x = 123\n", encoding="utf-8")
        _git(repo, "add", "backend/app/main.py")
        _git(repo, "commit", "-m", "unreleased feature")

        rep_drift = drift_watch(projects_file)
        assert rep_drift.any_drift is True
        assert rep_drift.entries[0].commits_ahead == 1
        assert rep_drift.entries[0].status == "unreleased_changes"
        assert cli_main(["drift-watch", "--projects", str(projects_file)]) == 0
        assert cli_main(["drift-watch", "--projects", str(projects_file), "--fail-on-drift"]) == 2

        # CLI verify --auto + release-check end-to-end
        assert cli_main(["verify", "--repo", str(repo), "--auto"]) == 0
        assert cli_main(["release-check", "--repo", str(repo)]) == 0
        # Attempting --docs-only release-check when backend changed MUST exit 1
        assert cli_main(["release-check", "--repo", str(repo), "--docs-only"]) == 1
