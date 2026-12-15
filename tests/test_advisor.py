"""Unit tests for GateKit bidirectional governance advisor (`gatekit advise`)."""

from __future__ import annotations

import json
from pathlib import Path

from gatekit.advisor import analyze_project_governance
from gatekit.cli import main as cli_main


def test_advise_reports_cleanup_migrate_and_adopt(tmp_path: Path, capsys):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "shop"\nversion = "0.1.0"\n', encoding="utf-8")
    (tmp_path / "package.json").write_text('{"name":"shop","version":"0.1.0","scripts":{"build":"vite build"}}\n', encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "App.tsx").write_text("export const App = () => null;\n", encoding="utf-8")
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "check_secrets_custom.py").write_text("print('legacy')\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text("node_modules/\n", encoding="utf-8")

    manifest = {
        "schema_version": 1,
        "project": {"name": "shop", "stack": "fullstack_python_vite", "version_file": "pyproject.toml", "version_field": "project.version"},
        "domains": {"backend": ["app/**"], "frontend": ["src/**"]},
        "gates": [
            {"id": "secrets_guard", "tier": "static", "domains": ["*"], "builtin": "secrets_guard"},
            {"id": "custom_ruff", "tier": "static", "domains": ["backend"], "cmd": ["ruff", "check", "app"]},
            {"id": "changelog_check", "tier": "static", "domains": ["*"], "cmd": ["python", "scripts/changelog_guard.py"]},
            {"id": "fe_build", "tier": "heavy", "domains": ["frontend"], "cmd": ["npm", "run", "build"]},
            {"id": "fe_test", "tier": "heavy", "domains": ["frontend"], "cmd": ["npx", "vitest", "run"], "depends_on": ["fe_build"]},
            {"id": "be_test", "tier": "heavy", "domains": ["backend"], "cmd": ["python", "-m", "pytest", "tests"]},
        ],
    }
    (tmp_path / "gate_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    rep = analyze_project_governance(tmp_path)
    cats = {i.category for i in rep.items}
    assert cats == {"cleanup", "migrate_to_gk", "adopt"}
    targets = {i.target for i in rep.items}
    assert "gate:custom_ruff" in targets
    assert "gate:fe_test" in targets
    assert "scripts/check_secrets_custom.py" in targets
    assert "gate:changelog_check" in targets
    assert "shared_registry" in targets
    assert ".gitignore" in targets

    rc = cli_main(["advise", "--repo", str(tmp_path), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["counts"]["cleanup"] >= 3
    assert payload["counts"]["migrate_to_gk"] >= 1
    assert payload["counts"]["adopt"] >= 3


def test_advise_unonboarded_repo_suggests_init(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "fresh"\nversion = "0.1.0"\n', encoding="utf-8")
    rep = analyze_project_governance(tmp_path)
    assert len(rep.items) == 1
    assert rep.items[0].category == "adopt"
    assert "gatekit init" in rep.items[0].action


def test_advise_upgrade_radar_flags_legacy_xdist_wsl_wrapper_ast_exclude_and_narrow_ruff(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "legacy"\nversion = "0.1.0"\n', encoding="utf-8")
    manifest = {
        "schema_version": 1,
        "project": {"name": "legacy", "stack": "pure_python", "version_file": "pyproject.toml", "version_field": "project.version"},
        "domains": {"backend": ["src/**"]},
        "gates": [
            {"id": "secrets_guard", "tier": "static", "domains": ["*"], "builtin": "secrets_guard"},
            {"id": "code_bloat", "tier": "static", "domains": ["backend"], "builtin": "code_bloat"},
            {"id": "ruff", "tier": "static", "domains": ["backend"], "builtin": "ruff", "config": {"select": ["E9", "F82"]}},
            {
                "id": "ast_grep",
                "tier": "static",
                "domains": ["backend"],
                "builtin": "ast_grep",
                "config": {"exclude": ["a.tsx", "b.tsx", "c.tsx"]},
            },
            {
                "id": "pytest_hardcoded",
                "tier": "heavy",
                "domains": ["backend"],
                "cmd": ["python", "-m", "pytest", "-n", "10", "tests"],
                "auto_pytest_xdist": False,
            },
            {
                "id": "vitest_wsl",
                "tier": "heavy",
                "domains": ["backend"],
                "cmd": ["wsl", "python3", "scripts/wsl_fast_gate.py", "vitest", "run"],
            },
        ],
    }
    (tmp_path / "gate_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    rep = analyze_project_governance(tmp_path)
    by_target = {i.target: i for i in rep.items}
    assert "gate:pytest_hardcoded" in by_target and by_target["gate:pytest_hardcoded"].category == "cleanup"
    assert "gate:vitest_wsl" in by_target and by_target["gate:vitest_wsl"].category == "cleanup"
    assert "gate:ast_grep" in by_target and "ratchet" in by_target["gate:ast_grep"].action
    assert "gate:ruff" in by_target and '"B"' in by_target["gate:ruff"].action
    assert "builtin:import_guard" in by_target


def test_advise_respects_gate_advisory_ignore(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "dom"\nversion = "0.1.0"\n', encoding="utf-8")
    manifest = {
        "schema_version": 1,
        "project": {"name": "dom", "stack": "pure_python", "version_file": "pyproject.toml", "version_field": "project.version"},
        "domains": {"backend": ["src/**"]},
        "gates": [
            {"id": "secrets_guard", "tier": "static", "domains": ["*"], "builtin": "secrets_guard"},
            {"id": "code_bloat", "tier": "static", "domains": ["backend"], "builtin": "code_bloat"},
            {"id": "ast_grep", "tier": "static", "domains": ["backend"], "builtin": "ast_grep"},
            {"id": "ruff", "tier": "static", "domains": ["backend"], "builtin": "ruff", "config": {"select": ["E9", "B"]}},
            {"id": "import_guard", "tier": "static", "domains": ["backend"], "builtin": "import_guard"},
            {
                "id": "migration_composite",
                "tier": "heavy",
                "domains": ["backend"],
                "cmd": ["python", "scripts/migration_dry_run.py"],
                "advisory_ignore": True,
            },
        ],
    }
    (tmp_path / "gate_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    rep = analyze_project_governance(tmp_path)
    assert not any(i.target == "gate:migration_composite" for i in rep.items)
