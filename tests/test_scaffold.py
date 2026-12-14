"""Tests for #639 `gatekit init` stack detection and config scaffolding."""
from __future__ import annotations

import json
from pathlib import Path

from gatekit.cli import main as cli_main
from gatekit.manifest import load_manifest
from gatekit.scaffold import detect_project_stack, scaffold_project


def test_detect_and_scaffold_pure_python(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.py").write_text("print('hi')\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()

    res = scaffold_project(tmp_path)
    assert res.detected.stack == "pure_python"
    assert res.detected.version_file == "pyproject.toml"
    assert "gate_manifest.json" in res.created
    assert "sgconfig.yml" in res.created
    assert ".jscpd.json" in res.created
    assert not any("knip.json" in p for p in res.created)

    # Generated manifest must pass strict loader validation
    manifest = load_manifest(tmp_path)
    ids = [g["id"] for g in manifest["gates"]]
    assert "secrets_guard" in ids and "code_bloat" in ids and "ast_grep" in ids and "pytest" in ids
    pt_gate = next(g for g in manifest["gates"] if g["id"] == "pytest")
    assert pt_gate["locks"] == ["backend_runtime"]
    assert pt_gate["auto_pytest_xdist"] is True

    # Re-running without --force must skip all existing files
    res2 = scaffold_project(tmp_path)
    assert res2.created == []
    assert set(res2.skipped) == set(res.created)


def test_detect_and_scaffold_fullstack_root_layout(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "vk"\nversion = "0.4.0"\n', encoding="utf-8")
    (tmp_path / "package.json").write_text('{"name":"vk","version":"0.4.0"}\n', encoding="utf-8")
    (tmp_path / "vite.config.ts").write_text("export default {};\n", encoding="utf-8")
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "App.tsx").write_text("export const App = () => null;\n", encoding="utf-8")

    det = detect_project_stack(tmp_path)
    assert det.stack == "fullstack_python_vite"
    assert det.python_src_dirs == ["pkg"]
    assert det.ts_src_dirs == ["src"]
    assert det.frontend_dir == "."

    res = scaffold_project(tmp_path)
    assert "knip.json" in res.created
    assert "scripts/ast_rules/no-debugger-tsx.yml" in res.created


def test_init_cli_dry_run_and_json(tmp_path: Path, capsys):
    (tmp_path / "package.json").write_text('{"name":"web","version":"1.0.0"}\n', encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")

    rc = cli_main(["init", "--repo", str(tmp_path), "--dry-run", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["dry_run"] is True
    assert payload["detected"]["stack"] == "node_ts_vite"
    assert not (tmp_path / "gate_manifest.json").exists()


def test_scaffold_generates_tsc_gate_when_tsconfig_present(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "app"\nversion = "0.1.0"\n', encoding="utf-8")
    (tmp_path / "frontend").mkdir()
    (tmp_path / "frontend" / "package.json").write_text('{"name":"fe","version":"0.1.0"}\n', encoding="utf-8")
    (tmp_path / "frontend" / "tsconfig.json").write_text('{"compilerOptions":{}}\n', encoding="utf-8")
    (tmp_path / "frontend" / "src").mkdir()
    (tmp_path / "frontend" / "src" / "main.ts").write_text("export const a = 1;\n", encoding="utf-8")

    res = scaffold_project(tmp_path)
    assert res.detected.stack == "fullstack_python_vite"
    assert res.detected.has_tsconfig is True

    manifest = load_manifest(tmp_path)
    tsc_gates = [g for g in manifest["gates"] if g["id"] == "tsc"]
    assert len(tsc_gates) == 1
    assert tsc_gates[0]["cwd"] == "frontend"
    assert tsc_gates[0]["cmd"] == ["npx", "--no-install", "tsc", "--noEmit"]
    assert tsc_gates[0]["domains"] == ["frontend"]


def test_scaffold_knip_ignores_public_assets(tmp_path: Path):
    (tmp_path / "package.json").write_text('{"name":"web","version":"1.0.0"}\n', encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")

    scaffold_project(tmp_path)
    knip_cfg = json.loads((tmp_path / "knip.json").read_text(encoding="utf-8"))
    assert "public/**" in knip_cfg["ignore"]


def test_stack_override_pure_python_skips_tsx_and_knip(tmp_path: Path):
    (tmp_path / "package.json").write_text(
        '{"name":"plugin-py","version":"1.0.0","exports":{".":"./plugin.json"}}\n',
        encoding="utf-8",
    )
    (tmp_path / "core").mkdir()
    (tmp_path / "core" / "__init__.py").write_text("", encoding="utf-8")

    res = scaffold_project(tmp_path, stack="pure_python")
    assert res.detected.stack == "pure_python"
    assert res.detected.has_node_ts is False
    assert "scripts/ast_rules/no-pdb-breakpoint.yml" in res.created
    assert not any("tsx" in p or "knip.json" in p for p in res.created)

    manifest = load_manifest(tmp_path)
    assert "frontend" not in manifest["domains"]
    assert all(g["id"] != "knip" for g in manifest["gates"])


def test_metadata_only_package_json_not_misdetected_as_node(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "pyplug"\nversion = "0.2.0"\n', encoding="utf-8")
    (tmp_path / "package.json").write_text('{"name":"pyplug","version":"0.2.0"}\n', encoding="utf-8")
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text("", encoding="utf-8")

    det = detect_project_stack(tmp_path)
    assert det.stack == "pure_python"
    assert det.has_node_ts is False
