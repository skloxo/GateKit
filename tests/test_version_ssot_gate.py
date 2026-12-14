"""Tests for builtin `version_ssot` multi-file version consistency gate (#724)."""

from __future__ import annotations

import json
from pathlib import Path

from gatekit.cli import main as cli_main
from gatekit.version_ssot_gate import run_version_ssot_gate


def test_version_ssot_matches_json_toml_and_regex_targets(tmp_path: Path):
    (tmp_path / "version.json").write_text(json.dumps({"version": "1.2.3"}), encoding="utf-8")
    (tmp_path / "frontend").mkdir()
    (tmp_path / "frontend" / "package.json").write_text(json.dumps({"version": "1.2.3"}), encoding="utf-8")
    (tmp_path / "frontend" / "version.ts").write_text('export const APP_VERSION = "v1.2.3";\n', encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "1.2.3"\n', encoding="utf-8")

    ok, msg, meta = run_version_ssot_gate(
        tmp_path,
        source_file="version.json",
        targets=[
            "frontend/package.json",
            "pyproject.toml",
            {"path": "frontend/version.ts", "pattern": r'APP_VERSION\s*=\s*"v?([^"]+)"'},
            {"path": "optional/plugin.json", "optional": True},
        ],
    )
    assert ok is True
    assert "v1.2.3" in msg
    assert meta["checked"] == 3


def test_version_ssot_detects_drift_and_missing_target(tmp_path: Path):
    (tmp_path / "package.json").write_text(json.dumps({"version": "2.0.0"}), encoding="utf-8")
    (tmp_path / "plugin.json").write_text(json.dumps({"version": "1.9.9"}), encoding="utf-8")

    ok, msg, meta = run_version_ssot_gate(
        tmp_path,
        source_file="package.json",
        targets=["plugin.json", "missing.json"],
    )
    assert ok is False
    assert "plugin.json: expected=2.0.0, actual=1.9.9" in msg
    assert "missing.json: file not found" in msg
    assert len(meta["mismatches"]) == 2


def test_version_ssot_declarative_via_verify_cli(tmp_path: Path, capsys):
    (tmp_path / "version.json").write_text(json.dumps({"version": "0.5.0"}), encoding="utf-8")
    (tmp_path / "pkg.json").write_text(json.dumps({"version": "0.5.0"}), encoding="utf-8")
    (tmp_path / "gate_manifest.json").write_text(
        json.dumps({
            "schema_version": 1,
            "project": {"name": "vdemo", "stack": "pure_python", "version_file": "version.json"},
            "domains": {"docs_only": ["*.md"], "backend": ["*.py"]},
            "gates": [{
                "id": "version_ssot",
                "tier": "static",
                "domains": ["*"],
                "builtin": "version_ssot",
                "config": {"targets": ["pkg.json"]},
            }],
        }),
        encoding="utf-8",
    )

    rc = cli_main(["--no-auto-update", "verify", "--repo", str(tmp_path), "--full"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "[PASS] version_ssot [static]" in out
