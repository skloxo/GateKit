"""Unit tests for project-level shared_registry anti-handroll checks."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from gatekit.audit_gates import run_project_audits, run_shared_registry_gate
from gatekit.hooks import ast_guard_hook
from gatekit.manifest import ManifestError, validate_manifest


def _base_manifest(shared_registry: object) -> dict:
    return {
        "schema_version": 1,
        "project": {"name": "demo"},
        "domains": {"frontend": ["src/**"]},
        "gates": [{"id": "unit", "cmd": ["echo", "ok"]}],
        "shared_registry": shared_registry,
    }


def test_validate_manifest_shared_registry_validation():
    norm = validate_manifest(
        _base_manifest([
            {
                "id": "datatable",
                "component": "src/components/ui/DataTable.tsx",
                "forbid_patterns": [r"<table\b"],
                "paths": ["src/**/*.tsx"],
            }
        ])
    )
    assert len(norm["shared_registry"]) == 1
    assert norm["shared_registry"][0]["id"] == "datatable"

    with pytest.raises(ManifestError, match="forbid_patterns"):
        validate_manifest(_base_manifest([{"component": "src/a.ts", "forbid_patterns": []}]))

    with pytest.raises(ManifestError, match="invalid regex"):
        validate_manifest(_base_manifest([{"component": "src/a.ts", "forbid_patterns": ["[unclosed"]}]))


def test_run_shared_registry_gate_catches_handroll_and_skips_canonical(tmp_path: Path):
    (tmp_path / "src" / "components" / "ui").mkdir(parents=True)
    (tmp_path / "src" / "pages").mkdir(parents=True)
    (tmp_path / "src" / "components" / "ui" / "DataTable.tsx").write_text(
        "export function DataTable() { return <table />; }\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "pages" / "Users.tsx").write_text(
        "export function Users() { return <table><tbody></tbody></table>; }\n",
        encoding="utf-8",
    )
    manifest = validate_manifest(
        _base_manifest([
            {
                "id": "datatable",
                "component": "src/components/ui/DataTable.tsx",
                "forbid_patterns": [r"<table\b"],
                "paths": ["src/**/*.tsx"],
                "message": "Use DataTable instead of raw <table>",
            }
        ])
    )
    res = run_shared_registry_gate(tmp_path, manifest)
    assert res.passed is False
    assert res.errors == 1
    assert any("src/pages/Users.tsx:1" in d for d in res.details)

    audit_results = run_project_audits(tmp_path, manifest=manifest)
    sr = [r for r in audit_results if r.gate == "shared_registry"]
    assert len(sr) == 1 and sr[0].passed is False


def test_ast_guard_hook_enforces_shared_registry(tmp_path: Path):
    (tmp_path / "src" / "pages").mkdir(parents=True)
    (tmp_path / "gate_manifest.json").write_text(
        json.dumps(
            _base_manifest([
                {
                    "id": "img-compress",
                    "component": "src/utils/imageCompressor.ts",
                    "forbid_patterns": [r"\.toDataURL\("],
                    "paths": ["src/**/*.ts"],
                    "message": "Use imageCompressor",
                }
            ])
        ),
        encoding="utf-8",
    )
    page = tmp_path / "src" / "pages" / "Upload.ts"
    page.write_text("const data = canvas.toDataURL('image/png');\n", encoding="utf-8")

    cid = f"sr-{tmp_path.name}"
    ast_guard_hook.handle_post_tool({
        "conversationId": cid,
        "toolCall": {"name": "edit_file", "arguments": {"Path": str(page)}},
    })
    out = ast_guard_hook.handle_pre_invocation({"conversationId": cid})
    msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
    assert "[GK-HOOK]" in msg
    assert "imageCompressor.ts" in msg


def test_shared_registry_prunes_venv_and_node_modules_and_handles_oserror(tmp_path: Path, monkeypatch):
    (tmp_path / ".venv" / "bin").mkdir(parents=True)
    (tmp_path / ".venv" / "bin" / "bad.ts").write_text("window.alert('x')\n", encoding="utf-8")
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "node_modules" / "pkg" / "bad.ts").write_text("window.alert('x')\n", encoding="utf-8")
    (tmp_path / "src").mkdir()
    unreadable = tmp_path / "src" / "broken.ts"
    unreadable.write_text("window.alert('x')\n", encoding="utf-8")

    orig_read_text = Path.read_text

    def _flaky_read(self: Path, *args, **kwargs):
        if self.name == "broken.ts":
            raise OSError("WinError 1920 simulated")
        return orig_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", _flaky_read)

    manifest = validate_manifest(
        _base_manifest([
            {
                "id": "no-alert",
                "component": "src/ui/Dialog.tsx",
                "forbid_patterns": [r"window\.alert\("],
                "paths": ["**/*.ts"],
            }
        ])
    )
    res = run_shared_registry_gate(tmp_path, manifest)
    assert res.passed is True
    assert res.errors == 0


def test_shared_registry_skip_comments_ignore_case_and_builtin_scheduler(tmp_path: Path):
    from gatekit.scheduler import run_gates_parallel

    (tmp_path / "src").mkdir()
    css = tmp_path / "src" / "theme.css"
    css.write_text("/* #10B981 allowed in comment */\n.badge { color: #10B981; }\n", encoding="utf-8")
    clean_ts = tmp_path / "src" / "ok.ts"
    clean_ts.write_text("// bg-emerald-500 is forbidden\nexport const color = 'cyan-500';\n", encoding="utf-8")

    manifest_data = _base_manifest([
        {
            "id": "no-green-hex",
            "component": "UI Visual SSOT (cyan-500)",
            "paths": ["src/**/*.css", "src/**/*.ts"],
            "forbid_patterns": [r"#10b981\b", r"\bbg-emerald-\d+\b"],
            "skip_comments": True,
            "ignore_case": True,
            "message": "Use cyan-500 instead of green",
        }
    ])
    (tmp_path / "gate_manifest.json").write_text(json.dumps(manifest_data), encoding="utf-8")

    sched = run_gates_parallel(
        [{"id": "sr_gate", "name": "Shared Registry", "tier": "static", "domains": ["*"], "builtin": "shared_registry"}],
        tmp_path,
    )
    assert sched.all_passed is False
    details = sched.results[0].details.get("details", [])
    assert len(details) == 1
    assert "src/theme.css:2" in details[0]

    # Hook also respects skip_comments + ignore_case on .css files
    cid = f"sr-css-{tmp_path.name}"
    ast_guard_hook.handle_post_tool({
        "conversationId": cid,
        "toolCall": {"name": "edit_file", "args": {"Path": str(css)}},
    })
    out = ast_guard_hook.handle_pre_invocation({"conversationId": cid})
    msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
    assert "theme.css:2" in msg
