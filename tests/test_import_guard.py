"""Tests for builtin static AST `import_guard` gate."""

from __future__ import annotations

from pathlib import Path

from gatekit.builtin_gates import resolve_builtin_gate
from gatekit.manifest import validate_manifest
from gatekit.scheduler import GateRunContext


def test_import_guard_catches_lazy_and_relative_broken_imports(tmp_path: Path):
    pkg = tmp_path / "backend" / "app"
    (pkg / "services").mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "services" / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "services" / "real_mod.py").write_text("VALUE = 1\n", encoding="utf-8")
    (pkg / "views.py").write_text(
        "import json\n"
        "from app.services.real_mod import VALUE\n"
        "def handler():\n"
        "    from app.services.missing_builder import build\n"
        "    from .ghost_helper import run\n"
        "    try:\n"
        "        from app.services.optional_plugin import opt\n"
        "    except ImportError:\n"
        "        opt = None\n"
        "    return VALUE, build, run, opt\n",
        encoding="utf-8",
    )

    manifest = validate_manifest({
        "schema_version": 1,
        "project": {"name": "demo"},
        "domains": {"backend": ["backend/**"]},
        "gates": [{
            "id": "import_guard",
            "builtin": "import_guard",
            "config": {"targets": ["backend/app"]},
        }],
    })
    g = manifest["gates"][0]
    fn = resolve_builtin_gate(g["builtin"], g["config"])
    res = fn(GateRunContext(repo_root=tmp_path, gate_id="import_guard", cwd=tmp_path, tmp_root=tmp_path))
    assert res.passed is False
    assert res.errors == 2
    assert any("app.services.missing_builder" in d for d in res.details)
    assert any("app.ghost_helper" in d for d in res.details)
    assert not any("optional_plugin" in d for d in res.details)


def test_import_guard_passes_with_ignore_modules_and_real_modules(tmp_path: Path):
    pkg = tmp_path / "src" / "mypkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "core.py").write_text("from mypkg.generated import X\n", encoding="utf-8")

    fn = resolve_builtin_gate("import_guard", {"targets": ["src/mypkg"], "ignore_modules": ["mypkg.generated"]})
    res = fn(GateRunContext(repo_root=tmp_path, gate_id="import_guard", cwd=tmp_path, tmp_root=tmp_path))
    assert res.passed is True
    assert res.errors == 0
