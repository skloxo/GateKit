"""Tests for WSL2 ext4 staging runner and anti_fake_data builtin gate."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from gatekit.anti_fake_data_gate import run_anti_fake_data_gate
from gatekit.builtin_gates import resolve_builtin_gate
from gatekit.gate_runner import GateRunContext, GateSpec, _build_gate_runtime
from gatekit.wsl_ext4_runner import build_wsl_ext4_command, windows_path_to_wsl


def test_windows_path_to_wsl_converts_drive_and_preserves_posix():
    assert windows_path_to_wsl(r"C:\Users\Demo\repo") == "/mnt/c/Users/Demo/repo"
    assert windows_path_to_wsl("/home/user/repo") == "/home/user/repo"


def test_build_wsl_ext4_command_windows_wrap_and_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("gatekit.wsl_ext4_runner.sys.platform", "win32")
    monkeypatch.setattr("gatekit.wsl_ext4_runner.shutil.which", lambda name: None)
    assert (
        build_wsl_ext4_command(
            ["python.exe", "-m", "pytest"],
            repo_root=tmp_path,
            gate_cwd=tmp_path,
            wsl_ext4_cfg={"distro": "Ubuntu-24.04", "sync_paths": ["src"]},
        )
        is None
    )

    monkeypatch.setattr("gatekit.wsl_ext4_runner.shutil.which", lambda name: "C:/Windows/System32/wsl.exe")
    wrapped = build_wsl_ext4_command(
        ["C:/Python312/python.exe", "-m", "pytest", "-q"],
        repo_root=tmp_path,
        gate_cwd=tmp_path,
        wsl_ext4_cfg={"distro": "Ubuntu-24.04", "sync_paths": ["src", "tests"], "symlink_paths": ["docs"]},
    )
    assert wrapped is not None
    assert wrapped[:4] == ["wsl", "-d", "Ubuntu-24.04", "--"]
    payload = json.loads(base64.b64decode(wrapped[-1]).decode("utf-8"))
    assert payload["cmd"] == ["python3", "-m", "pytest", "-q"]
    assert payload["sync_paths"] == ["src", "tests"]
    assert payload["symlink_paths"] == ["docs"]


def test_build_wsl_ext4_command_skips_native_linux_ext4(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("gatekit.wsl_ext4_runner.sys.platform", "linux")
    monkeypatch.setattr("gatekit.wsl_ext4_runner.shutil.which", lambda name: "/usr/bin/rsync")
    monkeypatch.setattr("gatekit.wsl_ext4_runner.windows_path_to_wsl", lambda p: "/home/dev/project")
    assert (
        build_wsl_ext4_command(
            ["python3", "-m", "pytest"],
            repo_root=Path("."),
            gate_cwd=Path("."),
            wsl_ext4_cfg={"sync_paths": ["src"]},
        )
        is None
    )


def test_gate_runner_applies_wsl_ext4_wrapper(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("gatekit.wsl_ext4_runner.sys.platform", "win32")
    monkeypatch.setattr("gatekit.wsl_ext4_runner.shutil.which", lambda name: "wsl.exe")
    spec = GateSpec(
        id="pytest",
        cmd=["python", "-m", "pytest", "tests"],
        wsl_ext4={"distro": "Ubuntu-24.04", "sync_paths": ["src", "tests"]},
    )
    _, cmd_exec, _ = _build_gate_runtime(spec, tmp_path, tmp_path / "tmp")
    assert cmd_exec is not None and cmd_exec[:3] == ["wsl", "-d", "Ubuntu-24.04"]


def test_anti_fake_data_detects_demo_markers_micro_fonts_and_seed_only_models(tmp_path: Path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "panel.tsx").write_text(
        'const mode = "DEMO_ONLY";\nexport const X = () => <span className="text-[10px]">hi</span>;\n',
        encoding="utf-8",
    )
    (src / "panel.test.tsx").write_text('const x = "MOCK_DATA_ONLY";\n', encoding="utf-8")

    models = tmp_path / "backend" / "app" / "models"
    models.mkdir(parents=True)
    (models / "entities.py").write_text(
        "class FakeAlert(Base):\n    pass\n\nclass RealOrder(Base):\n    pass\n\nclass StaticDict(Base):\n    pass\n",
        encoding="utf-8",
    )
    (tmp_path / "backend" / "app" / "seed_db.py").write_text(
        "db.add(FakeAlert())\ndb.add(RealOrder())\ndb.add(StaticDict())\n",
        encoding="utf-8",
    )
    (tmp_path / "backend" / "app" / "orders.py").write_text("db.add(RealOrder())\n", encoding="utf-8")

    res = run_anti_fake_data_gate(
        tmp_path,
        scan_dirs=["src"],
        check_micro_fonts=True,
        check_seed_only_models=True,
        ignore_models=["StaticDict"],
    )
    assert res.passed is False
    joined = "\n".join(res.details)
    assert "[demo_marker] src/panel.tsx:1" in joined
    assert "[micro_font] src/panel.tsx:2" in joined
    assert "panel.test.tsx" not in joined
    assert "[seed_only_model] FakeAlert" in joined
    assert "RealOrder" not in joined
    assert "StaticDict" not in joined


def test_anti_fake_data_builtin_resolves_clean_repo(tmp_path: Path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "clean.py").write_text("VALUE = 42\n", encoding="utf-8")
    fn = resolve_builtin_gate("anti_fake_data", {"scan_dirs": ["src"]})
    ctx = GateRunContext(gate_id="afd", repo_root=tmp_path, cwd=tmp_path, tmp_root=tmp_path / "tmp")
    res = fn(ctx)
    assert res.passed is True
