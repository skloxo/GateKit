"""Unit tests for GateKit git_utils WSL DrvFs fast-path and fallback."""

from __future__ import annotations

from pathlib import Path

from gatekit import git_utils


def test_build_git_cmd_wsl_drvfs_prefers_windows_git_exe(monkeypatch):
    monkeypatch.delenv("GATEKIT_GIT_BIN", raising=False)
    monkeypatch.setattr(git_utils, "_is_wsl_drvfs_path", lambda _p: True)
    monkeypatch.setattr(git_utils, "_find_wsl_windows_git", lambda: "/mnt/c/Program Files/Git/cmd/git.exe")

    cmd = git_utils._build_git_cmd(Path("/mnt/c/repo"), ["status", "--porcelain"])
    assert cmd[0].endswith("git.exe")
    assert cmd[-2:] == ["status", "--porcelain"]


def test_build_git_cmd_wsl_drvfs_fallback_disables_filemode(monkeypatch):
    monkeypatch.delenv("GATEKIT_GIT_BIN", raising=False)
    monkeypatch.setattr(git_utils, "_is_wsl_drvfs_path", lambda _p: True)
    monkeypatch.setattr(git_utils, "_find_wsl_windows_git", lambda: None)
    monkeypatch.setattr(git_utils, "find_git_executable", lambda: "/usr/bin/git")

    cmd = git_utils._build_git_cmd(Path("/mnt/c/repo"), ["status", "--porcelain"])
    assert cmd[0] == "/usr/bin/git"
    assert "core.filemode=false" in cmd


def test_build_git_cmd_respects_explicit_git_bin_override(monkeypatch):
    monkeypatch.setenv("GATEKIT_GIT_BIN", "/custom/git")
    monkeypatch.setattr(git_utils, "_is_wsl_drvfs_path", lambda _p: True)
    monkeypatch.setattr(git_utils, "find_git_executable", lambda: "/custom/git")

    cmd = git_utils._build_git_cmd(Path("/mnt/c/repo"), ["rev-parse", "HEAD"])
    assert cmd[0] == "/custom/git"
    assert "core.filemode=false" not in cmd


def test_is_wsl_drvfs_path_matches_only_mnt_drive(monkeypatch):
    class _FakePosixPath:
        def __init__(self, raw: str):
            self._raw = raw

        def resolve(self) -> "_FakePosixPath":
            return self

        def __str__(self) -> str:
            return self._raw

    monkeypatch.setattr(git_utils.os, "name", "posix")
    monkeypatch.setenv("WSL_DISTRO_NAME", "Ubuntu-24.04")
    assert git_utils._is_wsl_drvfs_path(_FakePosixPath("/mnt/c/repo")) is True  # type: ignore[arg-type]
    assert git_utils._is_wsl_drvfs_path(_FakePosixPath("/mnt/d/work")) is True  # type: ignore[arg-type]
    assert git_utils._is_wsl_drvfs_path(_FakePosixPath("/tmp/native_repo")) is False  # type: ignore[arg-type]
