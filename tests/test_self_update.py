"""Unit tests for GateKit pre-run self-update & metadata freshness guard."""

from __future__ import annotations

import subprocess
from pathlib import Path

from gatekit import self_update


def _cp(stdout: str = "", returncode: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(["git"], returncode, stdout=stdout, stderr="")


def test_self_update_skips_when_disabled_or_reexec_guard_set(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setenv("GATEKIT_NO_AUTO_UPDATE", "1")
    res = self_update.check_and_refresh_gatekit(command="verify", repo_root=tmp_path)
    assert res.checked is False

    monkeypatch.delenv("GATEKIT_NO_AUTO_UPDATE", raising=False)
    monkeypatch.setenv("GATEKIT_SELF_UPDATED", "1")
    res2 = self_update.check_and_refresh_gatekit(command="verify", repo_root=tmp_path)
    assert res2.checked is False


def test_self_update_pulls_and_requests_reexec_when_behind_origin(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.delenv("GATEKIT_NO_AUTO_UPDATE", raising=False)
    monkeypatch.delenv("GATEKIT_SELF_UPDATED", raising=False)
    (tmp_path / ".git").mkdir()
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "0.2.34"\n', encoding="utf-8")

    calls: list[list[str]] = []
    pulled = False

    def _fake_git(_root, args, timeout_s=15.0):
        nonlocal pulled
        calls.append(list(args))
        if args[:2] == ["status", "--porcelain"]:
            return _cp("")
        if args[:2] == ["rev-parse", "HEAD"]:
            return _cp("bbbbbbb2222222\n" if pulled else "aaaaaaa1111111\n")
        if args[:2] == ["ls-remote", "--heads"]:
            return _cp("bbbbbbb2222222\trefs/heads/main\n")
        if args[:2] == ["pull", "--ff-only"]:
            pulled = True
            return _cp("Updating aaaaaaa..bbbbbbb\n")
        return _cp("")

    monkeypatch.setattr(self_update, "run_git", _fake_git)
    monkeypatch.setattr(self_update, "_installed_dist_version", lambda: "0.2.33")
    monkeypatch.setattr(self_update, "_refresh_editable_metadata", lambda _r, **_kw: True)

    res = self_update.check_and_refresh_gatekit(command="verify", repo_root=tmp_path)
    assert res.checked is True
    assert res.updated is True
    assert res.reexec_needed is True
    assert "pulled origin/main" in res.message
    assert "refreshed dist-info" in res.message
    assert any(c[:2] == ["pull", "--ff-only"] for c in calls)


def test_self_update_skips_git_pull_when_dirty_but_refreshes_dist_info(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.delenv("GATEKIT_NO_AUTO_UPDATE", raising=False)
    monkeypatch.delenv("GATEKIT_SELF_UPDATED", raising=False)
    (tmp_path / ".git").mkdir()
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "0.2.34"\n', encoding="utf-8")

    calls: list[list[str]] = []

    def _fake_git(_root, args, timeout_s=15.0):
        calls.append(list(args))
        if args[:2] == ["status", "--porcelain"]:
            return _cp(" M src/gatekit/cli.py\n")
        return _cp("")

    monkeypatch.setattr(self_update, "run_git", _fake_git)
    monkeypatch.setattr(self_update, "_installed_dist_version", lambda: "0.2.31")
    monkeypatch.setattr(self_update, "_refresh_editable_metadata", lambda _r, **_kw: True)

    res = self_update.check_and_refresh_gatekit(command="verify", repo_root=tmp_path)
    assert res.checked is True
    assert res.updated is True
    assert res.reexec_needed is False
    assert not any(c[:2] == ["pull", "--ff-only"] for c in calls)
    assert "refreshed dist-info" in res.message


def test_self_update_does_not_claim_pulled_when_local_is_ahead_of_origin(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.delenv("GATEKIT_NO_AUTO_UPDATE", raising=False)
    monkeypatch.delenv("GATEKIT_SELF_UPDATED", raising=False)
    (tmp_path / ".git").mkdir()
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "0.2.44"\n', encoding="utf-8")

    def _fake_git(_root, args, timeout_s=15.0):
        if args[:2] == ["status", "--porcelain"]:
            return _cp("")
        if args[:2] == ["rev-parse", "HEAD"]:
            return _cp("aaaaaaa1111111\n")
        if args[:2] == ["ls-remote", "--heads"]:
            return _cp("bbbbbbb2222222\trefs/heads/main\n")
        if args[:2] == ["pull", "--ff-only"]:
            return _cp("Already up to date.\n")
        return _cp("")

    monkeypatch.setattr(self_update, "run_git", _fake_git)
    monkeypatch.setattr(self_update, "_installed_dist_version", lambda: "0.2.44")

    res = self_update.check_and_refresh_gatekit(command="verify", repo_root=tmp_path)
    assert res.checked is True
    assert res.updated is False
    assert res.reexec_needed is False
    assert res.message == ""


def test_self_update_windows_patches_metadata_inplace_without_pip(tmp_path: Path, monkeypatch):
    dist_dir = tmp_path / "gatekit-0.2.42.dist-info"
    dist_dir.mkdir()
    meta = dist_dir / "METADATA"
    meta.write_text("Metadata-Version: 2.1\nName: gatekit\nVersion: 0.2.42\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "0.2.44"\n', encoding="utf-8")

    class _FakeDist:
        _path = dist_dir

    pip_called = False

    def _forbid_pip(*_a, **_kw):
        nonlocal pip_called
        pip_called = True
        raise AssertionError("pip must not be invoked on win32")

    monkeypatch.setattr(self_update.sys, "platform", "win32")
    monkeypatch.setattr(self_update.importlib.metadata, "distribution", lambda _n: _FakeDist())
    monkeypatch.setattr(self_update.subprocess, "run", _forbid_pip)

    ok = self_update._refresh_editable_metadata(tmp_path, target_version="0.2.44")
    assert ok is True
    assert pip_called is False
    assert "Version: 0.2.44" in meta.read_text(encoding="utf-8")
