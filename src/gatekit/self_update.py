"""Pre-run GateKit freshness guard: ensure latest source & editable metadata before gating."""

from __future__ import annotations

import importlib.metadata
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from .git_utils import run_git

AUTO_UPDATE_COMMANDS = frozenset({"verify", "audit", "release-check", "drift-watch", "init", "advise"})


@dataclass
class SelfUpdateResult:
    checked: bool
    updated: bool = False
    reexec_needed: bool = False
    message: str = ""


def _read_pyproject_version(pyproject: Path) -> str | None:
    try:
        text = pyproject.read_text(encoding="utf-8")
    except OSError:
        return None
    try:
        import tomllib

        ver = tomllib.loads(text).get("project", {}).get("version")
        if ver:
            return str(ver)
    except Exception:
        m = re.search(r'^\s*version\s*=\s*["\']([^"\']+)["\']', text, re.MULTILINE)
        if m:
            return m.group(1)
    return None


def _installed_dist_version() -> str | None:
    try:
        return importlib.metadata.version("gatekit")
    except Exception:
        return None


def _patch_dist_info_version_inplace(new_ver: str) -> bool:
    """Safely update editable dist-info METADATA Version line without touching running .exe files."""
    try:
        dist = importlib.metadata.distribution("gatekit")
        dist_path = getattr(dist, "_path", None)
        if not dist_path:
            return False
        meta_file = Path(dist_path) / "METADATA"
        if not meta_file.is_file():
            return False
        text = meta_file.read_text(encoding="utf-8")
        updated_text, count = re.subn(
            r"^Version:\s*.+$",
            f"Version: {new_ver}",
            text,
            count=1,
            flags=re.MULTILINE,
        )
        if count != 1:
            return False
        if updated_text != text:
            meta_file.write_text(updated_text, encoding="utf-8")
        return True
    except Exception:
        return False


def _refresh_editable_metadata(gk_root: Path, timeout_s: float = 15.0, *, target_version: str | None = None) -> bool:
    """Refresh editable dist-info metadata silently (handles Windows .exe lock & PEP 668)."""
    if sys.platform == "win32":
        # Never run `pip install -e` while `gatekit.exe` is executing on Windows (file lock corrupts site-packages).
        ver = target_version or _read_pyproject_version(gk_root / "pyproject.toml")
        return _patch_dist_info_version_inplace(ver) if ver else False
    base = [sys.executable, "-m", "pip", "install", "--no-deps", "-e", str(gk_root), "-q"]
    attempts: list[list[str]] = []
    if sys.platform.startswith("linux"):
        attempts.append([*base, "--break-system-packages", "--no-build-isolation"])
        attempts.append([*base, "--break-system-packages"])
    attempts.append([*base, "--no-build-isolation"])
    attempts.append(base)
    for cmd in attempts:
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
            if res.returncode == 0:
                return True
        except Exception:
            continue
    return False


def check_and_refresh_gatekit(
    *,
    command: str,
    repo_root: Path | None = None,
    remote_timeout_s: float = 3.0,
) -> SelfUpdateResult:
    """Ensure GateKit is at latest origin/main (when clean) and editable dist-info matches source."""
    if command not in AUTO_UPDATE_COMMANDS:
        return SelfUpdateResult(checked=False)
    if os.environ.get("GATEKIT_NO_AUTO_UPDATE", "").strip().lower() in {"1", "true", "yes"}:
        return SelfUpdateResult(checked=False)
    if os.environ.get("GATEKIT_SELF_UPDATED", "").strip() == "1":
        return SelfUpdateResult(checked=False)
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return SelfUpdateResult(checked=False)

    gk_root = (repo_root or Path(__file__).resolve().parents[2]).resolve()
    pyproject = gk_root / "pyproject.toml"
    if not pyproject.is_file():
        return SelfUpdateResult(checked=False)

    updated = False
    reexec_needed = False
    notes: list[str] = []

    # 1. Remote origin/main freshness check (only when GateKit working tree is clean)
    if (gk_root / ".git").exists():
        try:
            dirty = run_git(gk_root, ["status", "--porcelain"], timeout_s=2.0)
            if dirty.returncode == 0 and not dirty.stdout.strip():
                head = run_git(gk_root, ["rev-parse", "HEAD"], timeout_s=2.0)
                remote = run_git(
                    gk_root,
                    ["ls-remote", "--heads", "origin", "main"],
                    timeout_s=remote_timeout_s,
                )
                local_sha = head.stdout.strip() if head.returncode == 0 else ""
                remote_line = remote.stdout.strip().splitlines()[0] if (remote.returncode == 0 and remote.stdout.strip()) else ""
                remote_sha = remote_line.split()[0] if remote_line else ""
                if local_sha and remote_sha and local_sha != remote_sha:
                    pull = run_git(gk_root, ["pull", "--ff-only", "origin", "main"], timeout_s=10.0)
                    if pull.returncode == 0:
                        after = run_git(gk_root, ["rev-parse", "HEAD"], timeout_s=2.0)
                        after_sha = after.stdout.strip() if after.returncode == 0 else ""
                        if after_sha and after_sha != local_sha:
                            updated = True
                            reexec_needed = True
                            notes.append(f"pulled origin/main ({local_sha[:7]} -> {after_sha[:7]})")
        except Exception:
            pass

    # 2. Local editable metadata parity check (catches Syncthing & git pull updates offline)
    src_ver = _read_pyproject_version(pyproject)
    dist_ver = _installed_dist_version()
    if src_ver and dist_ver != src_ver:
        if _refresh_editable_metadata(gk_root, target_version=src_ver):
            updated = True
            notes.append(f"refreshed dist-info ({dist_ver or '-'} -> {src_ver})")

    return SelfUpdateResult(
        checked=True,
        updated=updated,
        reexec_needed=reexec_needed,
        message="; ".join(notes),
    )
