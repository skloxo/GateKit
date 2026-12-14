"""Shared Git subprocess helpers and POSIX glob utilities (SSOT)."""

from __future__ import annotations

import functools
import os
import re
import shutil
import subprocess
from pathlib import Path


@functools.lru_cache(maxsize=1)
def find_git_executable() -> str:
    """Resolve git binary from PATH, with Windows fallback for standard/portable Git installs."""
    override = os.environ.get("GATEKIT_GIT_BIN")
    if override and Path(override).is_file():
        return override
    found = shutil.which("git")
    if found:
        return found
    if os.name == "nt":
        candidates: list[Path] = [
            Path(r"C:\Program Files\Git\cmd\git.exe"),
            Path(r"C:\Program Files (x86)\Git\cmd\git.exe"),
            Path.home() / "AppData" / "Local" / "Programs" / "Git" / "cmd" / "git.exe",
        ]
        wb_versions = Path(r"C:\Program Files\WorkBuddy\versions")
        if wb_versions.is_dir():
            for ver_dir in sorted(wb_versions.iterdir(), reverse=True):
                candidates.append(ver_dir / "resources" / "vendor" / "PortableGit" / "cmd" / "git.exe")
        for cand in candidates:
            if cand.is_file():
                return str(cand)
    return "git"


_WSL_DRVFS_RE = re.compile(r"^/mnt/[a-zA-Z](/|$)")


def _is_wsl_drvfs_path(repo_root: Path) -> bool:
    """Return True when running inside WSL and targeting a Windows DrvFs mount (/mnt/<drive>/...)."""
    if os.name != "posix":
        return False
    if not (os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP")):
        return False
    try:
        resolved = str(repo_root.resolve())
    except OSError:
        resolved = str(repo_root)
    return _WSL_DRVFS_RE.match(resolved) is not None


@functools.lru_cache(maxsize=1)
def _find_wsl_windows_git() -> str | None:
    """Locate Windows git.exe from inside WSL for fast, index-consistent DrvFs queries."""
    found = shutil.which("git.exe")
    if found:
        return found
    for cand in (
        Path("/mnt/c/Program Files/Git/cmd/git.exe"),
        Path("/mnt/c/Program Files (x86)/Git/cmd/git.exe"),
    ):
        try:
            if cand.is_file():
                return str(cand)
        except OSError:
            continue
    return None


def _build_git_cmd(repo_root: Path, args: list[str]) -> list[str]:
    """Build a read-only git command with UTF-8, safe.directory=*, and WSL DrvFs fast-path."""
    override = os.environ.get("GATEKIT_GIT_BIN")
    if not override and _is_wsl_drvfs_path(repo_root):
        win_git = _find_wsl_windows_git()
        if win_git:
            return [win_git, "-c", "core.quotepath=false", "-c", "safe.directory=*", *args]
        return [
            find_git_executable(),
            "-c", "core.quotepath=false",
            "-c", "safe.directory=*",
            "-c", "core.filemode=false",
            *args,
        ]
    return [find_git_executable(), "-c", "core.quotepath=false", "-c", "safe.directory=*", *args]


def run_git(repo_root: Path, args: list[str], timeout_s: float = 15.0) -> subprocess.CompletedProcess[str]:
    """Run a read-only Git command with UTF-8 output and safe.directory=*."""
    return subprocess.run(
        _build_git_cmd(repo_root, args),
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
    )


def run_git_bytes(repo_root: Path, args: list[str], timeout_s: float = 20.0) -> subprocess.CompletedProcess[bytes]:
    """Run a Git command returning raw bytes (e.g. -z NUL-delimited output)."""
    return subprocess.run(
        _build_git_cmd(repo_root, args),
        cwd=str(repo_root),
        capture_output=True,
        timeout=timeout_s,
    )


def rev_parse_short(repo_root: Path, timeout_s: float = 2.0) -> str | None:
    """Return short HEAD SHA for a git repository, or None on error."""
    try:
        res = run_git(repo_root, ["rev-parse", "--short", "HEAD"], timeout_s=timeout_s)
        sha = res.stdout.strip()
        if res.returncode == 0 and sha:
            return sha
    except Exception:
        pass
    return None


def normalize_rel_path(path: str) -> str:
    """Normalize Windows/POSIX relative paths to clean forward-slash paths."""
    norm = path.strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


@functools.lru_cache(maxsize=1024)
def _compile_glob(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX glob with true `**` multi-directory support to a regex."""
    pat = normalize_rel_path(pattern)
    i = 0
    n = len(pat)
    out: list[str] = [r"\A"]
    while i < n:
        if pat[i : i + 3] == "**/":
            out.append("(?:.+/)?")
            i += 3
        elif pat[i : i + 2] == "**":
            out.append(".*")
            i += 2
        elif pat[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            out.append("[^/]")
            i += 1
        elif pat[i] == "[":
            j = i + 1
            if j < n and pat[j] in ("!", "^"):
                j += 1
            if j < n and pat[j] == "]":
                j += 1
            while j < n and pat[j] != "]":
                j += 1
            if j >= n:
                out.append(r"\[")
                i += 1
            else:
                stuff = pat[i + 1 : j].replace("\\", "\\\\")
                if stuff.startswith("!"):
                    stuff = "^" + stuff[1:]
                elif stuff.startswith("^"):
                    stuff = "\\" + stuff
                out.append(f"[{stuff}]")
                i = j + 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    out.append(r"\Z")
    return re.compile("".join(out))


def match_glob(path: str, pattern: str) -> bool:
    """Match a relative path against a POSIX glob pattern (normalizing backslashes)."""
    norm_path = normalize_rel_path(path)
    if not norm_path:
        return False
    return _compile_glob(pattern).match(norm_path) is not None


def match_any_glob(path: str, patterns: list[str]) -> bool:
    """Return True if path matches any glob pattern in patterns."""
    norm_path = normalize_rel_path(path)
    return any(_compile_glob(p).match(norm_path) is not None for p in patterns)
