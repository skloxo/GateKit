"""Generic WSL2 ext4 staging runner to bypass Windows 9P/DrvFs I/O latency for heavy gates."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path
from typing import Any

DEFAULT_WSL_EXCLUDES = ("__pycache__", ".pytest_cache", ".git", ".venv", "node_modules", "dist")

_BOOTSTRAP_PY = """
import base64, json, os, shutil, subprocess, sys
from pathlib import Path
cfg = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))
repo = Path(cfg["repo_wsl"])
stage = Path(cfg["stage_dir"])
stage.mkdir(parents=True, exist_ok=True)
sync_paths = cfg.get("sync_paths") or []
excludes = [f"--exclude={e}" for e in (cfg.get("exclude") or [])]
if sync_paths:
    sources = [str(repo / p) for p in sync_paths if (repo / p).exists()]
    if sources:
        subprocess.run(["rsync", "-a", "--delete", *excludes, *sources, f"{stage}/"], check=True)
else:
    subprocess.run(["rsync", "-a", "--delete", *excludes, f"{repo}/", f"{stage}/"], check=True)
for item in (cfg.get("symlink_paths") or []):
    if isinstance(item, dict):
        link_p = stage / str(item["link"])
        target_p = Path(str(item["target"]))
        if not target_p.is_absolute():
            target_p = repo / target_p
    else:
        link_p = stage / str(item)
        target_p = repo / str(item)
    if not target_p.exists():
        continue
    link_p.parent.mkdir(parents=True, exist_ok=True)
    if link_p.is_symlink():
        if os.readlink(link_p) == str(target_p):
            continue
        link_p.unlink()
    elif link_p.exists():
        shutil.rmtree(link_p) if link_p.is_dir() else link_p.unlink()
    link_p.symlink_to(target_p)
run_cwd = stage / cfg["rel_cwd"] if cfg.get("rel_cwd") else stage
raise SystemExit(subprocess.run(cfg["cmd"], cwd=str(run_cwd)).returncode)
""".strip()


def windows_path_to_wsl(path: Path | str) -> str:
    """Convert a Windows drive path (C:\\a\\b) to WSL mount path (/mnt/c/a/b)."""
    raw = str(path).replace("\\", "/")
    m = re.match(r"^([A-Za-z]):/(.*)$", raw)
    if m:
        return f"/mnt/{m.group(1).lower()}/{m.group(2)}"
    return raw


def _normalize_cmd_for_wsl(cmd: list[str], python_bin: str = "python3") -> list[str]:
    if not cmd:
        return []
    first = cmd[0]
    low = Path(first).name.lower()
    if low in ("python", "python.exe", "python3", "python3.exe"):
        return [python_bin, *cmd[1:]]
    return list(cmd)


def build_wsl_ext4_command(
    cmd: list[str],
    *,
    repo_root: Path,
    gate_cwd: Path,
    wsl_ext4_cfg: dict[str, Any] | None,
) -> list[str] | None:
    """Wrap a gate command to execute inside a WSL2 ext4 staging directory when beneficial.

    Returns None when WSL2 ext4 staging is unnecessary (already on native Linux ext4)
    or unavailable (no wsl.exe on Windows), allowing seamless fallback to the original cmd.
    """
    if not wsl_ext4_cfg or not cmd:
        return None

    repo_resolved = Path(repo_root).resolve()
    cwd_resolved = Path(gate_cwd).resolve()
    try:
        rel_cwd = cwd_resolved.relative_to(repo_resolved).as_posix()
        if rel_cwd == ".":
            rel_cwd = ""
    except ValueError:
        rel_cwd = ""

    repo_wsl = windows_path_to_wsl(repo_resolved)
    on_windows = sys.platform == "win32"
    if on_windows:
        if shutil.which("wsl") is None:
            return None
    else:
        # On Linux, only stage when running on slow DrvFs (/mnt/<drive>/...)
        if not re.match(r"^/mnt/[a-z]/", repo_wsl):
            return None
        if shutil.which("rsync") is None:
            return None

    slug = hashlib.sha1(repo_wsl.encode("utf-8", errors="replace")).hexdigest()[:10]
    stage_dir = str(wsl_ext4_cfg.get("stage_dir") or f"/tmp/gatekit_ext4_{slug}")
    python_bin = str(wsl_ext4_cfg.get("python_bin") or "python3")
    excludes = list(wsl_ext4_cfg.get("exclude")) if wsl_ext4_cfg.get("exclude") is not None else list(DEFAULT_WSL_EXCLUDES)
    payload = {
        "repo_wsl": repo_wsl,
        "stage_dir": stage_dir,
        "rel_cwd": rel_cwd,
        "sync_paths": list(wsl_ext4_cfg.get("sync_paths") or []),
        "symlink_paths": list(wsl_ext4_cfg.get("symlink_paths") or []),
        "exclude": excludes,
        "cmd": _normalize_cmd_for_wsl(cmd, python_bin=python_bin),
    }
    b64 = base64.b64encode(json.dumps(payload, ensure_ascii=False).encode("utf-8")).decode("ascii")

    if on_windows:
        distro = str(wsl_ext4_cfg.get("distro") or "").strip()
        prefix = ["wsl", "-d", distro, "--"] if distro else ["wsl", "--"]
        return [*prefix, python_bin, "-c", _BOOTSTRAP_PY, b64]
    return [python_bin, "-c", _BOOTSTRAP_PY, b64]
