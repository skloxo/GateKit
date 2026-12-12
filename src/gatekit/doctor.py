"""Environment and dependency diagnostics for GateKit (`gatekit doctor`)."""
from __future__ import annotations

import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .audit_gates import _find_node_tool_cmd, find_tool_binary
from .diff_classifier import find_git_executable
from .hook_installer import PLUGIN_NAME
from .release_guard import discover_projects_json


@dataclass
class DoctorCheck:
    name: str
    status: str  # "ok" | "warn" | "fail"
    detail: str
    path: str = ""
    required: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DoctorReport:
    ok: bool
    strict_ok: bool
    checks: list[DoctorCheck] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "strict_ok": self.strict_ok,
            "checks": [c.to_dict() for c in self.checks],
        }

    def format_text(self) -> str:
        lines = ["=== GateKit Doctor ==="]
        for c in self.checks:
            tag = c.status.upper()
            loc = f" ({c.path})" if c.path else ""
            lines.append(f"  [{tag:<4}] {c.name:<18} {c.detail}{loc}")
        summary = "READY" if self.ok else "ACTION REQUIRED"
        lines.append(f"Summary: {summary} ({len(self.checks)} checks)")
        return "\n".join(lines)


def _probe_version(cmd: list[str], timeout_s: float = 4.0) -> str:
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
        )
        out = (res.stdout or res.stderr or "").strip().splitlines()
        return out[0].strip() if out else f"exit={res.returncode}"
    except Exception as exc:
        return f"error: {exc}"


def run_doctor(
    repo_root: str | Path = ".",
    *,
    projects_json_path: str | Path | None = None,
) -> DoctorReport:
    """Inspect core runtime, projects.json, external audit binaries, and Antigravity hook."""
    from . import get_version_info

    root = Path(repo_root).resolve()
    checks: list[DoctorCheck] = []

    # 1. Python
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    py_ok = sys.version_info >= (3, 10)
    checks.append(DoctorCheck(
        name="python",
        status="ok" if py_ok else "fail",
        detail=f"Python {py_ver}" + ("" if py_ok else " (requires >=3.10)"),
        path=sys.executable,
        required=True,
    ))

    # 2. GateKit source
    checks.append(DoctorCheck(
        name="gatekit",
        status="ok",
        detail=get_version_info(),
        path=str(Path(__file__).resolve().parent),
        required=True,
    ))

    # 3. Git
    git_bin = find_git_executable()
    git_resolved = shutil.which(git_bin) or (git_bin if Path(git_bin).is_file() else None)
    if git_resolved:
        checks.append(DoctorCheck(
            name="git",
            status="ok",
            detail=_probe_version([git_resolved, "--version"]),
            path=git_resolved,
            required=True,
        ))
        if (root / ".git").exists():
            try:
                own = subprocess.run(
                    [git_resolved, "-C", str(root), "rev-parse", "--git-dir"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5,
                )
                if own.returncode != 0 and "dubious ownership" in (own.stderr or "").lower():
                    checks.append(DoctorCheck(
                        name="git-safe-directory",
                        status="warn",
                        detail=f"dubious ownership; run: git config --global --add safe.directory {root.as_posix()}",
                        path=str(root),
                    ))
            except Exception:
                pass
    else:
        checks.append(DoctorCheck(
            name="git",
            status="fail",
            detail="git executable not found",
            required=True,
        ))

    # 4. projects.json
    try:
        pjson = discover_projects_json(projects_json_path, start_dir=root)
        checks.append(DoctorCheck(
            name="projects.json",
            status="ok",
            detail="found",
            path=str(pjson),
        ))
    except FileNotFoundError:
        checks.append(DoctorCheck(
            name="projects.json",
            status="warn",
            detail="not found (optional; needed for drift-watch)",
        ))

    # 5. ast-grep
    sg = find_tool_binary("ast-grep", "ast-grep", "AST_GREP_BIN")
    if sg:
        checks.append(DoctorCheck(
            name="ast-grep",
            status="ok",
            detail=_probe_version([str(sg), "--version"]),
            path=str(sg),
        ))
    else:
        checks.append(DoctorCheck(
            name="ast-grep",
            status="warn",
            detail="not installed (ast_grep gate will SKIP unless --strict)",
        ))

    # 6. open-ontologies
    oo = find_tool_binary("open-ontologies", "open-ontologies", "OPEN_ONTOLOGIES_BIN")
    if oo:
        ver_out = _probe_version([str(oo), "version"])
        if ver_out.lower().startswith("error"):
            ver_out = "installed"
        checks.append(DoctorCheck(
            name="open-ontologies",
            status="ok",
            detail=ver_out,
            path=str(oo),
        ))
    else:
        checks.append(DoctorCheck(
            name="open-ontologies",
            status="warn",
            detail="not installed (shacl gate will SKIP unless --strict)",
        ))

    # 7. knip & 8. jscpd
    for tool_name in ("knip", "jscpd"):
        cmd = _find_node_tool_cmd(root, root, tool_name)
        if cmd:
            mode = "npx fallback" if len(cmd) > 1 else "direct binary"
            checks.append(DoctorCheck(
                name=tool_name,
                status="ok",
                detail=f"available ({mode})",
                path=" ".join(cmd),
            ))
        else:
            checks.append(DoctorCheck(
                name=tool_name,
                status="warn",
                detail=f"not installed ({tool_name} gate will SKIP unless --strict)",
            ))

    # 9. Antigravity hook
    hook_file = Path.home() / ".gemini" / "config" / "plugins" / PLUGIN_NAME / "hooks.json"
    if hook_file.is_file():
        checks.append(DoctorCheck(
            name="antigravity-hook",
            status="ok",
            detail="installed",
            path=str(hook_file.parent),
        ))
    else:
        checks.append(DoctorCheck(
            name="antigravity-hook",
            status="warn",
            detail="not installed (run `gatekit hook install` to enable)",
        ))

    ok = all(c.status != "fail" for c in checks)
    strict_ok = all(c.status == "ok" for c in checks)
    return DoctorReport(ok=ok, strict_ok=strict_ok, checks=checks)
