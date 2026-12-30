"""Environment and dependency diagnostics for GateKit (`gatekit doctor`)."""
from __future__ import annotations

import platform
import shutil
import site
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from importlib import metadata as importlib_metadata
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
    from . import __version__, get_version_info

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

    # 2. GateKit source & dist-info metadata
    checks.append(DoctorCheck(
        name="gatekit",
        status="ok",
        detail=get_version_info(),
        path=str(Path(__file__).resolve().parent),
        required=True,
    ))

    interp_bin = Path(sys.executable).resolve().parent
    interp_scripts = (interp_bin / "Scripts").resolve() if sys.platform == "win32" else interp_bin
    user_bin = Path(site.getuserbase()) / ("Scripts" if sys.platform == "win32" else "bin")
    which_gk = shutil.which("gatekit")
    if not which_gk:
        checks.append(DoctorCheck(
            name="gatekit-path",
            status="warn",
            detail=f"not on PATH; add {interp_scripts} or {user_bin} to PATH",
        ))
    else:
        which_dir = Path(which_gk).resolve().parent
        user_bin_resolved = user_bin.resolve() if user_bin.exists() else user_bin
        if which_dir in {interp_bin, interp_scripts, user_bin_resolved}:
            checks.append(DoctorCheck(
                name="gatekit-path",
                status="ok",
                detail="on PATH (matches interpreter)",
                path=which_gk,
            ))
        else:
            checks.append(DoctorCheck(
                name="gatekit-path",
                status="warn",
                detail=f"PATH resolves to {which_dir}, expected {interp_scripts}",
                path=which_gk,
            ))

    try:
        dist_ver = importlib_metadata.version("gatekit")
        if dist_ver != __version__:
            checks.append(DoctorCheck(
                name="dist-metadata",
                status="warn",
                detail=f"metadata={dist_ver} != source={__version__}; refresh editable dist-info",
            ))
        else:
            checks.append(DoctorCheck(
                name="dist-metadata",
                status="ok",
                detail=f"dist-info=={dist_ver}",
            ))
    except importlib_metadata.PackageNotFoundError:
        checks.append(DoctorCheck(
            name="dist-metadata",
            status="warn",
            detail=f"dist-info not found (source={__version__}); run pip install --no-build-isolation --no-deps -e .",
        ))

    if sys.platform == "win32":
        perf_detail = "Windows host; heavy pytest runs faster in WSL2"
    elif "microsoft" in platform.release().lower():
        perf_detail = "WSL2 runtime (optimal for heavy pytest)"
    else:
        perf_detail = "POSIX runtime"
    checks.append(DoctorCheck(
        name="runtime-perf",
        status="ok",
        detail=perf_detail,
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

    # 8b. vulture (optional Python dead-code audit)
    v_bin = find_tool_binary("vulture", "vulture", "VULTURE_BIN")
    if v_bin:
        checks.append(DoctorCheck(
            name="vulture",
            status="ok",
            detail=_probe_version([str(v_bin), "--version"]),
            path=str(v_bin),
        ))
    else:
        checks.append(DoctorCheck(
            name="vulture",
            status="warn",
            detail="not installed (vulture gate will SKIP unless --strict)",
        ))

    # 8c. ruff (optional fast Python static syntax/F821 gate)
    r_bin = find_tool_binary("ruff", "ruff", "RUFF_BIN")
    if r_bin:
        checks.append(DoctorCheck(
            name="ruff",
            status="ok",
            detail=_probe_version([str(r_bin), "--version"]),
            path=str(r_bin),
        ))
    else:
        checks.append(DoctorCheck(
            name="ruff",
            status="warn",
            detail="not installed (ruff gate will SKIP unless --strict)",
        ))

    # 8c. tbls (optional DB schema & FK lint)
    tbls_bin = find_tool_binary("tbls", "tbls", "TBLS_BIN")
    if tbls_bin:
        checks.append(DoctorCheck(
            name="tbls",
            status="ok",
            detail=_probe_version([str(tbls_bin), "version"]),
            path=str(tbls_bin),
        ))
    else:
        checks.append(DoctorCheck(
            name="tbls",
            status="warn",
            detail="not installed (tbls gate will SKIP unless --strict)",
        ))

    # 8d. deptry (optional Python dependency hygiene gate)
    d_bin = find_tool_binary("deptry", "deptry", "DEPTRY_BIN")
    if d_bin:
        checks.append(DoctorCheck(
            name="deptry",
            status="ok",
            detail=_probe_version([str(d_bin), "--version"]),
            path=str(d_bin),
        ))
    else:
        checks.append(DoctorCheck(
            name="deptry",
            status="warn",
            detail="not installed (deptry gate will SKIP unless --strict)",
        ))

    # 8e. schemathesis (optional OpenAPI fuzzing gate)
    s_bin = find_tool_binary("schemathesis", "schemathesis", "SCHEMATHESIS_BIN")
    if s_bin:
        checks.append(DoctorCheck(
            name="schemathesis",
            status="ok",
            detail=_probe_version([str(s_bin), "--version"]),
            path=str(s_bin),
        ))
    else:
        checks.append(DoctorCheck(
            name="schemathesis",
            status="warn",
            detail="not installed (schemathesis gate will SKIP unless --strict)",
        ))

    # 8f. Optional external single-binary adapters (oxlint / osv-scanner / gitleaks / lychee / actionlint)
    for label, exe_name, env_var, ver_arg in (
        ("oxlint", "oxlint", "OXLINT_BIN", "--version"),
        ("osv-scanner", "osv-scanner", "OSV_SCANNER_BIN", "--version"),
        ("gitleaks", "gitleaks", "GITLEAKS_BIN", "version"),
        ("lychee", "lychee", "LYCHEE_BIN", "--version"),
        ("actionlint", "actionlint", "ACTIONLINT_BIN", "--version"),
    ):
        ext_bin = find_tool_binary(exe_name, exe_name, env_var)
        if ext_bin:
            checks.append(DoctorCheck(
                name=label,
                status="ok",
                detail=_probe_version([str(ext_bin), ver_arg]),
                path=str(ext_bin),
            ))
        else:
            checks.append(DoctorCheck(
                name=label,
                status="warn",
                detail=f"not installed ({label} gate will SKIP unless --strict)",
            ))

    # 9. Antigravity hook (verify installed scripts match current source to catch node drift)
    hook_dir = Path.home() / ".gemini" / "config" / "plugins" / PLUGIN_NAME
    hook_file = hook_dir / "hooks.json"
    if hook_file.is_file():
        import hashlib

        src_hooks = Path(__file__).resolve().parent / "hooks"
        dst_scripts = hook_dir / "scripts"
        drifted: list[str] = []
        for fn in ("ast_guard_hook.py", "hook_checks.py"):
            src_f = src_hooks / fn
            dst_f = dst_scripts / fn
            if not src_f.is_file():
                continue
            if not dst_f.is_file():
                drifted.append(f"missing {fn}")
            elif hashlib.sha256(src_f.read_bytes()).digest() != hashlib.sha256(dst_f.read_bytes()).digest():
                drifted.append(f"outdated {fn}")
        if drifted:
            checks.append(DoctorCheck(
                name="antigravity-hook",
                status="warn",
                detail=f"hook drift ({', '.join(drifted)}); run `gatekit hook install`",
                path=str(hook_dir),
            ))
        else:
            checks.append(DoctorCheck(
                name="antigravity-hook",
                status="ok",
                detail="installed (in sync)",
                path=str(hook_dir),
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
