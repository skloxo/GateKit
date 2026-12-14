"""GateKit 2.0 universal audit gates: SHACL data audit + ast-grep + Knip + jscpd.

Zero business logic: any project provides declarative config files
(`sgconfig.yml`, `knip.json`, `.jscpd.json`, `shapes.ttl`) and gets a uniform
AuditGateResult contract. Missing external binaries gracefully degrade to `skipped`.
"""
from __future__ import annotations

import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class AuditGateResult:
    gate: str
    passed: bool
    skipped: bool = False
    skip_reason: str = ""
    errors: int = 0
    warnings: int = 0
    duration_s: float = 0.0
    summary: str = ""
    details: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def find_tool_binary(tool_dir: str, exe_stem: str, env_var: str) -> Path | None:
    env_val = os.environ.get(env_var, "").strip()
    if env_val and Path(env_val).is_file():
        return Path(env_val)
    exe_name = f"{exe_stem}.exe" if sys.platform == "win32" else exe_stem
    home_bin = Path.home() / ".gemini" / "tools" / tool_dir / exe_name
    if home_bin.is_file():
        return home_bin
    found = shutil.which(exe_name) or shutil.which(exe_stem)
    return Path(found) if found else None


def run_ast_grep_gate(
    project_root: Path,
    targets: list[str] | None = None,
    *,
    config_file: str | None = None,
    preset: str | None = None,
    exclude: list[str] | None = None,
    strict: bool = False,
) -> AuditGateResult:
    project_root = Path(project_root).resolve()
    explicit_cfg = config_file is not None
    if preset == "anti_fake_ui" and not explicit_cfg:
        cfg = Path(__file__).resolve().parent / "rules" / "anti_fake_ui" / "sgconfig.yml"
        cfg_rel = str(cfg)
    else:
        cfg_rel = config_file or "sgconfig.yml"
        cfg = project_root / cfg_rel
    if not cfg.is_file():
        if explicit_cfg or strict:
            return AuditGateResult("ast_grep", False, errors=1, summary=f"missing config: {cfg_rel}")
        return AuditGateResult("ast_grep", True, skipped=True, skip_reason=f"no {cfg_rel}")
    sg = find_tool_binary("ast-grep", "ast-grep", "AST_GREP_BIN")
    if sg is None:
        if strict:
            return AuditGateResult("ast_grep", False, errors=1, summary="ast-grep binary not installed")
        return AuditGateResult("ast_grep", True, skipped=True, skip_reason="ast-grep binary not installed")

    scan_dirs = [str(project_root / t) for t in (targets or ["frontend/src", "backend/app", "src"]) if (project_root / t).exists()]
    if not scan_dirs:
        scan_dirs = [str(project_root)]

    t0 = time.perf_counter()
    res = subprocess.run(
        [str(sg), "scan", "-c", str(cfg), "--json=compact", *scan_dirs],
        cwd=str(project_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    dt = round(time.perf_counter() - t0, 3)
    raw_out = res.stdout.strip()
    if res.returncode != 0 and not raw_out.startswith("["):
        err_msg = (res.stderr or res.stdout or f"exit={res.returncode}").strip()
        return AuditGateResult(
            gate="ast_grep",
            passed=False,
            errors=1,
            duration_s=dt,
            summary=f"ast-grep error (exit={res.returncode})",
            details=[err_msg[:300]],
        )
    items = json.loads(raw_out) if raw_out.startswith("[") else []
    errs, warns = [], 0
    if exclude:
        from .git_utils import match_any_glob, normalize_rel_path
    for it in items:
        raw_file = str(it.get("file", ""))
        if exclude and raw_file:
            rel_file = normalize_rel_path(raw_file)
            if match_any_glob(rel_file, exclude):
                continue
        sev = str(it.get("severity", "error")).lower()
        if sev == "error":
            f = Path(raw_file).name
            ln = int(it.get("range", {}).get("start", {}).get("line", 0)) + 1
            errs.append(f"[{it.get('ruleId')}] {f}:{ln} -> {it.get('message')}")
        else:
            warns += 1
    gate_name = "ast_grep:anti_fake_ui" if preset == "anti_fake_ui" else "ast_grep"
    return AuditGateResult(
        gate=gate_name,
        passed=len(errs) == 0,
        errors=len(errs),
        warnings=warns,
        duration_s=dt,
        summary=f"err={len(errs)}, warn={warns}",
        details=errs[:15],
    )


def run_shacl_gate(
    data_ttl: Path,
    shapes_ttl: Path,
    *,
    strict: bool = False,
    explicit_shapes: bool = False,
) -> AuditGateResult:
    from .shacl_gate import execute_shacl_gate

    oo = find_tool_binary("open-ontologies", "open-ontologies", "OPEN_ONTOLOGIES_BIN")
    return AuditGateResult(
        **execute_shacl_gate(data_ttl, shapes_ttl, oo_bin=oo, strict=strict, explicit_shapes=explicit_shapes)
    )


def _find_node_tool_cmd(project_root: Path, work_dir: Path, bin_name: str) -> list[str] | None:
    """Prefer local node_modules/.bin/<tool> or global binary before falling back to npx --yes."""
    exe = f"{bin_name}.cmd" if sys.platform == "win32" else bin_name
    for base in (work_dir, project_root, project_root / "frontend"):
        local_bin = base / "node_modules" / ".bin" / exe
        if local_bin.is_file():
            return [str(local_bin)]
    global_bin = shutil.which(exe) or shutil.which(bin_name)
    if global_bin:
        return [global_bin]
    npx = shutil.which("npx.cmd" if sys.platform == "win32" else "npx")
    if npx:
        return [npx, "--yes", bin_name]
    return None


def run_knip_gate(
    project_root: Path,
    *,
    cwd: str | None = None,
    config_file: str | None = None,
    args: list[str] | None = None,
    strict: bool = False,
) -> AuditGateResult:
    project_root = Path(project_root).resolve()
    explicit_cfg = config_file is not None
    if cwd is not None or config_file is not None:
        work_dir = (project_root / (cwd or ".")).resolve()
        cfg_rel = config_file or "knip.json"
        cfg = work_dir / cfg_rel
        if not cfg.is_file():
            if explicit_cfg or strict:
                return AuditGateResult("knip", False, errors=1, summary=f"missing knip config: {cfg_rel}")
            return AuditGateResult("knip", True, skipped=True, skip_reason=f"no {cfg_rel}")
    else:
        candidates = [(project_root, project_root / "knip.json"), (project_root / "frontend", project_root / "frontend" / "knip.json")]
        hit = next(((wd, cf) for wd, cf in candidates if cf.is_file()), None)
        if hit is None:
            if strict:
                return AuditGateResult("knip", False, errors=1, summary="no knip.json found")
            return AuditGateResult("knip", True, skipped=True, skip_reason="no knip.json")
        work_dir, cfg = hit[0].resolve(), hit[1].resolve()

    tool_cmd = _find_node_tool_cmd(project_root, work_dir, "knip")
    if not tool_cmd:
        if strict:
            return AuditGateResult("knip", False, errors=1, summary="knip/npx not found")
        return AuditGateResult("knip", True, skipped=True, skip_reason="knip/npx not found")

    cmd = [*tool_cmd, "--reporter", "json", "--config", str(cfg), *(args or [])]
    t0 = time.perf_counter()
    res = subprocess.run(
        cmd,
        cwd=str(work_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    dt = round(time.perf_counter() - t0, 3)
    details: list[str] = []
    unused_count = 0
    counts: dict[str, int] = {"files": 0, "exports": 0, "dependencies": 0, "types": 0, "duplicates": 0}
    raw_out = res.stdout.strip()
    if raw_out.startswith("{"):
        try:
            payload = json.loads(raw_out)
            unused_files = payload.get("files") or []
            issues = payload.get("issues") or []
            counts["files"] = len(unused_files)
            for f in unused_files[:10]:
                details.append(f"[unused_file] {f}")
            for iss in issues:
                exp_n = len(iss.get("exports") or []) + len(iss.get("nsExports") or [])
                dep_n = len(iss.get("dependencies") or []) + len(iss.get("devDependencies") or [])
                typ_n = len(iss.get("types") or []) + len(iss.get("nsTypes") or [])
                dup_n = len(iss.get("duplicates") or [])
                counts["exports"] += exp_n
                counts["dependencies"] += dep_n
                counts["types"] += typ_n
                counts["duplicates"] += dup_n
                if len(details) < 15:
                    fpath = iss.get("file", "")
                    kinds = [k for k in ("dependencies", "devDependencies", "exports", "types", "duplicates") if iss.get(k)]
                    details.append(f"[issue] {fpath}: {', '.join(kinds) or 'unused'}")
            folded_total = sum(counts.values())
            unused_count = folded_total if folded_total > 0 else len(unused_files) + len(issues)
        except json.JSONDecodeError:
            pass
    ok = res.returncode == 0
    if not ok and not details:
        err_line = next((ln.strip() for ln in (res.stderr + "\n" + res.stdout).splitlines() if ln.strip()), f"exit={res.returncode}")
        details = [err_line[:240]]
    parts = [f"{k}={v}" for k, v in counts.items() if v > 0]
    summary = "clean" if ok else (", ".join(parts) if parts else f"unused_items={max(1, unused_count)}")
    return AuditGateResult(
        gate="knip",
        passed=ok,
        errors=0 if ok else max(1, unused_count),
        duration_s=dt,
        summary=summary,
        details=details[:15],
    )


def run_jscpd_gate(
    project_root: Path,
    *,
    config_file: str | None = None,
    strict: bool = False,
) -> AuditGateResult:
    project_root = Path(project_root).resolve()
    explicit_cfg = config_file is not None
    cfg_rel = config_file or ".jscpd.json"
    cfg = project_root / cfg_rel
    if not cfg.is_file():
        if explicit_cfg or strict:
            return AuditGateResult("jscpd", False, errors=1, summary=f"missing config: {cfg_rel}")
        return AuditGateResult("jscpd", True, skipped=True, skip_reason=f"no {cfg_rel}")
    tool_cmd = _find_node_tool_cmd(project_root, project_root, "jscpd")
    if not tool_cmd:
        if strict:
            return AuditGateResult("jscpd", False, errors=1, summary="jscpd/npx not found")
        return AuditGateResult("jscpd", True, skipped=True, skip_reason="jscpd/npx not found")

    t0 = time.perf_counter()
    res = subprocess.run(
        [*tool_cmd, "--config", str(cfg), "--silent"],
        cwd=str(project_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    dt = round(time.perf_counter() - t0, 3)
    ok = res.returncode == 0
    line = next((ln.strip() for ln in (res.stdout + "\n" + res.stderr).splitlines() if "Duplications" in ln or "threshold" in ln.lower()), f"exit={res.returncode}")
    return AuditGateResult(
        gate="jscpd",
        passed=ok,
        errors=0 if ok else 1,
        duration_s=dt,
        summary=line,
        details=[] if ok else [line],
    )


AUDIT_BUILTINS = frozenset({"ast_grep", "shacl", "knip", "jscpd", "vulture", "api_contract", "tbls", "ruff"})

from .api_contract import run_api_contract_gate  # noqa: E402
from .ruff_gate import run_ruff_gate  # noqa: E402
from .tbls_gate import run_tbls_gate  # noqa: E402


def _find_vulture_cmd() -> list[str] | None:
    import importlib.util
    import sys

    vbin = find_tool_binary("vulture", "vulture", "VULTURE_BIN")
    if vbin:
        return [str(vbin)]
    if importlib.util.find_spec("vulture") is not None:
        return [sys.executable, "-m", "vulture"]
    return None


def run_vulture_gate(
    project_root: Path,
    *,
    targets: list[str] | None = None,
    min_confidence: int = 80,
    ignore_names: list[str] | None = None,
    strict: bool = False,
) -> AuditGateResult:
    """Run Vulture Python dead-code audit on configured or auto-detected Python dirs."""
    t0 = time.perf_counter()
    cmd_base = _find_vulture_cmd()
    if cmd_base is None:
        return AuditGateResult(
            gate="vulture",
            passed=not strict,
            errors=1 if strict else 0,
            skipped=not strict,
            skip_reason="" if strict else "vulture not installed",
            summary="missing vulture binary" if strict else "",
        )
    root = Path(project_root).resolve()
    scan_dirs = [root / t for t in targets if (root / t).exists()] if targets else [
        root / d for d in ("backend", "src") if (root / d).is_dir() and any((root / d).rglob("*.py"))
    ]
    if not scan_dirs:
        return AuditGateResult(
            gate="vulture",
            passed=not strict,
            errors=1 if strict else 0,
            skipped=not strict,
            skip_reason="" if strict else "no Python targets",
            summary="no Python targets" if strict else "",
        )
    cmd = [*cmd_base, *[str(d) for d in scan_dirs], "--min-confidence", str(int(min_confidence))]
    if ignore_names:
        cmd.extend(["--ignore-names", ",".join(ignore_names)])
    res = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    dt = round(time.perf_counter() - t0, 3)
    findings = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
    ok = res.returncode == 0
    return AuditGateResult(
        gate="vulture",
        passed=ok,
        errors=0 if ok else max(1, len(findings)),
        duration_s=dt,
        summary="clean" if ok else f"unused_items={max(1, len(findings))}",
        details=findings[:15] if findings else ([res.stderr.strip()[:240]] if not ok and res.stderr.strip() else []),
    )


def run_shared_registry_gate(
    project_root: Path,
    manifest: dict[str, Any] | None,
) -> AuditGateResult:
    """Check repo files against declarative shared_registry anti-handroll patterns."""
    from .shared_registry import scan_shared_registry

    skipped, hits, dt, summary, details, skip_reason = scan_shared_registry(project_root, manifest)
    return AuditGateResult(
        gate="shared_registry",
        passed=hits == 0,
        errors=hits,
        skipped=skipped,
        skip_reason=skip_reason,
        duration_s=dt,
        summary=summary,
        details=details,
    )


def run_project_audits(
    project_root: Path,
    *,
    data_ttl: Path | None = None,
    shapes_ttl: Path | None = None,
    include_jscpd: bool = False,
    include_knip: bool = False,
    include_vulture: bool = False,
    include_anti_fake_ui: bool = False,
    include_ruff: bool = False,
    manifest: dict[str, Any] | None = None,
    strict: bool = False,
) -> list[AuditGateResult]:
    project_root = Path(project_root).resolve()
    results: list[AuditGateResult] = []
    seen_types: set[str] = set()

    if manifest:
        for g in manifest.get("gates", []):
            bname = g.get("builtin")
            if bname not in AUDIT_BUILTINS:
                continue
            cfg = g.get("config") or {}
            seen_types.add(bname)
            if bname == "ast_grep":
                results.append(
                    run_ast_grep_gate(
                        project_root,
                        targets=cfg.get("targets"),
                        config_file=cfg.get("config_file"),
                        preset=cfg.get("preset"),
                        exclude=cfg.get("exclude"),
                        strict=strict,
                    )
                )
            elif bname == "shacl":
                d_ttl = data_ttl or (project_root / str(cfg["data_ttl"]))
                s_ttl = shapes_ttl or (project_root / str(cfg["shapes_ttl"]))
                results.append(run_shacl_gate(d_ttl, s_ttl, strict=strict, explicit_shapes=True))
            elif bname == "knip":
                results.append(
                    run_knip_gate(
                        project_root,
                        cwd=cfg.get("cwd"),
                        config_file=cfg.get("config_file"),
                        args=cfg.get("args"),
                        strict=strict,
                    )
                )
            elif bname == "jscpd":
                results.append(
                    run_jscpd_gate(
                        project_root,
                        config_file=cfg.get("config_file"),
                        strict=strict,
                    )
                )
            elif bname == "vulture":
                results.append(
                    run_vulture_gate(
                        project_root,
                        targets=cfg.get("targets"),
                        min_confidence=int(cfg.get("min_confidence", 80)),
                        ignore_names=cfg.get("ignore_names"),
                        strict=strict,
                    )
                )
            elif bname == "api_contract":
                results.append(
                    run_api_contract_gate(
                        project_root,
                        frontend_dir=str(cfg.get("frontend_dir", "frontend/src")),
                        api_prefix=str(cfg.get("api_prefix", "/api")),
                        openapi_file=cfg.get("openapi_file"),
                        openapi_cmd=cfg.get("openapi_cmd"),
                        ignore_paths=cfg.get("ignore_paths"),
                        strict_zombie_routes=bool(cfg.get("strict_zombie_routes", False)),
                        strict=strict,
                    )
                )
            elif bname == "ruff":
                results.append(
                    run_ruff_gate(
                        project_root,
                        targets=cfg.get("targets"),
                        select=cfg.get("select"),
                        ignore=cfg.get("ignore"),
                        config_file=cfg.get("config_file"),
                        strict=strict,
                    )
                )
            elif bname == "tbls":
                results.append(
                    run_tbls_gate(
                        project_root,
                        dsn=cfg.get("dsn"),
                        db_path=cfg.get("db_path"),
                        db_cmd=cfg.get("db_cmd"),
                        config_file=cfg.get("config_file"),
                        er_output=cfg.get("er_output"),
                        strict=strict,
                    )
                )

    # Zero-config fallback or explicit CLI flags not already declared in manifest
    if not results:
        results.append(run_ast_grep_gate(project_root, strict=strict))
        seen_types.add("ast_grep")
    if data_ttl and shapes_ttl and "shacl" not in seen_types:
        results.append(run_shacl_gate(data_ttl, shapes_ttl, strict=strict))
    if include_knip and "knip" not in seen_types:
        results.append(run_knip_gate(project_root, strict=strict))
    if include_jscpd and "jscpd" not in seen_types:
        results.append(run_jscpd_gate(project_root, strict=strict))
    if include_vulture and "vulture" not in seen_types:
        results.append(run_vulture_gate(project_root, strict=strict))
    if include_anti_fake_ui:
        results.append(run_ast_grep_gate(project_root, preset="anti_fake_ui", strict=strict))
    if include_ruff and "ruff" not in seen_types:
        results.append(run_ruff_gate(project_root, strict=strict))
    if manifest and manifest.get("shared_registry"):
        results.append(run_shared_registry_gate(project_root, manifest))
    return results
