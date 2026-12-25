"""Generic Ruff Python static syntax & undefined-name gate."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

DEFAULT_RUFF_SELECT = ("E9", "F821", "F401")


def _find_ruff_cmd() -> list[str] | None:
    from .audit_gates import find_tool_binary

    rbin = find_tool_binary("ruff", "ruff", "RUFF_BIN")
    if rbin:
        return [str(rbin)]
    if importlib.util.find_spec("ruff") is not None:
        return [sys.executable, "-m", "ruff"]
    return None


def _filter_changed_py_files(root: Path, scan_dirs: list[Path], *, base_ref: str | None = None) -> list[Path] | None:
    """Return changed .py files within scan_dirs via 4-source union changeset, or None if git unavailable."""
    from .diff_classifier import collect_changeset

    cs = collect_changeset(root, base_ref=base_ref)
    if cs.error:
        return None
    resolved_dirs = [d.resolve() for d in scan_dirs]
    matched: list[Path] = []
    for rel in cs.files:
        if not rel.lower().endswith(".py"):
            continue
        cand = (root / rel).resolve()
        if not cand.is_file():
            continue
        if any(cand == d or d in cand.parents for d in resolved_dirs):
            matched.append(cand)
    return matched


def _parse_toml_ruff_ignores_fallback(text: str, *, is_pyproject: bool) -> list[str]:
    """Zero-dep fallback parser for Python 3.10 (no stdlib tomllib)."""
    import re

    codes: list[str] = []
    in_section = not is_pyproject
    active_key = False
    buf = ""
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip()
            in_section = (sec in {"tool.ruff", "tool.ruff.lint"}) if is_pyproject else (sec in {"", "lint"})
            active_key = False
            buf = ""
            continue
        if not in_section:
            continue
        if not active_key:
            m = re.match(r"^(?:ignore|extend-ignore)\s*=\s*(.*)$", line)
            if m:
                buf = m.group(1)
                active_key = "]" not in buf
        else:
            buf += " " + line
            active_key = "]" not in line
        if not active_key and buf:
            for item in re.findall(r'["\']([^"\']+)["\']', buf):
                s = item.strip()
                if s and s not in codes:
                    codes.append(s)
            buf = ""
    return codes


def _load_project_ruff_ignores(root: Path, config_file: str | None = None) -> list[str]:
    """Read ignore / extend-ignore codes from ruff.toml, .ruff.toml, or pyproject.toml."""
    try:
        import tomllib
    except ImportError:
        tomllib = None  # type: ignore[assignment]
    candidates = [root / config_file] if config_file else [root / ".ruff.toml", root / "ruff.toml", root / "pyproject.toml"]
    for cand in candidates:
        if not cand.is_file():
            continue
        raw_text = cand.read_text(encoding="utf-8", errors="replace")
        if tomllib is None:
            codes = _parse_toml_ruff_ignores_fallback(raw_text, is_pyproject=(cand.name == "pyproject.toml"))
            if codes:
                return codes
            continue
        try:
            data = tomllib.loads(raw_text)
        except Exception:
            continue
        if cand.name == "pyproject.toml":
            section = (data.get("tool") or {}).get("ruff")
            if not isinstance(section, dict):
                continue
        else:
            section = data
        lint = section.get("lint") if isinstance(section.get("lint"), dict) else {}
        codes: list[str] = []
        for src in (lint, section):
            for key in ("ignore", "extend-ignore"):
                val = src.get(key)
                if isinstance(val, list):
                    for item in val:
                        s = str(item).strip()
                        if s and s not in codes:
                            codes.append(s)
        return codes
    return []


def run_ruff_gate(
    project_root: Path,
    *,
    targets: list[str] | None = None,
    select: list[str] | None = None,
    ignore: list[str] | None = None,
    config_file: str | None = None,
    max_complexity: int | None = None,
    changed_only: bool = False,
    base_ref: str | None = None,
    strict: bool = False,
) -> Any:
    """Run Ruff check (default: E9/F821/F401) and return AuditGateResult."""
    from .audit_gates import AuditGateResult

    t0 = time.perf_counter()
    cmd_base = _find_ruff_cmd()
    if cmd_base is None:
        return AuditGateResult(
            gate="ruff",
            passed=not strict,
            errors=1 if strict else 0,
            skipped=not strict,
            skip_reason="" if strict else "ruff not installed",
            summary="missing ruff binary" if strict else "",
        )

    root = Path(project_root).resolve()
    scan_dirs = [root / t for t in targets if (root / t).exists()] if targets else [
        root / d for d in ("backend", "src", "app") if (root / d).is_dir() and any((root / d).rglob("*.py"))
    ]
    if not scan_dirs:
        if any(root.glob("*.py")):
            scan_dirs = [root]
        else:
            return AuditGateResult(
                gate="ruff",
                passed=not strict,
                errors=1 if strict else 0,
                skipped=not strict,
                skip_reason="" if strict else "no Python targets",
                summary="no Python targets" if strict else "",
            )

    scan_paths: list[Path] = scan_dirs
    if changed_only:
        changed_py = _filter_changed_py_files(root, scan_dirs, base_ref=base_ref)
        if changed_py is not None:
            if not changed_py:
                dt = round(time.perf_counter() - t0, 3)
                return AuditGateResult(gate="ruff", passed=True, duration_s=dt, summary="clean (0 changed .py)")
            scan_paths = changed_py

    rules = list(select) if select else list(DEFAULT_RUFF_SELECT)
    if max_complexity is not None and int(max_complexity) > 0:
        if not any(r.upper() in {"C90", "C901"} for r in rules):
            rules.append("C901")
    cmd = [*cmd_base, "check", "--output-format", "json", "--select", ",".join(rules)]
    merged_ignore = _load_project_ruff_ignores(root, config_file=config_file)
    for code in ignore or []:
        s = str(code).strip()
        if s and s not in merged_ignore:
            merged_ignore.append(s)
    if merged_ignore:
        cmd.extend(["--ignore", ",".join(merged_ignore)])
    if config_file:
        cmd.extend(["--config", str(root / config_file)])
    if max_complexity is not None and int(max_complexity) > 0:
        cmd.extend(["--config", f"lint.mccabe.max-complexity={int(max_complexity)}"])
    cmd.extend(str(d) for d in scan_paths)

    res = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    dt = round(time.perf_counter() - t0, 3)
    raw = (res.stdout or "").strip()
    if res.returncode not in (0, 1) and not raw.startswith("["):
        err = (res.stderr or res.stdout or f"exit={res.returncode}").strip()
        return AuditGateResult("ruff", False, errors=1, duration_s=dt, summary=f"ruff error (exit={res.returncode})", details=[err[:240]])

    items = json.loads(raw) if raw.startswith("[") else []
    details: list[str] = []
    for it in items[:15]:
        code = it.get("code") or "RUFF"
        fname = Path(str(it.get("filename") or "")).name
        loc = it.get("location") or {}
        ln = loc.get("row", 0)
        col = loc.get("column", 0)
        msg = str(it.get("message") or "").strip()
        details.append(f"[{code}] {fname}:{ln}:{col} -> {msg}")

    ok = res.returncode == 0 and len(items) == 0
    return AuditGateResult(
        gate="ruff",
        passed=ok,
        errors=0 if ok else max(1, len(items)),
        duration_s=dt,
        summary="clean" if ok else f"issues={max(1, len(items))}",
        details=details,
    )
