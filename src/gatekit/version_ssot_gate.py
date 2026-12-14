"""Declarative multi-file version SSOT builtin gate (zero external deps)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .manifest import DEFAULT_MANIFEST_NAME, extract_nested_field, normalize_version, read_local_version


def _read_target_version(
    repo_root: Path,
    *,
    rel_path: str,
    field: str | None = None,
    pattern: str | None = None,
) -> tuple[str | None, str | None]:
    """Read version from a JSON/TOML or regex-matched text file. Returns (version, error)."""
    fpath = repo_root / rel_path
    if not fpath.is_file():
        return None, f"{rel_path}: file not found"

    if pattern:
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
            m = re.search(pattern, text, re.MULTILINE)
        except (OSError, re.error) as exc:
            return None, f"{rel_path}: regex/read error ({exc})"
        if not m:
            return None, f"{rel_path}: pattern not matched"
        raw = m.group(1) if m.lastindex else m.group(0)
        return normalize_version(raw), None

    suffix = fpath.suffix.lower()
    if suffix == ".json":
        try:
            data = json.loads(fpath.read_text(encoding="utf-8"))
        except Exception as exc:
            return None, f"{rel_path}: invalid JSON ({exc})"
        val = extract_nested_field(data, field or "version") if isinstance(data, dict) else None
        if not isinstance(val, str) or not val.strip():
            return None, f"{rel_path}: missing JSON field '{field or 'version'}'"
        return normalize_version(val), None

    if suffix == ".toml":
        ver = read_local_version(repo_root, version_file=rel_path, version_field=field or "project.version")
        if not ver:
            return None, f"{rel_path}: missing TOML version field '{field or 'project.version'}'"
        return normalize_version(ver), None

    return None, f"{rel_path}: unsupported format without 'pattern'"


def _resolve_source_spec(
    repo_root: Path,
    source_file: str | None,
    source_field: str | None,
) -> tuple[str, str]:
    if source_file:
        return source_file, source_field or ("project.version" if source_file.endswith(".toml") else "version")
    manifest_file = repo_root / DEFAULT_MANIFEST_NAME
    if manifest_file.is_file():
        try:
            data = json.loads(manifest_file.read_text(encoding="utf-8"))
            proj = data.get("project") if isinstance(data, dict) else None
            if isinstance(proj, dict) and proj.get("version_file"):
                sf = str(proj["version_file"])
                sfield = str(proj.get("version_field") or ("project.version" if sf.endswith(".toml") else "version"))
                return sf, sfield
        except Exception:
            pass
    for cand, default_field in (("version.json", "version"), ("package.json", "version"), ("pyproject.toml", "project.version")):
        if (repo_root / cand).is_file():
            return cand, default_field
    return "pyproject.toml", "project.version"


def run_version_ssot_gate(
    repo_root: Path,
    *,
    source_file: str | None = None,
    source_field: str | None = None,
    targets: list[str | dict[str, Any]] | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Verify that all declared version target files match the project's version SSOT."""
    src_file, src_field = _resolve_source_spec(repo_root, source_file, source_field)
    expected = normalize_version(
        read_local_version(repo_root, version_file=src_file, version_field=src_field)
    )
    if not expected:
        msg = f"version_ssot: could not read source version from {src_file} ({src_field})"
        return False, msg, {"source_file": src_file, "mismatches": [msg]}

    target_list = list(targets or [])
    if not target_list:
        return True, f"version_ssot OK (v{expected}, 0 targets configured)", {"expected": expected, "checked": 0}

    mismatches: list[str] = []
    checked = 0
    for item in target_list:
        if isinstance(item, str):
            spec: dict[str, Any] = {"path": item}
        elif isinstance(item, dict):
            spec = item
        else:
            continue
        rel_path = str(spec.get("path") or "").strip()
        if not rel_path:
            continue
        optional = bool(spec.get("optional", False))
        if optional and not (repo_root / rel_path).is_file():
            continue
        checked += 1
        actual, err = _read_target_version(
            repo_root,
            rel_path=rel_path,
            field=spec.get("field"),
            pattern=spec.get("pattern"),
        )
        if err:
            mismatches.append(err)
        elif actual != expected:
            mismatches.append(f"{rel_path}: expected={expected}, actual={actual}")

    meta = {"source_file": src_file, "expected": expected, "checked": checked, "mismatches": mismatches}
    if mismatches:
        detail = "; ".join(mismatches[:5])
        return False, f"version_ssot drift vs {src_file} (v{expected}): {detail}", meta
    return True, f"version_ssot OK (v{expected}, {checked} target(s) matched)", meta
