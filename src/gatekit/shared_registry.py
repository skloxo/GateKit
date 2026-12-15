"""Declarative shared_registry anti-handroll scanner."""

from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Any

from .git_utils import match_any_glob, normalize_rel_path

_COMMENT_PREFIXES = ("#", "//", "/*", "*", "{/*")


def scan_shared_registry(
    project_root: Path,
    manifest: dict[str, Any] | None,
) -> tuple[bool, int, float, str, list[str], str]:
    """Scan repo files against shared_registry patterns.

    Returns (skipped, hits, duration_s, summary, details, skip_reason).
    """
    t0 = time.perf_counter()
    registry = (manifest or {}).get("shared_registry") or []
    if not registry:
        return True, 0, 0.0, "", [], "no shared_registry"

    root = Path(project_root).resolve()
    skip_dirs = {".git", "node_modules", "dist", "build", ".venv", "venv", "__pycache__", ".pytest_cache"}
    compiled = [
        (
            item,
            [re.compile(p, re.IGNORECASE if item.get("ignore_case") else 0) for p in item["forbid_patterns"]],
            normalize_rel_path(item["component"]),
            [normalize_rel_path(e) for e in item.get("exclude", [])],
            bool(item.get("skip_comments", False)),
        )
        for item in registry
    ]
    details: list[str] = []
    hits = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
        base = Path(dirpath)
        for fname in sorted(filenames):
            fpath = base / fname
            rel = normalize_rel_path(str(fpath.relative_to(root)))
            text: str | None = None
            for item, regexes, comp_rel, excludes, skip_comments in compiled:
                if rel == comp_rel or (excludes and match_any_glob(rel, excludes)):
                    continue
                if not match_any_glob(rel, item.get("paths", ["**/*"])):
                    continue
                if text is None:
                    try:
                        text = fpath.read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        break
                for ln_no, line in enumerate(text.splitlines(), 1):
                    if skip_comments and line.strip().startswith(_COMMENT_PREFIXES):
                        continue
                    if any(rx.search(line) for rx in regexes):
                        hits += 1
                        if len(details) < 15:
                            details.append(f"[{item['id']}] {rel}:{ln_no} -> reuse {item['component']} ({item['message']})")
                        break

    dt = round(time.perf_counter() - t0, 3)
    summary = "clean" if hits == 0 else f"violations={hits}"
    return False, hits, dt, summary, details, ""


def run_shared_registry_builtin(
    repo_root: Path,
    *,
    rules: list[dict[str, Any]] | None = None,
) -> Any:
    """Scheduler-ready entrypoint for `builtin: shared_registry` (loads manifest if rules omitted)."""
    from .audit_gates import AuditGateResult
    from .manifest import DEFAULT_MANIFEST_NAME, load_manifest

    manifest: dict[str, Any] | None
    if rules is not None:
        manifest = {"shared_registry": rules}
    elif (repo_root / DEFAULT_MANIFEST_NAME).is_file():
        manifest = load_manifest(repo_root)
    else:
        manifest = None
    skipped, hits, dt, summary, details, skip_reason = scan_shared_registry(repo_root, manifest)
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
