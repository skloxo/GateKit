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
    *,
    ratchet: dict[str, Any] | str | Path | None = None,
    diff_only: bool = False,
    base_ref: str | None = None,
) -> tuple[bool, int, float, str, list[str], str]:
    """Scan repo files against shared_registry patterns with optional ratchet & diff_only.

    Returns (skipped, breaches, duration_s, summary, details, skip_reason).
    """
    from .ratchet_utils import collect_changed_rel_set, evaluate_rule_ratchets, load_ratchet_limits

    t0 = time.perf_counter()
    registry = (manifest or {}).get("shared_registry") or []
    if not registry:
        return True, 0, 0.0, "", [], "no shared_registry"

    root = Path(project_root).resolve()
    file_limits, err = load_ratchet_limits(root, ratchet)
    if err:
        return False, 1, round(time.perf_counter() - t0, 3), err, [err], ""

    need_diff = diff_only or any(bool(it.get("diff_only", False)) for it in registry)
    changed_set = collect_changed_rel_set(root, base_ref=base_ref) if need_diff else None

    skip_dirs = {".git", "node_modules", "dist", "build", ".venv", "venv", "__pycache__", ".pytest_cache"}
    compiled = [
        (
            item,
            [re.compile(p, re.IGNORECASE if item.get("ignore_case") else 0) for p in item["forbid_patterns"]],
            normalize_rel_path(item["component"]),
            [normalize_rel_path(e) for e in item.get("exclude", [])],
            bool(item.get("skip_comments", False)),
            bool(diff_only or item.get("diff_only", False)),
        )
        for item in registry
    ]
    counts_by_rule: dict[str, int] = {}
    samples_by_rule: dict[str, list[str]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
        base = Path(dirpath)
        for fname in sorted(filenames):
            fpath = base / fname
            rel = normalize_rel_path(str(fpath.relative_to(root)))
            text: str | None = None
            for item, regexes, comp_rel, excludes, skip_comments, item_diff_only in compiled:
                if item_diff_only and changed_set is not None and rel not in changed_set:
                    continue
                if rel == comp_rel or (excludes and match_any_glob(rel, excludes)):
                    continue
                if not match_any_glob(rel, item.get("paths", ["**/*"])):
                    continue
                if text is None:
                    try:
                        text = fpath.read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        break
                rid = str(item["id"])
                for ln_no, line in enumerate(text.splitlines(), 1):
                    if skip_comments and line.strip().startswith(_COMMENT_PREFIXES):
                        continue
                    if any(rx.search(line) for rx in regexes):
                        counts_by_rule[rid] = counts_by_rule.get(rid, 0) + 1
                        bucket = samples_by_rule.setdefault(rid, [])
                        if len(bucket) < 15:
                            bucket.append(f"[{rid}] {rel}:{ln_no} -> reuse {item['component']} ({item['message']})")

    merged_limits = dict(file_limits)
    for item in registry:
        if item.get("max_count") is not None:
            merged_limits[str(item["id"])] = int(item["max_count"])

    passed, breaches, details, tighten = evaluate_rule_ratchets(
        counts_by_rule, samples_by_rule, limits=merged_limits
    )
    dt = round(time.perf_counter() - t0, 3)
    total_hits = sum(counts_by_rule.values())
    if not passed:
        summary = f"violations={breaches}" if not merged_limits else f"ratchet_breaches={breaches} (total={total_hits})"
    elif tighten:
        summary = f"ratchet_ok (total={total_hits}; tighten: {', '.join(tighten[:3])})"
    elif total_hits > 0:
        summary = f"ratchet_ok (total={total_hits})"
    else:
        summary = "clean"
    return False, breaches, dt, summary, details, ""


def run_shared_registry_builtin(
    repo_root: Path,
    *,
    rules: list[dict[str, Any]] | None = None,
    ratchet: dict[str, Any] | str | Path | None = None,
    diff_only: bool = False,
    base_ref: str | None = None,
) -> Any:
    """Scheduler-ready entrypoint for `builtin: shared_registry` (loads manifest if rules omitted)."""
    from .audit_gates import AuditGateResult
    from .manifest import DEFAULT_MANIFEST_NAME, _normalize_shared_registry, load_manifest

    manifest: dict[str, Any] | None
    if rules is not None:
        manifest = {"shared_registry": _normalize_shared_registry(rules)}
    elif (repo_root / DEFAULT_MANIFEST_NAME).is_file():
        manifest = load_manifest(repo_root)
    else:
        manifest = None
    skipped, hits, dt, summary, details, skip_reason = scan_shared_registry(
        repo_root, manifest, ratchet=ratchet, diff_only=diff_only, base_ref=base_ref
    )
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
