"""Shared declarative ratchet & diff-only helpers for shared_registry and ast_grep gates."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .git_utils import normalize_rel_path


def load_ratchet_limits(
    repo_root: Path,
    ratchet: dict[str, Any] | str | Path | None,
) -> tuple[dict[str, int], str | None]:
    """Load rule-id -> max_count limits from an inline dict or JSON file (Fail-Closed on error)."""
    if ratchet is None:
        return {}, None
    if isinstance(ratchet, dict):
        try:
            return {str(k): int(v) for k, v in ratchet.items()}, None
        except (ValueError, TypeError) as exc:
            return {}, f"invalid inline ratchet: {exc}"
    r_path = Path(ratchet)
    if not r_path.is_absolute():
        r_path = Path(repo_root).resolve() / r_path
    if not r_path.is_file():
        return {}, f"missing ratchet file: {r_path}"
    try:
        loaded = json.loads(r_path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            return {}, f"ratchet file must be a JSON object: {r_path}"
        return {str(k): int(v) for k, v in loaded.items()}, None
    except (OSError, ValueError, TypeError) as exc:
        return {}, f"failed to parse ratchet file ({r_path}): {exc}"


def collect_changed_rel_set(repo_root: Path, *, base_ref: str | None = None) -> set[str] | None:
    """Return normalized POSIX relative paths of 4-source union changed files, or None if not a git repo."""
    from .diff_classifier import collect_changeset

    cs = collect_changeset(repo_root, base_ref=base_ref)
    if cs.error:
        return None
    return {normalize_rel_path(f) for f in cs.files}


def evaluate_rule_ratchets(
    counts_by_rule: dict[str, int],
    samples_by_rule: dict[str, list[str]],
    *,
    limits: dict[str, int],
    default_max: int = 0,
    max_details: int = 15,
) -> tuple[bool, int, list[str], list[str]]:
    """Evaluate per-rule hit counts against ratchet ceilings.

    Returns (passed, breach_count, failure_details, tighten_hints).
    """
    all_rules = sorted(set(counts_by_rule.keys()) | set(limits.keys()))
    breach_count = 0
    failure_details: list[str] = []
    tighten_hints: list[str] = []

    for rid in all_rules:
        count = int(counts_by_rule.get(rid, 0))
        limit = int(limits.get(rid, default_max))
        if count > limit:
            breach_count += count - limit
            if limit > 0:
                failure_details.append(f"[ratchet] {rid}: {count} > max_count={limit} (+{count - limit})")
            for sample in samples_by_rule.get(rid, []):
                if len(failure_details) >= max_details:
                    break
                failure_details.append(sample)
        elif limit > 0 and count < limit:
            tighten_hints.append(f"{rid}: {count}<{limit}")

    return breach_count == 0, breach_count, failure_details[:max_details], tighten_hints


def evaluate_ast_grep_items(
    project_root: Path,
    items: list[dict[str, Any]],
    *,
    exclude: list[str] | None = None,
    max_count: int | None = None,
    ratchet: dict[str, Any] | str | Path | None = None,
    diff_only: bool = False,
    base_ref: str | None = None,
) -> tuple[bool, int, int, str, list[str]]:
    """Filter ast-grep JSON findings (exclude/diff_only) and apply max_count/ratchet ceilings.

    Returns (passed, error_count, warning_count, summary, details).
    """
    from .git_utils import match_any_glob

    limits, err = load_ratchet_limits(project_root, ratchet)
    if err:
        return False, 1, 0, err, [err]
    changed_set = collect_changed_rel_set(project_root, base_ref=base_ref) if diff_only else None

    counts_by_rule: dict[str, int] = {}
    samples_by_rule: dict[str, list[str]] = {}
    all_errs: list[str] = []
    warns = 0
    for it in items:
        raw_file = str(it.get("file", ""))
        rel_file = normalize_rel_path(raw_file) if raw_file else ""
        if rel_file:
            try:
                p = Path(raw_file)
                if p.is_absolute():
                    rel_file = normalize_rel_path(str(p.resolve().relative_to(project_root.resolve())))
            except ValueError:
                pass
        if exclude and rel_file and match_any_glob(rel_file, exclude):
            continue
        if changed_set is not None and rel_file and rel_file not in changed_set:
            continue
        sev = str(it.get("severity", "error")).lower()
        if sev == "error":
            rid = str(it.get("ruleId") or "ast-grep")
            f = Path(raw_file).name
            ln = int(it.get("range", {}).get("start", {}).get("line", 0)) + 1
            msg_line = f"[{rid}] {f}:{ln} -> {it.get('message')}"
            all_errs.append(msg_line)
            counts_by_rule[rid] = counts_by_rule.get(rid, 0) + 1
            bucket = samples_by_rule.setdefault(rid, [])
            if len(bucket) < 15:
                bucket.append(msg_line)
        else:
            warns += 1

    if limits:
        passed, breaches, details, tighten = evaluate_rule_ratchets(
            counts_by_rule, samples_by_rule, limits=limits
        )
        total = len(all_errs)
        if not passed:
            summary = f"ratchet_breaches={breaches} (err={total}, warn={warns})"
        elif tighten:
            summary = f"ratchet_ok (err={total}, warn={warns}; tighten: {', '.join(tighten[:3])})"
        else:
            summary = f"ratchet_ok (err={total}, warn={warns})"
        return passed, breaches, warns, summary, details

    total = len(all_errs)
    if max_count is not None:
        cap = int(max_count)
        if total > cap:
            details = [f"[ratchet] ast_grep: {total} > max_count={cap} (+{total - cap})", *all_errs[:14]]
            return False, total - cap, warns, f"ratchet_breaches={total - cap} (err={total}, warn={warns})", details
        hint = f"; tighten: {total}<{cap}" if total < cap else ""
        return True, 0, warns, f"ratchet_ok (err={total}/{cap}, warn={warns}{hint})", []

    return total == 0, total, warns, f"err={total}, warn={warns}", all_errs[:15]
