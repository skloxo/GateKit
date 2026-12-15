"""Telemetry event writers: redacted failure ring log, schedule metrics, and advise signals."""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .core_static_gates import DEFAULT_SECRET_PATTERNS
from .metrics_storage import _locked_append_handle, record_metric, resolve_metrics_path

_RULE_TAG_RE = re.compile(r"^\[([A-Za-z0-9_.:-]+)\]")
_MAX_SNIPPET_CHARS = 500
_DEFAULT_RING_LIMIT = 200


def redact_snippet(text: str, *, max_chars: int = _MAX_SNIPPET_CHARS) -> str:
    """Redact potential secret patterns and bound snippet length for safe telemetry storage."""
    clean = str(text or "").strip()
    if not clean:
        return ""
    for _name, rx in DEFAULT_SECRET_PATTERNS:
        clean = rx.sub("[REDACTED]", clean)
    if len(clean) > max_chars:
        clean = "..." + clean[-(max_chars - 3):]
    return clean


def extract_rule_hits(details: list[str] | None) -> dict[str, int]:
    """Extract rule-id hit counts from audit detail lines like `[rule-id] path:line -> ...`."""
    counts: Counter[str] = Counter()
    for line in details or []:
        m = _RULE_TAG_RE.match(str(line).strip())
        if m:
            counts[m.group(1)] += 1
    return dict(counts)


def resolve_failures_path(metrics_path: str | Path | None = None) -> Path:
    """Resolve sibling failure ring-log JSONL next to the active metrics file."""
    mpath = resolve_metrics_path(metrics_path)
    if mpath.name.startswith("metrics_"):
        return mpath.with_name(mpath.name.replace("metrics_", "failures_", 1))
    return mpath.with_name("failures.jsonl")


def record_schedule_metric(
    sched: Any,
    *,
    project: str,
    mode: str,
    command: str = "verify",
    record_failures: bool = True,
    metrics_path: str | Path | None = None,
) -> Path | None:
    """Record complete verify telemetry (including per-gate durations & failure ring log) from a ScheduleResult."""
    results = list(getattr(sched, "results", []) or [])
    static_durs = [r.duration_s for r in results if r.tier == "static" and not r.skipped]
    heavy_durs = [r.duration_s for r in results if r.tier == "heavy" and not r.skipped]
    failed_list = list(sched.failed_gates())
    skipped_list = list(sched.skipped_gates())
    failed_n, skipped_n = len(failed_list), len(skipped_list)
    gate_durs = {r.id: r.duration_s for r in results if not r.skipped}
    skip_reasons = {r.id: r.skip_reason for r in skipped_list if getattr(r, "skip_reason", "")}
    rec = record_metric(
        command=command,
        project=project,
        mode=mode,
        passed=bool(sched.all_passed),
        duration_s=float(sched.total_duration_s),
        static_duration_s=max(static_durs) if static_durs else 0.0,
        heavy_duration_s=max(heavy_durs) if heavy_durs else 0.0,
        gates_total=len(results),
        gates_passed=len(results) - failed_n - skipped_n,
        gates_failed=failed_n,
        gates_skipped=skipped_n,
        failed_gates=[r.id for r in failed_list],
        skipped_gates=[r.id for r in skipped_list],
        skip_reasons=skip_reasons or None,
        gate_durations=gate_durs or None,
        metrics_path=metrics_path,
    )
    if record_failures:
        for fr in failed_list:
            snippet = fr.stderr or fr.stdout or ""
            if not snippet.strip() and isinstance(getattr(fr, "details", None), dict):
                raw_items = fr.details.get("details") or fr.details.get("violations")
                if isinstance(raw_items, list):
                    snippet = "\n".join(str(item) for item in raw_items)
                elif isinstance(raw_items, str):
                    snippet = raw_items
            record_failure_event(
                project=project,
                command=command,
                gate_id=fr.id,
                message=fr.message,
                snippet=snippet,
                metrics_path=metrics_path,
            )
    return rec


def record_failure_event(
    *,
    project: str,
    command: str,
    gate_id: str,
    message: str = "",
    snippet: str = "",
    metrics_path: str | Path | None = None,
    max_entries: int = _DEFAULT_RING_LIMIT,
) -> Path | None:
    """Append a redacted, bounded failure record and keep a ring buffer of `max_entries`."""
    if os.environ.get("GATEKIT_DISABLE_METRICS", "").strip() in {"1", "true", "yes"}:
        return None
    target = resolve_failures_path(metrics_path)
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "project": project or "unknown",
        "command": command,
        "gate": gate_id,
        "message": redact_snippet(message, max_chars=200),
        "snippet": redact_snippet(snippet, max_chars=_MAX_SNIPPET_CHARS),
    }
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with _locked_append_handle(target) as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        if max_entries > 0:
            lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
            if len(lines) > max_entries:
                tmp = target.with_suffix(f".{os.getpid()}.tmp")
                tmp.write_text("\n".join(lines[-max_entries:]) + "\n", encoding="utf-8")
                os.replace(tmp, target)
        return target
    except Exception:
        return None


def record_advise_signals(
    *,
    project: str,
    stack: str,
    items: list[dict[str, Any]],
    metrics_path: str | Path | None = None,
) -> Path | None:
    """Append anonymized `gatekit advise` governance signals to telemetry JSONL (fail-open)."""
    if os.environ.get("GATEKIT_DISABLE_METRICS", "").strip() in {"1", "true", "yes"}:
        return None
    target = resolve_metrics_path(metrics_path)
    by_cat: dict[str, list[str]] = {"cleanup": [], "migrate_to_gk": [], "adopt": []}
    for it in items:
        cat = str(it.get("category", ""))
        tgt = str(it.get("target", ""))
        if cat in by_cat and tgt:
            by_cat[cat].append(tgt)
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "command": "advise",
        "project": project or "unknown",
        "stack": stack,
        "passed": True,
        "duration_s": 0.0,
        "cleanup_targets": by_cat["cleanup"][:20],
        "migrate_targets": by_cat["migrate_to_gk"][:20],
        "adopt_targets": by_cat["adopt"][:20],
    }
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with _locked_append_handle(target) as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return target
    except Exception:
        return None
