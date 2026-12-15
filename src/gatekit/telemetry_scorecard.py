"""Objective 4-dimension telemetry scorecard and failure ring-log root-cause clustering."""

from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from .metrics import _compute_rework_turns, _parse_ts, _percentile, resolve_all_metrics_paths
from .telemetry_digest import _is_cascading_skip, resolve_failures_path

_TAG_OR_ERR_RE = re.compile(
    r"\[([A-Za-z0-9_.:-]+)\]"
    r"|\b([A-Z][A-Za-z0-9]+Error|HTTPException|TS\d{4}|DEP\d{3}|F\d{3}|B\d{3}|E\d{3})\b"
)


def load_failure_events(
    metrics_path: str | Path | None = None,
    *,
    project: str | None = None,
    days: int | None = None,
    extra_metrics_paths: Iterable[str | Path] | None = None,
    auto_discover: bool = True,
) -> list[dict[str, Any]]:
    """Load failure ring-log records from sibling failures_*.jsonl shards."""
    mpaths = resolve_all_metrics_paths(
        metrics_path,
        extra_metrics_paths=extra_metrics_paths,
        auto_discover=auto_discover,
    )
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)) if days and days > 0 else None
    seen_files: set[str] = set()
    events: list[dict[str, Any]] = []
    for mp in mpaths:
        fp = resolve_failures_path(mp)
        key = str(fp.resolve()) if fp.exists() else str(fp)
        if key in seen_files or not fp.is_file():
            continue
        seen_files.add(key)
        for line in fp.read_text(encoding="utf-8", errors="replace").splitlines():
            raw = line.strip()
            if not raw:
                continue
            try:
                item = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if not isinstance(item, dict):
                continue
            if project and item.get("project") != project:
                continue
            if cutoff is not None:
                ts = _parse_ts(str(item.get("ts") or ""))
                if ts is None or ts < cutoff:
                    continue
            events.append(item)
    return events


def _extract_failure_cause(event: dict[str, Any]) -> str:
    snippet = str(event.get("snippet") or "")
    msg = str(event.get("message") or "")
    for text in (snippet, msg):
        m = _TAG_OR_ERR_RE.search(text)
        if m:
            return m.group(1) or m.group(2) or "error"
    first_line = (msg or snippet).strip().splitlines()[0] if (msg or snippet).strip() else "failed"
    return first_line[:42]


def cluster_failure_causes(failure_events: list[dict[str, Any]] | None, *, limit: int = 5) -> list[dict[str, Any]]:
    """Cluster failure ring-log events by (project, gate, normalized_cause)."""
    counts: Counter[tuple[str, str, str]] = Counter()
    for ev in failure_events or []:
        proj = str(ev.get("project") or "unknown")
        gate = str(ev.get("gate") or "unknown")
        cause = _extract_failure_cause(ev)
        counts[(proj, gate, cause)] += 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1], kv[0][2]))[: max(1, int(limit))]
    return [{"project": p, "gate": g, "cause": c, "count": n} for (p, g, c), n in ranked]


def compute_objective_scorecard(
    records: list[dict[str, Any]],
    digest: dict[str, Any],
    failure_events: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute machine-measured 4-dimension health scorecard (coverage, noise, efficiency, accuracy)."""
    run_rows = [r for r in records if r.get("command") not in {"feedback", "hook", "advise"}]
    hook_rows = [r for r in records if r.get("command") == "hook"]
    fb_rows = [r for r in records if r.get("command") == "feedback"]

    active_projects = {str(r.get("project") or "unknown") for r in run_rows}
    hook_projects = {str(r.get("project") or "unknown") for r in hook_rows}
    distinct_gates: set[str] = set()
    total_gate_execs = 0
    non_cascading_skips = 0
    for r in run_rows:
        gd = r.get("gate_durations")
        if isinstance(gd, dict):
            distinct_gates.update(str(k) for k in gd.keys())
            total_gate_execs += len(gd)
        fg = r.get("failed_gates") or []
        distinct_gates.update(str(g) for g in fg)
        for g in r.get("skipped_gates") or []:
            gid = str(g)
            if not _is_cascading_skip(r, gid):
                non_cascading_skips += 1

    denom = total_gate_execs + non_cascading_skips
    skip_rate = round(non_cascading_skips / denom, 4) if denom else 0.0
    fp_count = sum(int(r.get("fp", 0) or 0) for r in fb_rows)
    zombie_count = sum(1 for a in (digest.get("for_projects") or []) if a.get("type") == "zombie_gate")

    statics = [float(r["static_duration_s"]) for r in run_rows if r.get("static_duration_s") is not None]
    heavies = [float(r["heavy_duration_s"]) for r in run_rows if r.get("heavy_duration_s") is not None]
    totals = [float(r.get("duration_s", 0.0)) for r in run_rows]
    hook_blocked = sum(1 for h in hook_rows if h.get("passed") is False)
    failed_runs = sum(1 for r in run_rows if r.get("passed") is False)
    total_intercepts = hook_blocked + failed_runs
    hook_shift_left = round(hook_blocked / total_intercepts, 4) if total_intercepts else 0.0

    catches = sum(
        int(p.get("catches", 0) or 0)
        for plist in (digest.get("gate_profiles") or {}).values()
        for p in plist
    )
    escaped_14d = sum(
        int(a.get("count", 0) or 0)
        for a in (digest.get("for_gatekit") or [])
        if a.get("type") == "escaped_defect"
    )
    rework_turns = _compute_rework_turns(run_rows)

    return {
        "coverage": {
            "active_projects": len(active_projects),
            "distinct_gates": len(distinct_gates),
            "hook_projects": len(hook_projects),
        },
        "noise": {
            "fp_count": fp_count,
            "skip_rate": skip_rate,
            "zombie_gates": zombie_count,
        },
        "efficiency": {
            "p50_static_s": _percentile(statics, 50) if statics else 0.0,
            "p50_heavy_s": _percentile(heavies, 50) if heavies else 0.0,
            "p95_duration_s": _percentile(totals, 95) if totals else 0.0,
            "hook_shift_left_ratio": hook_shift_left,
        },
        "accuracy": {
            "effective_catches": catches,
            "escaped_defects_14d": escaped_14d,
            "avg_rework_turns": rework_turns,
        },
        "failure_clusters": cluster_failure_causes(failure_events, limit=5),
    }


def format_scorecard_lines(scorecard: dict[str, Any]) -> list[str]:
    """Render concise machine-measured objective scorecard lines for CLI digest output."""
    cov = scorecard.get("coverage") or {}
    noi = scorecard.get("noise") or {}
    eff = scorecard.get("efficiency") or {}
    acc = scorecard.get("accuracy") or {}
    rework = acc.get("avg_rework_turns")
    rework_s = f"{rework:.2f}" if isinstance(rework, (int, float)) else "-"
    lines = [
        "\nObjective Scorecard (Machine-Measured):",
        f"  - Coverage: active_projects={cov.get('active_projects', 0)}, distinct_gates={cov.get('distinct_gates', 0)}, hook_projects={cov.get('hook_projects', 0)}",
        f"  - Noise: fp={noi.get('fp_count', 0)}, skip_rate={float(noi.get('skip_rate', 0.0)) * 100:.1f}%, zombie_gates={noi.get('zombie_gates', 0)}",
        (
            f"  - Efficiency: static_p50={float(eff.get('p50_static_s', 0.0)):.2f}s, "
            f"heavy_p50={float(eff.get('p50_heavy_s', 0.0)):.2f}s, "
            f"p95={float(eff.get('p95_duration_s', 0.0)):.2f}s, "
            f"hook_shift_left={float(eff.get('hook_shift_left_ratio', 0.0)) * 100:.1f}%"
        ),
        (
            f"  - Accuracy: effective_catches={acc.get('effective_catches', 0)}, "
            f"escaped_14d={acc.get('escaped_defects_14d', 0)}, avg_rework_turns={rework_s}"
        ),
    ]
    clusters = scorecard.get("failure_clusters") or []
    if clusters:
        cl_str = ", ".join(f"{c['project']}:{c['gate']}[{c['cause']}]={c['count']}" for c in clusters[:4])
        lines.append(f"  - Top Failure Clusters: {cl_str}")
    return lines
