"""GateKit Telemetry v2: redacted failure ring log, advise signals, rule heatmaps & --digest alerts."""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .builtin_gates import DEFAULT_SECRET_PATTERNS
from .metrics import (
    _locked_append_handle,
    _parse_ts,
    _percentile,
    extract_feedback_smoothness,
    is_escape_sync_feedback,
    record_metric,
    resolve_metrics_path,
)

_RULE_TAG_RE = re.compile(r"^\[([A-Za-z0-9_.:-]+)\]")
_BUILD_COMPILE_GATE_RE = re.compile(r"(?i)(?:^|[_-])(?:build|tsc|typecheck|compile|mypy|pyright)(?:$|[_-])")
_ESCAPED_WINDOW_DAYS = 14
_MAX_SNIPPET_CHARS = 500
_DEFAULT_RING_LIMIT = 200
_CASCADING_SKIP_REASONS = frozenset({"fail_fast_static_failed", "unsatisfied_dependencies"})


def _is_cascading_skip(row: dict[str, Any], gate_id: str) -> bool:
    """Return True if a skipped gate was short-circuited by fail-fast/dependency failure rather than missing binary."""
    reasons = row.get("skip_reasons")
    if isinstance(reasons, dict) and gate_id in reasons:
        reason = str(reasons.get(gate_id) or "").strip()
        return reason in _CASCADING_SKIP_REASONS or reason.startswith("dependency_failed:")
    return row.get("passed") is False and bool(row.get("failed_gates"))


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


def _is_filtered_mode(mode: Any) -> bool:
    m = str(mode or "").strip()
    return m in {"only", "static_only"} or m.endswith(":static_only")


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


def _normalize_migrate_key(target: str) -> str:
    low = re.sub(r"^gate:", "", target.lower())
    for key in ("openapi", "migration", "changelog", "version", "terminology", "schema"):
        if key in low:
            return key
    return low


def _summarize_gate_profiles(ordered: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Compute per-gate P50 duration, fail count, and FAIL->PASS effective catch yield."""
    durations: dict[str, list[float]] = {}
    runs: Counter[str] = Counter()
    fails: Counter[str] = Counter()
    catches: Counter[str] = Counter()
    pending_fail: dict[str, bool] = {}

    for row in ordered:
        gd = row.get("gate_durations")
        gd_map = gd if isinstance(gd, dict) else {}
        failed_set = {str(g) for g in (row.get("failed_gates") or [])}
        ran_set = {str(k) for k in gd_map.keys()} | failed_set
        for gid, dur in gd_map.items():
            try:
                durations.setdefault(str(gid), []).append(float(dur))
            except (TypeError, ValueError):
                continue
        for gid in ran_set:
            runs[gid] += 1
            if gid in failed_set:
                fails[gid] += 1
                pending_fail[gid] = True
            elif pending_fail.get(gid):
                catches[gid] += 1
                pending_fail[gid] = False

    profiles: list[dict[str, Any]] = []
    for gid in runs:
        durs = durations.get(gid, [])
        p50 = _percentile(durs, 50) if durs else 0.0
        n_runs = runs[gid]
        n_catches = catches[gid]
        profiles.append({
            "gate": gid,
            "runs": n_runs,
            "fails": fails[gid],
            "catches": n_catches,
            "yield_rate": round(n_catches / n_runs, 4) if n_runs else 0.0,
            "p50_s": p50,
        })
    profiles.sort(key=lambda item: (-item["p50_s"], -item["fails"], item["gate"]))
    return profiles


def _find_active_frequent_skips(records: list[dict[str, Any]]) -> list[tuple[str, int]]:
    """Return unrecovered frequent-skip gates (>=3 non-cascading skips, <2 recent consecutive runs per shard/project)."""
    history: dict[tuple[str, str, str], list[bool]] = {}
    ordered = sorted(records, key=lambda r: str(r.get("ts") or ""))
    for row in ordered:
        shard = str(row.get("_shard") or "default")
        proj = str(row.get("project") or "unknown")
        skipped = {str(g) for g in (row.get("skipped_gates") or [])}
        for gid in skipped:
            if not _is_cascading_skip(row, gid):
                history.setdefault((shard, proj, gid), []).append(False)
        gd = row.get("gate_durations")
        ran = ({str(k) for k in gd.keys()} if isinstance(gd, dict) else set()) | {
            str(g) for g in (row.get("failed_gates") or [])
        }
        for gid in ran - skipped:
            history.setdefault((shard, proj, gid), []).append(True)
    active: Counter[str] = Counter()
    for (_shard, _proj, gid), events in history.items():
        skips = events.count(False)
        recovered = len(events) >= 2 and events[-1] is True and events[-2] is True
        if skips >= 3 and not recovered:
            active[gid] += skips
    return active.most_common(5)


def compute_digest(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute high-signal threshold alerts for GateKit evolution and target project health."""
    for_gatekit: list[dict[str, Any]] = []
    for_projects: list[dict[str, Any]] = []

    skip_counts: Counter[str] = Counter()
    fail_counts: Counter[str] = Counter()
    rule_hits: Counter[str] = Counter()
    migrate_by_key: dict[str, set[str]] = {}
    by_proj_runs: dict[str, list[dict[str, Any]]] = {}
    by_proj_fb: dict[str, list[dict[str, Any]]] = {}

    for r in records:
        proj = str(r.get("project") or "unknown")
        cmd = str(r.get("command") or "")
        for g in r.get("skipped_gates") or []:
            gid = str(g)
            if not _is_cascading_skip(r, gid):
                skip_counts[gid] += 1
        for g in r.get("failed_gates") or []:
            fail_counts[str(g)] += 1
        for rk, rv in (r.get("rule_hits") or {}).items():
            try:
                rule_hits[str(rk)] += int(rv)
            except (TypeError, ValueError):
                pass
        if cmd == "advise":
            for mt in r.get("migrate_targets") or []:
                migrate_by_key.setdefault(_normalize_migrate_key(str(mt)), set()).add(proj)
        elif cmd == "feedback":
            by_proj_fb.setdefault(proj, []).append(r)
        elif cmd not in {"hook"}:
            by_proj_runs.setdefault(proj, []).append(r)

    # 1. Frequent SKIP gates (>= 3 unrecovered non-cascading skips on any shard/project)
    for gate, cnt in _find_active_frequent_skips(records):
        for_gatekit.append({
            "type": "frequent_skip",
            "target": gate,
            "message": f"Gate `{gate}` was skipped {cnt} times (check optional binary installation).",
        })

    # 2. Cross-project migrate_to_gk hotspots (>= 2 distinct projects)
    for key, projs in sorted(migrate_by_key.items()):
        if len(projs) >= 2:
            for_gatekit.append({
                "type": "migrate_hotspot",
                "target": key,
                "projects": sorted(projs),
                "message": f"Reusable `{key}` check appeared in {len(projs)} projects ({', '.join(sorted(projs))}); candidate for GK builtin.",
            })

    # 3. Feedback low score, FP > 0, escaped defects, or downward trend (recent 5 vs earlier)
    for proj, fb_rows in sorted(by_proj_fb.items()):
        ordered_fb = sorted(fb_rows, key=lambda r: str(r.get("ts") or ""))
        total_fp = sum(int(r.get("fp", 0) or 0) for r in ordered_fb)
        if total_fp > 0:
            for_gatekit.append({
                "type": "false_positive",
                "target": proj,
                "message": f"Project `{proj}` reported {total_fp} false positive(s) in feedback.",
            })
        esc_cutoff = datetime.now(timezone.utc) - timedelta(days=_ESCAPED_WINDOW_DAYS)
        escaped_cats = [
            str(r.get("escaped")).strip()
            for r in ordered_fb
            if str(r.get("escaped") or "").strip()
            and ((dt := _parse_ts(str(r.get("ts") or ""))) is None or dt >= esc_cutoff)
        ]
        if escaped_cats:
            cats_str = ", ".join(sorted(set(escaped_cats))[:5])
            for_gatekit.append({
                "type": "escaped_defect",
                "target": proj,
                "count": len(escaped_cats),
                "categories": sorted(set(escaped_cats)),
                "message": f"Project `{proj}` logged {len(escaped_cats)} escaped defect(s) missed by GateKit ({cats_str}).",
            })
        recalls = [int(r["recall"]) for r in ordered_fb if r.get("recall") is not None]
        explicit_smoothness = [
            int(r["smoothness"])
            for r in ordered_fb
            if r.get("smoothness") is not None and not is_escape_sync_feedback(r)
        ]
        smoothness_scores = (
            explicit_smoothness
            if explicit_smoothness
            else [s for r in ordered_fb if (s := extract_feedback_smoothness(r)) is not None]
        )
        if recalls:
            recent = recalls[-5:]
            recent_avg = sum(recent) / len(recent)
            if recent_avg <= 3.5:
                for_gatekit.append({
                    "type": "low_recall",
                    "target": proj,
                    "message": f"Project `{proj}` recent recall avg is low ({recent_avg:.2f}/5).",
                })
            elif len(recalls) >= 6:
                base_avg = sum(recalls[:-5]) / len(recalls[:-5])
                if base_avg - recent_avg >= 0.8:
                    for_gatekit.append({
                        "type": "recall_drop",
                        "target": proj,
                        "message": f"Project `{proj}` recall dropped from {base_avg:.2f} to {recent_avg:.2f}.",
                    })
        if smoothness_scores:
            recent_s = sum(smoothness_scores[-5:]) / len(smoothness_scores[-5:])
            if recent_s <= 3.5:
                for_gatekit.append({
                    "type": "low_smoothness",
                    "target": proj,
                    "message": f"Project `{proj}` recent smoothness score is low ({recent_s:.2f}/5, 5=best).",
                })

    # 4. Target project health: pass rate (recent window + auto-clear on recovery), slow heavy_p50, latency regression, gate profiles
    gate_profiles: dict[str, list[dict[str, Any]]] = {}
    slowest_all: list[dict[str, Any]] = []
    for proj, rows in sorted(by_proj_runs.items()):
        ordered = sorted(rows, key=lambda r: str(r.get("ts") or ""))
        profiles = _summarize_gate_profiles(ordered)
        if profiles:
            gate_profiles[proj] = profiles[:3]
            for item in profiles:
                if item["p50_s"] > 0:
                    slowest_all.append({"project": proj, **item})
                if (
                    item["runs"] >= 10
                    and item["fails"] == 0
                    and item["p50_s"] >= 15.0
                    and not _BUILD_COMPILE_GATE_RE.search(str(item["gate"]))
                ):
                    for_projects.append({
                        "type": "zombie_gate",
                        "project": proj,
                        "gate": item["gate"],
                        "message": (
                            f"Gate `{item['gate']}` ran {item['runs']}x with 0 catches and "
                            f"P50={item['p50_s']:.1f}s (candidate to narrow or make optional)."
                        ),
                    })
        pass_rows = [r for r in ordered if not _is_filtered_mode(r.get("mode"))]
        window = pass_rows[-10:]
        total = len(window)
        passed = sum(1 for r in window if r.get("passed") is True)
        recovered = len(window) >= 2 and all(r.get("passed") is True for r in window[-2:])
        if total >= 3 and (passed / total) < 0.80 and not recovered:
            for_projects.append({
                "type": "low_pass_rate",
                "project": proj,
                "message": f"Recent pass rate is {passed}/{total} ({(passed / total) * 100:.1f}% < 80%).",
            })
        heavies = [float(r["heavy_duration_s"]) for r in ordered if r.get("heavy_duration_s") is not None]
        if heavies:
            p50 = _percentile(heavies, 50)
            if p50 > 60.0:
                culprits = [f"{g['gate']}={g['p50_s']:.1f}s" for g in profiles[:2] if g["p50_s"] >= 5.0]
                hint = f" (slowest: {', '.join(culprits)})" if culprits else ""
                for_projects.append({
                    "type": "slow_heavy",
                    "project": proj,
                    "message": f"Heavy gate P50 is {p50:.1f}s (>60s){hint}; consider xdist/parallelism.",
                })
            if len(heavies) >= 6:
                base_p50 = _percentile(heavies[:-5], 50)
                rec_p50 = _percentile(heavies[-5:], 50)
                if base_p50 >= 5.0 and rec_p50 > base_p50 * 1.5:
                    for_projects.append({
                        "type": "latency_regression",
                        "project": proj,
                        "message": f"Heavy gate P50 regressed {base_p50:.1f}s -> {rec_p50:.1f}s (>+50%).",
                    })

    slowest_all.sort(key=lambda item: (-item["p50_s"], item["project"], item["gate"]))
    return {
        "for_gatekit": for_gatekit,
        "for_projects": for_projects,
        "top_failed_gates": fail_counts.most_common(5),
        "top_skipped_gates": skip_counts.most_common(5),
        "top_rule_hits": rule_hits.most_common(10),
        "slowest_gates": slowest_all[:5],
        "gate_profiles": gate_profiles,
    }


def format_digest_text(digest: dict[str, Any]) -> str:
    """Format actionable threshold digest for terminal output."""
    lines = ["=== GateKit Telemetry Digest (Actionable Alerts) ==="]
    gk_alerts = digest.get("for_gatekit") or []
    proj_alerts = digest.get("for_projects") or []
    if not gk_alerts and not proj_alerts:
        lines.append("  No threshold alerts triggered across cluster telemetry.")
    if gk_alerts:
        lines.append(f"\n[For GateKit Engine] ({len(gk_alerts)})")
        for a in gk_alerts:
            lines.append(f"  - [{a['type']}] {a['message']}")
    if proj_alerts:
        lines.append(f"\n[For Target Projects] ({len(proj_alerts)})")
        for a in proj_alerts:
            lines.append(f"  - [{a['project']}:{a['type']}] {a['message']}")
    if digest.get("top_failed_gates"):
        fg = ", ".join(f"{k}={v}" for k, v in digest["top_failed_gates"])
        lines.append(f"\nTop Failed Gates: {fg}")
    if digest.get("top_skipped_gates"):
        sg = ", ".join(f"{k}={v}" for k, v in digest["top_skipped_gates"])
        lines.append(f"Top Skipped Gates: {sg}")
    if digest.get("top_rule_hits"):
        rh = ", ".join(f"{k}={v}" for k, v in digest["top_rule_hits"])
        lines.append(f"Top Rule Hits: {rh}")
    if digest.get("slowest_gates"):
        sg_items = [
            f"{g['project']}:{g['gate']}={g['p50_s']:.1f}s(catches={g['catches']}/{g['runs']})"
            for g in digest["slowest_gates"][:3]
        ]
        lines.append(f"Slowest Gates (P50): {', '.join(sg_items)}")
    return "\n".join(lines)
