"""GateKit Telemetry v2: redacted failure ring log, advise signals, rule heatmaps & --digest alerts."""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .builtin_gates import DEFAULT_SECRET_PATTERNS
from .metrics import _locked_append_handle, _percentile, extract_feedback_smoothness, resolve_metrics_path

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
            skip_counts[str(g)] += 1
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

    # 1. Frequent SKIP gates (>= 3)
    for gate, cnt in skip_counts.most_common(5):
        if cnt >= 3:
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

    # 3. Feedback low score, FP > 0, or downward trend (recent 5 vs earlier)
    for proj, fb_rows in sorted(by_proj_fb.items()):
        total_fp = sum(int(r.get("fp", 0) or 0) for r in fb_rows)
        if total_fp > 0:
            for_gatekit.append({
                "type": "false_positive",
                "target": proj,
                "message": f"Project `{proj}` reported {total_fp} false positive(s) in feedback.",
            })
        recalls = [int(r["recall"]) for r in fb_rows if r.get("recall") is not None]
        smoothness_scores = [s for r in fb_rows if (s := extract_feedback_smoothness(r)) is not None]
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

    # 4. Target project health: pass rate (recent window + auto-clear on recovery), slow heavy_p50, latency regression
    for proj, rows in sorted(by_proj_runs.items()):
        ordered = sorted(rows, key=lambda r: str(r.get("ts") or ""))
        window = ordered[-10:]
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
                for_projects.append({
                    "type": "slow_heavy",
                    "project": proj,
                    "message": f"Heavy gate P50 is {p50:.1f}s (>60s); consider xdist/parallelism.",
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

    return {
        "for_gatekit": for_gatekit,
        "for_projects": for_projects,
        "top_failed_gates": fail_counts.most_common(5),
        "top_skipped_gates": skip_counts.most_common(5),
        "top_rule_hits": rule_hits.most_common(10),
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
    return "\n".join(lines)
