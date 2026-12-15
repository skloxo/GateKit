"""Local anonymized execution telemetry and `gatekit stats` aggregation."""

from __future__ import annotations

import json
import math
import os
import re
import socket
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None  # type: ignore[assignment]


@contextmanager
def _locked_append_handle(target: Path) -> Iterator[Any]:
    """Open target in append mode with best-effort cross-platform file locking."""
    with target.open("a", encoding="utf-8") as fh:
        locked_win = False
        locked_posix = False
        try:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                locked_posix = True
            elif msvcrt is not None:
                for _ in range(10):
                    try:
                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                        locked_win = True
                        break
                    except OSError:
                        time.sleep(0.005)
                fh.seek(0, os.SEEK_END)
            yield fh
        finally:
            if locked_posix and fcntl is not None:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
            elif locked_win and msvcrt is not None:
                try:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass


_WSL_SYSTEM_USERS = frozenset({"Public", "Default", "Default User", "All Users"})


def _is_wsl() -> bool:
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    try:
        return "microsoft" in Path("/proc/version").read_text(encoding="utf-8", errors="ignore").lower()
    except OSError:
        return False


def discover_extra_metrics_paths(*, wsl_users_root: Path | None = None) -> list[Path]:
    """Discover sibling host metrics.jsonl files (e.g. Windows user homes from WSL2)."""
    root = wsl_users_root if wsl_users_root is not None else (Path("/mnt/c/Users") if _is_wsl() else None)
    if root is None or not root.is_dir():
        return []
    found: list[Path] = []
    try:
        children = sorted(root.iterdir())
    except OSError:
        return []
    for child in children:
        if child.name in _WSL_SYSTEM_USERS or not child.is_dir():
            continue
        candidate = child / ".gemini" / "gatekit" / "metrics.jsonl"
        try:
            if candidate.is_file():
                found.append(candidate)
        except OSError:
            continue
    return found


def _node_shard_filename() -> str:
    """Build a conflict-free per-host, per-runtime shard filename for shared sync folders."""
    host = re.sub(r"[^a-z0-9_-]+", "-", socket.gethostname().lower()).strip("-") or "node"
    env_tag = "wsl" if _is_wsl() else ("win" if os.name == "nt" else sys.platform)
    return f"metrics_{host}_{env_tag}.jsonl"


def _resolve_shared_telemetry_dir() -> Path | None:
    """Resolve optional shared telemetry directory via GATEKIT_METRICS_DIR or <projects.json>/telemetry/."""
    env_dir = os.environ.get("GATEKIT_METRICS_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    try:
        from .drift_watch import discover_projects_json

        cand = discover_projects_json().parent / "telemetry"
        if cand.is_dir():
            return cand
    except Exception:
        pass
    return None


def resolve_all_metrics_paths(
    metrics_path: str | Path | None = None,
    *,
    extra_metrics_paths: Iterable[str | Path] | None = None,
    auto_discover: bool = True,
    wsl_users_root: Path | None = None,
) -> list[Path]:
    """Resolve primary + shared telemetry shards + explicit extra + auto-discovered metrics paths."""
    candidates: list[Path] = [resolve_metrics_path(metrics_path)]
    if extra_metrics_paths:
        candidates.extend(Path(p).expanduser() for p in extra_metrics_paths if str(p).strip())
    if metrics_path is None:
        raw_env = os.environ.get("GATEKIT_EXTRA_METRICS_PATHS", "").strip()
        if raw_env:
            candidates.extend(Path(p.strip()).expanduser() for p in raw_env.split(os.pathsep) if p.strip())
        if not os.environ.get("GATEKIT_METRICS_PATH", "").strip():
            shared_dir = _resolve_shared_telemetry_dir()
            if shared_dir is not None and shared_dir.is_dir():
                candidates.extend(sorted(shared_dir.glob("metrics*.jsonl")))
                local_legacy = Path.home() / ".gemini" / "gatekit" / "metrics.jsonl"
                if local_legacy.is_file():
                    candidates.append(local_legacy)
            if auto_discover:
                candidates.extend(discover_extra_metrics_paths(wsl_users_root=wsl_users_root))
    unique: list[Path] = []
    seen: set[str] = set()
    for p in candidates:
        key = str(p.resolve()) if p.exists() else str(p)
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


def resolve_metrics_path(metrics_path: str | Path | None = None) -> Path:
    """Resolve the local or shared-sharded JSONL telemetry path (never inside a project repo)."""
    if metrics_path is not None:
        return Path(metrics_path).expanduser()
    env_path = os.environ.get("GATEKIT_METRICS_PATH", "").strip()
    if env_path:
        return Path(env_path).expanduser()
    shared_dir = _resolve_shared_telemetry_dir()
    if shared_dir is not None:
        return shared_dir / _node_shard_filename()
    return Path.home() / ".gemini" / "gatekit" / "metrics.jsonl"


def record_metric(
    *,
    command: str,
    project: str,
    passed: bool,
    duration_s: float,
    mode: str = "",
    static_duration_s: float | None = None,
    heavy_duration_s: float | None = None,
    gates_total: int = 0,
    gates_passed: int = 0,
    gates_failed: int = 0,
    gates_skipped: int = 0,
    failed_gates: list[str] | None = None,
    skipped_gates: list[str] | None = None,
    skip_reasons: dict[str, str] | None = None,
    gate_durations: dict[str, float] | None = None,
    rule_hits: dict[str, int] | None = None,
    metrics_path: str | Path | None = None,
) -> Path | None:
    """Append one anonymized execution record to local JSONL (fail-open)."""
    if os.environ.get("GATEKIT_DISABLE_METRICS", "").strip() in {"1", "true", "yes"}:
        return None
    target = resolve_metrics_path(metrics_path)
    entry: dict[str, Any] = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "command": command,
        "project": project or "unknown",
        "mode": mode or "-",
        "passed": bool(passed),
        "duration_s": round(float(duration_s), 3),
        "gates_total": int(gates_total),
        "gates_passed": int(gates_passed),
        "gates_failed": int(gates_failed),
        "gates_skipped": int(gates_skipped),
    }
    if static_duration_s is not None:
        entry["static_duration_s"] = round(float(static_duration_s), 3)
    if heavy_duration_s is not None:
        entry["heavy_duration_s"] = round(float(heavy_duration_s), 3)
    if failed_gates:
        entry["failed_gates"] = [str(g) for g in failed_gates[:20]]
    if skipped_gates:
        entry["skipped_gates"] = [str(g) for g in skipped_gates[:20]]
    if skip_reasons:
        cleaned_sr = {str(k): str(v).strip()[:80] for k, v in list(skip_reasons.items())[:20] if str(v).strip()}
        if cleaned_sr:
            entry["skip_reasons"] = cleaned_sr
    if gate_durations:
        entry["gate_durations"] = {
            str(k): round(float(v), 3) for k, v in list(gate_durations.items())[:40]
        }
    if rule_hits:
        entry["rule_hits"] = {str(k): int(v) for k, v in list(rule_hits.items())[:30]}
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with _locked_append_handle(target) as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return target
    except Exception:
        return None


def is_escape_sync_feedback(row: dict[str, Any]) -> bool:
    """Return True if a feedback record was synthesized by `escape-sync` (not human/agent UX smoothness)."""
    return str(row.get("source") or "").strip() == "escape_sync" or str(row.get("note") or "").startswith("[escape-sync:")


def extract_feedback_smoothness(row: dict[str, Any]) -> int | None:
    """Read feedback smoothness score (1-5, 5=best) with fallback to legacy `friction` field."""
    if is_escape_sync_feedback(row):
        return None
    raw = row.get("smoothness")
    if raw is None:
        raw = row.get("friction")
    return int(raw) if raw is not None else None


def record_feedback(
    *,
    project: str,
    recall: int,
    fp: int,
    smoothness: int | None = None,
    friction: int | None = None,
    escaped: str = "",
    note: str = "",
    source: str = "",
    metrics_path: str | Path | None = None,
) -> Path | None:
    """Append an Agent 4-dimension evaluation record to local JSONL (fail-open)."""
    score = smoothness if smoothness is not None else friction
    if not (1 <= int(recall) <= 5):
        raise ValueError("recall must be between 1 and 5")
    if int(fp) < 0:
        raise ValueError("fp must be >= 0")
    allow_no_smooth = bool(escaped.strip()) or source.strip() == "escape_sync"
    if score is None:
        if not allow_no_smooth:
            raise ValueError("smoothness must be between 1 and 5")
    elif not (1 <= int(score) <= 5):
        raise ValueError("smoothness must be between 1 and 5")
    if os.environ.get("GATEKIT_DISABLE_METRICS", "").strip() in {"1", "true", "yes"}:
        return None
    target = resolve_metrics_path(metrics_path)
    entry: dict[str, Any] = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "command": "feedback",
        "project": project or "unknown",
        "passed": True,
        "duration_s": 0.0,
        "recall": int(recall),
        "fp": int(fp),
        "note": note.strip()[:240],
    }
    if score is not None:
        entry["smoothness"] = int(score)
        entry["friction"] = int(score)
    if source and source.strip():
        entry["source"] = source.strip()[:40]
    if escaped and escaped.strip():
        entry["escaped"] = escaped.strip()[:80]
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with _locked_append_handle(target) as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return target
    except Exception:
        return None


def _parse_ts(raw: str) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def load_metrics(
    metrics_path: str | Path | None = None,
    *,
    project: str | None = None,
    days: int | None = None,
    extra_metrics_paths: Iterable[str | Path] | None = None,
    auto_discover: bool = True,
) -> list[dict[str, Any]]:
    """Load and optionally filter telemetry records from one or more JSONL files."""
    targets = resolve_all_metrics_paths(
        metrics_path,
        extra_metrics_paths=extra_metrics_paths,
        auto_discover=auto_discover,
    )
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)) if days and days > 0 else None
    records: list[dict[str, Any]] = []
    for target in targets:
        if not target.is_file():
            continue
        for line in target.read_text(encoding="utf-8", errors="replace").splitlines():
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
                ts = _parse_ts(str(item.get("ts", "")))
                if ts is None or ts < cutoff:
                    continue
            item.setdefault("_shard", target.stem)
            records.append(item)
    return records


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 3)


def _compute_rework_turns(run_rows: list[dict[str, Any]]) -> float | None:
    """Average consecutive FAIL runs before a PASS recovery (per-project time-ordered)."""
    by_proj: dict[str, list[dict[str, Any]]] = {}
    for r in run_rows:
        by_proj.setdefault(str(r.get("project") or "unknown"), []).append(r)
    loops: list[int] = []
    for rows in by_proj.values():
        streak = 0
        for r in sorted(rows, key=lambda x: str(x.get("ts") or "")):
            if r.get("passed") is False:
                streak += 1
            elif r.get("passed") is True and streak > 0:
                loops.append(streak)
                streak = 0
    return round(sum(loops) / len(loops), 2) if loops else None


def _summarize_group(rows: list[dict[str, Any]]) -> dict[str, Any]:
    run_rows = [r for r in rows if r.get("command") not in {"feedback", "hook"}]
    hook_rows = [r for r in rows if r.get("command") == "hook"]
    fb_rows = sorted(
        (r for r in rows if r.get("command") == "feedback"),
        key=lambda r: str(r.get("ts") or ""),
    )

    total = len(run_rows)
    passed_n = sum(1 for r in run_rows if r.get("passed") is True)
    failed_runs = sum(1 for r in run_rows if r.get("passed") is False)
    hook_blocked = sum(1 for r in hook_rows if r.get("passed") is False)
    durations = [float(r.get("duration_s", 0.0)) for r in run_rows]
    statics = [float(r["static_duration_s"]) for r in run_rows if r.get("static_duration_s") is not None]
    heavies = [float(r["heavy_duration_s"]) for r in run_rows if r.get("heavy_duration_s") is not None]

    recalls = [int(r["recall"]) for r in fb_rows if r.get("recall") is not None]
    fps = [int(r["fp"]) for r in fb_rows if r.get("fp") is not None]
    smoothness_scores = [s for r in fb_rows if (s := extract_feedback_smoothness(r)) is not None]
    avg_smooth = round(sum(smoothness_scores) / len(smoothness_scores), 2) if smoothness_scores else None
    escaped_count = sum(1 for r in fb_rows if str(r.get("escaped") or "").strip())
    notes = [str(r["note"]).strip() for r in fb_rows if str(r.get("note") or "").strip()]
    total_intercepts = hook_blocked + failed_runs

    return {
        "runs": total,
        "passed": passed_n,
        "pass_rate": round(passed_n / total, 4) if total else 0.0,
        "p50_duration_s": _percentile(durations, 50),
        "p95_duration_s": _percentile(durations, 95),
        "p50_static_s": _percentile(statics, 50) if statics else None,
        "p50_heavy_s": _percentile(heavies, 50) if heavies else None,
        "hook_events": len(hook_rows),
        "hook_blocked": hook_blocked,
        "hook_intercept_ratio": round(hook_blocked / total_intercepts, 4) if total_intercepts else None,
        "avg_rework_turns": _compute_rework_turns(run_rows),
        "feedback_count": len(fb_rows),
        "avg_recall": round(sum(recalls) / len(recalls), 2) if recalls else None,
        "total_fp": sum(fps) if fps else 0,
        "avg_smoothness": avg_smooth,
        "avg_friction": avg_smooth,
        "escaped_count": escaped_count,
        "latest_note": notes[-1] if notes else "",
    }


def compute_stats(
    records: list[dict[str, Any]],
    *,
    metrics_path: str | Path | None = None,
    extra_metrics_paths: Iterable[str | Path] | None = None,
    auto_discover: bool = True,
) -> dict[str, Any]:
    """Aggregate overall and per-project P50/P95 latency and pass rate."""
    by_proj_rows: dict[str, list[dict[str, Any]]] = {}
    by_cmd: dict[str, int] = {}
    for row in records:
        proj = str(row.get("project") or "unknown")
        cmd = str(row.get("command") or "unknown")
        by_proj_rows.setdefault(proj, []).append(row)
        by_cmd[cmd] = by_cmd.get(cmd, 0) + 1

    paths = resolve_all_metrics_paths(
        metrics_path,
        extra_metrics_paths=extra_metrics_paths,
        auto_discover=auto_discover,
    )
    overall = _summarize_group(records)
    by_project = [
        {"project": proj, **_summarize_group(rows)}
        for proj, rows in sorted(by_proj_rows.items())
    ]
    return {
        "metrics_path": str(paths[0]),
        "metrics_paths": [str(p) for p in paths],
        "overall": overall,
        "by_command": by_cmd,
        "by_project": by_project,
    }


def format_stats_text(stats: dict[str, Any]) -> str:
    """Format aggregated GateKit telemetry stats for terminal output."""
    ov = stats["overall"]
    sources = stats.get("metrics_paths") or [stats["metrics_path"]]
    if len(sources) == 1:
        lines = [f"=== GateKit Stats ({sources[0]}) ==="]
    else:
        lines = [f"=== GateKit Stats ({len(sources)} sources) ==="]
        lines.append("  Sources: " + ", ".join(sources))
    if ov["runs"] == 0 and ov["hook_events"] == 0 and ov["feedback_count"] == 0:
        lines.append("  No telemetry records found yet.")
        return "\n".join(lines)
    rate_pct = ov["pass_rate"] * 100.0
    lines.append(
        f"  Overall: runs={ov['runs']} pass={ov['passed']} ({rate_pct:.1f}%) "
        f"P50={ov['p50_duration_s']:.2f}s P95={ov['p95_duration_s']:.2f}s"
    )
    if ov["hook_events"]:
        ratio_s = f" intercept_ratio={ov['hook_intercept_ratio'] * 100:.1f}%" if ov.get("hook_intercept_ratio") is not None else ""
        lines.append(f"  Hook: events={ov['hook_events']} blocked={ov['hook_blocked']}{ratio_s}")
    if ov.get("avg_rework_turns") is not None:
        lines.append(f"  Rework: avg_fail_to_pass_turns={ov['avg_rework_turns']}")
    if ov["feedback_count"]:
        esc_s = f" escaped={ov['escaped_count']}" if ov.get("escaped_count") else ""
        lines.append(
            f"  Feedback: count={ov['feedback_count']} avg_recall={ov['avg_recall']} "
            f"total_fp={ov['total_fp']} avg_smoothness={ov['avg_smoothness']}{esc_s}"
        )
    if stats["by_command"]:
        cmd_str = ", ".join(f"{k}={v}" for k, v in sorted(stats["by_command"].items()))
        lines.append(f"  Commands: {cmd_str}")
    for item in stats["by_project"]:
        p_rate = item["pass_rate"] * 100.0
        st = f" static_p50={item['p50_static_s']:.2f}s" if item["p50_static_s"] is not None else ""
        hv = f" heavy_p50={item['p50_heavy_s']:.2f}s" if item["p50_heavy_s"] is not None else ""
        hk = f" hook={item['hook_blocked']}/{item['hook_events']}" if item["hook_events"] else ""
        fb = (
            f" fb={item['feedback_count']}(recall={item['avg_recall']},fp={item['total_fp']},smoothness={item['avg_smoothness']})"
            if item["feedback_count"]
            else ""
        )
        lines.append(
            f"  - {item['project']}: runs={item['runs']} pass={p_rate:.1f}% "
            f"P50={item['p50_duration_s']:.2f}s P95={item['p95_duration_s']:.2f}s{st}{hv}{hk}{fb}"
        )
    return "\n".join(lines)
