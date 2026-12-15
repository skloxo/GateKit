"""Telemetry JSONL storage, node-sharded path resolution, and append writers."""

from __future__ import annotations

import json
import os
import re
import socket
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timezone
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
