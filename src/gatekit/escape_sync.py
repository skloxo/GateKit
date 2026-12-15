"""Runtime escaped-defect sync: pull unresolved GlitchTip/Sentry issues or JSONL logs into GateKit telemetry."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .manifest import DEFAULT_MANIFEST_NAME
from .metrics import _parse_ts, record_feedback

DEFAULT_ESCAPE_STATE_PATH = Path.home() / ".gemini" / "gatekit" / "escape_seen.json"


def classify_escape_category(title: str, culprit: str = "") -> str:
    """Map a runtime exception title/culprit to a concise GateKit escaped-defect category."""
    text = f"{title} {culprit}".lower()
    if any(k in text for k in ("integrityerror", "operationalerror", "no such column", "alembic", "sqlite", "foreign key")):
        return "db_migration"
    if any(k in text for k in ("failed to fetch dynamically imported module", "chunkloaderror", "loading chunk", "dynamically imported module")):
        return "frontend_chunk_drift"
    if any(k in text for k in ("404", "405", "422", "validationerror", "openapi", "route", "endpoint")):
        return "api_contract"
    if any(
        k in text
        for k in (
            "typeerror",
            "attributeerror",
            "nameerror",
            "importerror",
            "modulenotfound",
            "referenceerror",
            "cannot read properties of",
            "cannot read property",
            "is not a function",
            "is not defined",
        )
    ):
        return "static_type_or_import"
    if any(k in text for k in ("401", "403", "permission", "unauthorized", "jwt", "token")):
        return "auth_rbac"
    return "runtime_500"


def _load_manifest_ignore_patterns(repo: Path | None) -> list[str]:
    if repo is None:
        return []
    mpath = repo / DEFAULT_MANIFEST_NAME
    if not mpath.is_file():
        return []
    try:
        raw = json.loads(mpath.read_text(encoding="utf-8"))
        esc = raw.get("escape_sync") if isinstance(raw, dict) else None
        pats = esc.get("ignore_patterns") if isinstance(esc, dict) else None
        return [str(p) for p in pats if str(p).strip()] if isinstance(pats, list) else []
    except Exception:
        return []


def _load_seen(state_path: Path) -> set[str]:
    if not state_path.is_file():
        return set()
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return {str(x) for x in data}
    except Exception:
        pass
    return set()


def _save_seen(state_path: Path, seen: set[str]) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    trimmed = sorted(seen)[-1000:]
    tmp = state_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(trimmed, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, state_path)


def fetch_issues_from_api(api_url: str, *, token: str = "", timeout_s: float = 5.0) -> list[dict[str, Any]]:
    """Fetch unresolved issues from a Sentry/GlitchTip-compatible REST API with a strict short timeout."""
    headers = {"Accept": "application/json", "User-Agent": "GateKit-EscapeSync/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(api_url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    parsed = json.loads(raw)
    return parsed if isinstance(parsed, list) else []


def load_issues_from_file(path: Path) -> list[dict[str, Any]]:
    """Load runtime issue dicts from a JSON array or JSONL file."""
    text = path.read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        return []
    if text.startswith("["):
        parsed = json.loads(text)
        return [x for x in parsed if isinstance(x, dict)] if isinstance(parsed, list) else []
    items: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        if isinstance(obj, dict):
            items.append(obj)
    return items


def sync_escaped_defects(
    *,
    project: str,
    issues: list[dict[str, Any]],
    state_path: Path | None = None,
    metrics_path: str | Path | None = None,
    ignore_patterns: list[str] | None = None,
    since_days: int | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Deduplicate runtime issues and record unseen ones into GateKit telemetry as escaped defects."""
    st_path = state_path or DEFAULT_ESCAPE_STATE_PATH
    seen = _load_seen(st_path)
    compiled_ignores = [re.compile(p, re.IGNORECASE) for p in (ignore_patterns or []) if str(p).strip()]
    cutoff = (datetime.now(timezone.utc) - timedelta(days=int(since_days))) if since_days and int(since_days) > 0 else None
    recorded: list[dict[str, str]] = []
    skipped_seen = 0
    skipped_ignored = 0
    skipped_stale = 0

    for item in issues:
        if cutoff is not None:
            raw_ts = str(item.get("lastSeen") or item.get("last_seen") or item.get("ts") or "").strip()
            parsed_ts = _parse_ts(raw_ts) if raw_ts else None
            if parsed_ts is not None and parsed_ts < cutoff:
                skipped_stale += 1
                continue
        title = str(item.get("title") or item.get("message") or "Unknown runtime error").strip()
        culprit = str(item.get("culprit") or item.get("location") or "").strip()
        haystack = f"{title} {culprit}"
        if any(rx.search(haystack) for rx in compiled_ignores):
            skipped_ignored += 1
            continue
        raw_id = str(item.get("id") or item.get("shortId") or "").strip()
        issue_key = f"{project}:{raw_id}" if raw_id else f"{project}:{hashlib.sha1(title.encode('utf-8')).hexdigest()[:12]}"
        if issue_key in seen:
            skipped_seen += 1
            continue
        category = classify_escape_category(title, culprit)
        note = f"[escape-sync:{issue_key}] {title}" + (f" @ {culprit}" if culprit else "")
        recorded.append({"key": issue_key, "category": category, "title": title[:120]})
        if not dry_run:
            record_feedback(
                project=project,
                recall=2,
                fp=0,
                smoothness=None,
                escaped=category,
                note=note[:240],
                source="escape_sync",
                metrics_path=metrics_path,
            )
            seen.add(issue_key)

    if recorded and not dry_run:
        _save_seen(st_path, seen)

    return {
        "project": project,
        "fetched": len(issues),
        "new_recorded": len(recorded),
        "skipped_seen": skipped_seen,
        "skipped_ignored": skipped_ignored,
        "skipped_stale": skipped_stale,
        "dry_run": dry_run,
        "items": recorded,
    }


def run_escape_sync_cli(args: Any) -> int:
    """CLI handler for `gatekit escape-sync`."""
    if args.from_file:
        issues = load_issues_from_file(Path(args.from_file))
    elif args.api_url:
        token = os.environ.get(str(args.token_env), "").strip() if args.token_env else ""
        issues = fetch_issues_from_api(str(args.api_url), token=token, timeout_s=float(args.timeout))
    else:
        print("Error: specify either --api-url or --from-file", file=sys.stderr)
        return 2

    repo_path = Path(args.repo).resolve() if getattr(args, "repo", None) else None
    ignore_patterns = _load_manifest_ignore_patterns(repo_path) + list(getattr(args, "ignore_pattern", None) or [])

    res = sync_escaped_defects(
        project=str(args.project),
        issues=issues,
        state_path=Path(args.state_path) if args.state_path else None,
        metrics_path=args.metrics_path,
        ignore_patterns=ignore_patterns,
        since_days=getattr(args, "since_days", None),
        dry_run=bool(args.dry_run),
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        tag = " (dry-run)" if res["dry_run"] else ""
        ign = f" ignored={res['skipped_ignored']}" if res["skipped_ignored"] else ""
        stl = f" stale={res['skipped_stale']}" if res["skipped_stale"] else ""
        print(
            f">>> GateKit Escape-Sync [{res['project']}]{tag} "
            f"fetched={res['fetched']} new={res['new_recorded']} seen={res['skipped_seen']}{ign}{stl}"
        )
        for it in res["items"][:10]:
            print(f"  - [{it['category']}] {it['title']}")
    return 0
