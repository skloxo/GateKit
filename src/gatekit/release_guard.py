"""Release guard & multi-project drift watch (C3 & C5)."""

from __future__ import annotations

import json
import os
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .diff_classifier import (
    ClassificationResult,
    classify_repo,
    collect_changeset,
    discover_latest_tag,
    find_git_executable,
    match_any_glob,
    normalize_rel_path,
)
from .manifest import (
    DEFAULT_MANIFEST_NAME,
    extract_nested_field,
    format_tag,
    load_manifest,
    normalize_version,
    read_local_version,
)
from .stamp import (
    DEFAULT_SUMMARY_PATH,
    StampVerificationResult,
    verify_qa_stamp,
)

SKIP_WALK_DIRS = frozenset({".git", "node_modules", ".venv", "__pycache__", ".pytest_cache", "dist"})


def _run_git(repo_root: Path, args: list[str], timeout_s: float = 15.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [find_git_executable(), "-c", "core.quotepath=false", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
    )


def fetch_live_version(
    health_url: str,
    version_field: str = "version",
    timeout_s: float = 5.0,
) -> tuple[str | None, str | None]:
    """Fetch and normalize the live deployed version from health_url."""
    req = urllib.request.Request(
        health_url,
        headers={"User-Agent": "gatekit/1.0", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            status = getattr(resp, "status", 200)
            body = resp.read().decode("utf-8", errors="replace")
            if status >= 400:
                return None, f"health endpoint returned HTTP {status}: {health_url}"
            data = json.loads(body)
            if not isinstance(data, dict):
                return None, f"health endpoint did not return a JSON object: {health_url}"
            raw_ver = extract_nested_field(data, version_field)
            if raw_ver is None or not str(raw_ver).strip():
                return None, f"health JSON missing field '{version_field}' at {health_url}"
            return normalize_version(str(raw_ver)), None
    except urllib.error.URLError as exc:
        return None, f"health endpoint unreachable ({health_url}): {exc.reason}"
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON from health endpoint ({health_url}): {exc}"
    except Exception as exc:
        return None, f"failed to query health endpoint ({health_url}): {exc}"


def get_dirty_files(
    repo_root: str | Path,
    *,
    ignore_paths: tuple[str, ...] = (DEFAULT_SUMMARY_PATH,),
) -> tuple[list[str], str | None]:
    """Return sorted list of dirty/untracked files (excluding ignored summary path)."""
    root = Path(repo_root).resolve()
    ignore_norm = {normalize_rel_path(p) for p in ignore_paths if p}
    try:
        res = _run_git(root, ["status", "--porcelain", "-uall"])
        if res.returncode != 0:
            return [], f"git status failed: {res.stderr.strip()}"
        dirty: list[str] = []
        for line in res.stdout.splitlines():
            if len(line) < 4:
                continue
            path_part = line[3:]
            if " -> " in path_part:
                path_part = path_part.split(" -> ", 1)[1]
            norm = normalize_rel_path(path_part)
            if norm in ignore_norm or any(norm.startswith(f"{ign}.tmp.") for ign in ignore_norm):
                continue
            dirty.append(norm)
        return sorted(set(dirty)), None
    except Exception as exc:
        return [], f"git status error: {exc}"


def _git_tag_exists(repo_root: Path, tag_name: str) -> bool:
    if not tag_name:
        return False
    res = _run_git(repo_root, ["rev-parse", "-q", "--verify", f"refs/tags/{tag_name}"])
    return res.returncode == 0 and bool(res.stdout.strip())


def _walk_repo_files(repo_root: Path) -> list[tuple[str, Path]]:
    found: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_WALK_DIRS]
        base = Path(dirpath)
        for fn in filenames:
            full = base / fn
            try:
                rel = normalize_rel_path(str(full.relative_to(repo_root)))
            except ValueError:
                continue
            found.append((rel, full))
    return found


def check_artifact_freshness(
    repo_root: str | Path,
    rules: list[dict[str, Any]],
) -> list[str]:
    """Verify every generated artifact exists and has mtime >= max(matching source mtime)."""
    if not rules:
        return []
    root = Path(repo_root).resolve()
    repo_files = _walk_repo_files(root)
    errors: list[str] = []

    for idx, rule in enumerate(rules):
        name = str(rule.get("name") or f"rule_{idx}")
        sources = rule.get("sources") or rule.get("source") or []
        artifacts = rule.get("artifacts") or rule.get("targets") or rule.get("target") or []
        if isinstance(sources, str):
            sources = [sources]
        if isinstance(artifacts, str):
            artifacts = [artifacts]

        matched_sources: list[tuple[str, Path, float]] = []
        for rel, full in repo_files:
            if match_any_glob(rel, sources):
                try:
                    matched_sources.append((rel, full, full.stat().st_mtime))
                except OSError:
                    continue

        if not matched_sources:
            continue

        newest_rel, _, max_src_mtime = max(matched_sources, key=lambda item: item[2])
        for art in artifacts:
            art_rel = normalize_rel_path(str(art))
            art_path = root / art_rel
            if not art_path.exists():
                errors.append(f"artifact_freshness[{name}]: missing artifact '{art_rel}'")
                continue
            art_mtime = art_path.stat().st_mtime
            if art_mtime < max_src_mtime:
                delta = max_src_mtime - art_mtime
                errors.append(
                    f"artifact_freshness[{name}]: stale artifact '{art_rel}' is {delta:.1f}s "
                    f"older than source '{newest_rel}'"
                )
    return errors


@dataclass
class ReleaseCheckResult:
    """Comprehensive pre-release verification outcome."""

    ok: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    local_version: str | None = None
    live_version: str | None = None
    live_tag: str | None = None
    base_ref: str | None = None
    dirty_files: list[str] = field(default_factory=list)
    classification: ClassificationResult | None = None
    stamp_result: StampVerificationResult | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "local_version": self.local_version,
            "live_version": self.live_version,
            "live_tag": self.live_tag,
            "base_ref": self.base_ref,
            "dirty_files": list(self.dirty_files),
            "classification": self.classification.to_dict() if self.classification else None,
            "stamp_result": self.stamp_result.to_dict() if self.stamp_result else None,
        }


def verify_release_readiness(
    repo_root: str | Path,
    manifest: dict[str, Any] | None = None,
    *,
    docs_only: bool = False,
    allow_dirty: bool = False,
    offline_ok: bool = False,
    skip_stamp_check: bool = False,
    live_version_override: str | None = None,
    now_ts: float | None = None,
) -> ReleaseCheckResult:
    """Enforce C3 & C5 release guardrails before production deployment."""
    root = Path(repo_root).resolve()
    cfg = manifest if manifest is not None else load_manifest(root)
    proj = cfg.get("project", {})
    rel_cfg = cfg.get("release", {})

    tag_prefix = str(proj.get("tag_prefix", "v"))
    version_file = str(proj.get("version_file", "version.json"))
    version_field = str(proj.get("version_field", "version"))
    summary_path = str(proj.get("summary_path", DEFAULT_SUMMARY_PATH))
    docs_domain = str(rel_cfg.get("docs_only_deploy_allowlist_domain", "docs_only"))

    errors: list[str] = []
    warnings: list[str] = []

    local_version = read_local_version(root, version_file=version_file, version_field=version_field)

    # 1. Fetch live version
    live_version: str | None = None
    if live_version_override is not None:
        live_version = normalize_version(live_version_override)
    elif rel_cfg.get("health_url"):
        live_version, health_err = fetch_live_version(
            str(rel_cfg["health_url"]),
            version_field=str(rel_cfg.get("version_field", "version")),
            timeout_s=float(rel_cfg.get("health_timeout_s", 5.0)),
        )
        if health_err:
            if offline_ok:
                warnings.append(f"offline_ok bypassed health error: {health_err}")
            else:
                errors.append(health_err)

    live_tag = format_tag(live_version, tag_prefix) if live_version else None
    base_ref: str | None = None
    if live_tag and _git_tag_exists(root, live_tag):
        base_ref = live_tag
    else:
        if live_tag:
            warnings.append(f"live tag '{live_tag}' not found locally; falling back to latest tag")
        base_ref = discover_latest_tag(root, tag_prefix=tag_prefix)

    # 2. (a) Dirty tree check
    dirty_files, dirty_err = get_dirty_files(root, ignore_paths=(summary_path, DEFAULT_SUMMARY_PATH))
    if dirty_err:
        errors.append(dirty_err)
    elif dirty_files and rel_cfg.get("require_clean_tree", True) and not allow_dirty:
        preview = ", ".join(dirty_files[:8])
        suffix = f" (+{len(dirty_files) - 8} more)" if len(dirty_files) > 8 else ""
        errors.append(f"Dirty working tree blocked (pass --allow-dirty to override): {preview}{suffix}")

    # 3. Classify changeset since live tag
    classification = classify_repo(root, cfg, base_ref=base_ref, strict_release=True)

    # 4. (b) QA stamp check
    stamp_result: StampVerificationResult | None = None
    if rel_cfg.get("require_qa_stamp", True) and not skip_stamp_check:
        max_age_s = float(rel_cfg.get("require_qa_stamp_max_age_s", 1800))
        stamp_result = verify_qa_stamp(
            root,
            max_age_s=max_age_s,
            required_mode=classification.mode,
            required_domains=classification.domains,
            summary_path=summary_path,
            now_ts=now_ts,
        )
        if not stamp_result.ok:
            errors.extend(stamp_result.errors)

    # 5. (c) Strict --docs-only guard + artifact_freshness check
    freshness_rules = cfg.get("artifact_freshness") or rel_cfg.get("artifact_freshness") or []
    if docs_only:
        if classification.mode != docs_domain or classification.escalated:
            non_doc_files = [
                f
                for f in classification.files
                if f not in set(classification.domain_files.get(docs_domain, []))
                or f in set(classification.full_trigger_hits)
            ]
            detail = (
                f"non-docs files: {', '.join(non_doc_files[:8])}"
                if non_doc_files
                else f"reason={classification.reason}"
            )
            errors.append(
                f"--docs-only rejected: changeset since {base_ref or '<no-tag>'} is not 100% in "
                f"'{docs_domain}' allowlist (classified as {classification.mode}; {detail})"
            )
        if freshness_rules:
            errors.extend(check_artifact_freshness(root, freshness_rules))
    elif freshness_rules and classification.files:
        # Also verify artifact freshness on normal releases when any rule's source files changed
        triggered_rules = [
            rule
            for rule in freshness_rules
            if any(match_any_glob(f, rule.get("sources", [])) for f in classification.files)
        ]
        if triggered_rules:
            errors.extend(check_artifact_freshness(root, triggered_rules))

    return ReleaseCheckResult(
        ok=len(errors) == 0,
        errors=errors,
        warnings=warnings,
        local_version=local_version,
        live_version=live_version,
        live_tag=live_tag,
        base_ref=base_ref,
        dirty_files=dirty_files,
        classification=classification,
        stamp_result=stamp_result,
    )


@dataclass
class ProjectDriftEntry:
    """Single project drift status."""

    name: str
    path: str
    status: str
    has_drift: bool
    local_version: str | None = None
    live_version: str | None = None
    head_sha: str | None = None
    latest_tag: str | None = None
    commits_ahead: int = 0
    dirty_count: int = 0
    unreleased_files_count: int = 0
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "path": self.path,
            "status": self.status,
            "has_drift": self.has_drift,
            "local_version": self.local_version,
            "live_version": self.live_version,
            "head_sha": self.head_sha,
            "latest_tag": self.latest_tag,
            "commits_ahead": self.commits_ahead,
            "dirty_count": self.dirty_count,
            "unreleased_files_count": self.unreleased_files_count,
            "note": self.note,
        }


@dataclass
class DriftReport:
    """Aggregated drift report across registered projects."""

    entries: list[ProjectDriftEntry]
    any_drift: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "any_drift": self.any_drift,
            "entries": [e.to_dict() for e in self.entries],
        }

    def format_text(self) -> str:
        lines = [
            "=== GateKit Drift Watch ===",
            f"{'Project':<22} {'Status':<20} {'Local':<10} {'Live':<10} {'Ahead':<6} {'Dirty':<6} Note",
            "-" * 92,
        ]
        for e in self.entries:
            lines.append(
                f"{e.name:<22} {e.status:<20} {(e.local_version or '-'):<10} "
                f"{(e.live_version or '-'):<10} {e.commits_ahead:<6} {e.dirty_count:<6} {e.note}"
            )
        lines.append("-" * 92)
        summary = "DRIFT DETECTED" if self.any_drift else "ALL IN SYNC"
        lines.append(f"Summary: {summary} ({len(self.entries)} project(s) checked)")
        return "\n".join(lines)


def _count_commits_ahead(repo_root: Path, base_ref: str) -> int:
    res = _run_git(repo_root, ["rev-list", "--count", f"{base_ref}..HEAD"])
    if res.returncode == 0 and res.stdout.strip().isdigit():
        return int(res.stdout.strip())
    return 0


def discover_projects_json(
    projects_json_path: str | Path | None = None,
    *,
    start_dir: str | Path | None = None,
) -> Path:
    """Resolve projects.json via: explicit arg -> GATEKIT_PROJECTS -> upward .agents/gatekit/projects.json -> ~/.config/gatekit/projects.json."""
    if projects_json_path is not None:
        return Path(projects_json_path).resolve()

    env_path = os.environ.get("GATEKIT_PROJECTS", "").strip()
    if env_path:
        p = Path(env_path).expanduser().resolve()
        if p.is_file():
            return p

    cur = Path(start_dir).resolve() if start_dir is not None else Path.cwd().resolve()
    for _ in range(10):
        for rel in (Path(".agents") / "gatekit" / "projects.json", Path("projects.json")):
            cand = cur / rel
            if cand.is_file():
                return cand
        if cur.parent == cur:
            break
        cur = cur.parent

    user_cfg = Path.home() / ".config" / "gatekit" / "projects.json"
    if user_cfg.is_file():
        return user_cfg

    pkg_fallback = Path(__file__).resolve().parent / "projects.json"
    if pkg_fallback.is_file():
        return pkg_fallback

    raise FileNotFoundError(
        "projects.json not found (checked --projects, $GATEKIT_PROJECTS, "
        "upward .agents/gatekit/projects.json, and ~/.config/gatekit/projects.json)"
    )


def _infer_workspace_root(cfg_path: Path, data: dict[str, Any], workspace_root: str | Path | None) -> Path:
    if workspace_root is not None:
        return Path(workspace_root).resolve()
    if data.get("workspace_root"):
        raw_ws = Path(str(data["workspace_root"])).expanduser()
        return raw_ws.resolve() if raw_ws.is_absolute() else (cfg_path.parent / raw_ws).resolve()
    if cfg_path.parent.name == "gatekit" and cfg_path.parent.parent.name == ".agents":
        return cfg_path.parents[2].resolve()
    return cfg_path.parent.resolve()


def drift_watch(
    projects_json_path: str | Path | None = None,
    *,
    timeout_s: float = 5.0,
    workspace_root: str | Path | None = None,
) -> DriftReport:
    """Inspect all registered projects in projects.json and report unreleased changes / drift."""
    cfg_path = discover_projects_json(projects_json_path)
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    projects = data.get("projects", [])
    ws_root = _infer_workspace_root(cfg_path, data, workspace_root)

    entries: list[ProjectDriftEntry] = []

    for item in projects:
        name = str(item.get("name", "unnamed"))
        raw_path = str(item.get("path", ""))
        repo_path = Path(raw_path)
        if not repo_path.is_absolute():
            repo_path = (ws_root / repo_path).resolve()

        if not repo_path.exists():
            entries.append(
                ProjectDriftEntry(
                    name=name,
                    path=str(repo_path),
                    status="missing_repo",
                    has_drift=True,
                    note="repository directory not found",
                )
            )
            continue

        # Load optional manifest if present
        manifest_file = str(item.get("manifest", DEFAULT_MANIFEST_NAME))
        manifest_cfg: dict[str, Any] | None = None
        if (repo_path / manifest_file).exists():
            try:
                manifest_cfg = load_manifest(repo_path, manifest_file)
            except Exception as exc:
                manifest_cfg = None
                manifest_note = f"invalid manifest: {exc}"
            else:
                manifest_note = ""
        else:
            manifest_note = ""

        proj_cfg = manifest_cfg.get("project", {}) if manifest_cfg else {}
        rel_cfg = manifest_cfg.get("release", {}) if manifest_cfg else {}

        version_file = str(proj_cfg.get("version_file") or item.get("version_file") or "version.json")
        version_field = str(proj_cfg.get("version_field") or item.get("version_field") or "version")
        tag_prefix = str(proj_cfg.get("tag_prefix") or item.get("tag_prefix") or "v")
        health_url = rel_cfg.get("health_url") or item.get("health_url")
        health_vfield = str(rel_cfg.get("version_field") or "version")
        summary_path = str(proj_cfg.get("summary_path") or DEFAULT_SUMMARY_PATH)

        local_ver = read_local_version(repo_path, version_file=version_file, version_field=version_field)
        head_res = _run_git(repo_path, ["rev-parse", "--short", "HEAD"])
        head_sha = head_res.stdout.strip() if head_res.returncode == 0 else None
        latest_tag = discover_latest_tag(repo_path, tag_prefix=tag_prefix)
        dirty_files, dirty_err = get_dirty_files(repo_path, ignore_paths=(summary_path, DEFAULT_SUMMARY_PATH))
        dirty_count = len(dirty_files)

        live_ver: str | None = None
        health_err: str | None = None
        if health_url:
            live_ver, health_err = fetch_live_version(
                str(health_url), version_field=health_vfield, timeout_s=timeout_s
            )

        base_ref: str | None = None
        if live_ver:
            candidate_tag = format_tag(live_ver, tag_prefix)
            if _git_tag_exists(repo_path, candidate_tag):
                base_ref = candidate_tag
        if base_ref is None:
            base_ref = latest_tag

        commits_ahead = _count_commits_ahead(repo_path, base_ref) if base_ref else 0
        cs = collect_changeset(repo_path, base_ref=base_ref, tag_prefix=tag_prefix)
        unreleased_count = len(cs.files)

        notes: list[str] = []
        if manifest_note:
            notes.append(manifest_note)
        if dirty_err:
            notes.append(dirty_err)
        if health_err:
            notes.append(health_err)
        if head_sha:
            notes.append(f"HEAD={head_sha}")
        if base_ref:
            notes.append(f"base={base_ref}")

        version_mismatch = bool(live_ver and local_ver and live_ver != local_ver)
        has_drift = bool(dirty_count > 0 or commits_ahead > 0 or version_mismatch or unreleased_count > 0)

        if health_err and not has_drift:
            status = "health_unreachable"
        elif version_mismatch:
            status = "version_drift"
        elif commits_ahead > 0:
            status = "unreleased_changes"
        elif dirty_count > 0:
            status = "dirty"
        elif not health_url:
            status = "local_only"
        else:
            status = "in_sync"

        entries.append(
            ProjectDriftEntry(
                name=name,
                path=str(repo_path),
                status=status,
                has_drift=has_drift,
                local_version=local_ver,
                live_version=live_ver,
                head_sha=head_sha,
                latest_tag=latest_tag,
                commits_ahead=commits_ahead,
                dirty_count=dirty_count,
                unreleased_files_count=unreleased_count,
                note="; ".join(notes),
            )
        )

    return DriftReport(entries=entries, any_drift=any(e.has_drift for e in entries))
