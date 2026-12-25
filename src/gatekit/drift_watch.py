"""Multi-project drift monitoring & projects.json auto-discovery."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .diff_classifier import collect_changeset, discover_latest_tag, find_version_commit
from .manifest import DEFAULT_MANIFEST_NAME, format_tag, load_manifest, read_local_version
from .stamp import DEFAULT_SUMMARY_PATH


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


def _count_commits_ahead(repo_root: Path, base_ref: str) -> int:
    from .release_guard import _run_git

    res = _run_git(repo_root, ["rev-list", "--count", f"{base_ref}..HEAD"])
    if res.returncode == 0 and res.stdout.strip().isdigit():
        return int(res.stdout.strip())
    return 0


def drift_watch(
    projects_json_path: str | Path | None = None,
    *,
    timeout_s: float = 5.0,
    workspace_root: str | Path | None = None,
) -> DriftReport:
    """Inspect all registered projects in projects.json and report unreleased changes / drift."""
    from .release_guard import _git_tag_exists, _run_git, fetch_live_version, get_dirty_files

    cfg_path = discover_projects_json(projects_json_path)
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    projects = data.get("projects", [])
    ws_root = _infer_workspace_root(cfg_path, data, workspace_root)

    entries: list[ProjectDriftEntry] = []

    for item in projects:
        name = str(item.get("name", "unnamed"))
        raw_path = str(item.get("path", ""))
        repo_path = (ws_root / raw_path).resolve() if not Path(raw_path).is_absolute() else Path(raw_path).resolve()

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
        missing_tag_name: str | None = None
        if live_ver:
            candidate_tag = format_tag(live_ver, tag_prefix)
            if _git_tag_exists(repo_path, candidate_tag):
                base_ref = candidate_tag
            else:
                missing_tag_name = candidate_tag
                base_ref = find_version_commit(
                    repo_path,
                    version_file,
                    target_version=live_ver,
                    version_field=version_field,
                )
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
        if missing_tag_name:
            notes.append(f"missing_tag={missing_tag_name}")
        if head_sha:
            notes.append(f"HEAD={head_sha}")
        if base_ref:
            notes.append(f"base={base_ref}")

        version_mismatch = bool(live_ver and local_ver and live_ver != local_ver)
        synced_missing_tag = bool(
            missing_tag_name
            and live_ver
            and local_ver
            and live_ver == local_ver
            and dirty_count == 0
            and commits_ahead == 0
            and unreleased_count == 0
        )
        has_drift = bool(dirty_count > 0 or commits_ahead > 0 or version_mismatch or unreleased_count > 0)

        if health_err and not has_drift:
            status = "health_unreachable"
        elif version_mismatch:
            status = "version_drift"
        elif commits_ahead > 0:
            status = "unreleased_changes"
        elif dirty_count > 0:
            status = "dirty"
        elif synced_missing_tag:
            status = "synced_missing_tag"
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
