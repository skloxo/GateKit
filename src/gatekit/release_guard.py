"""Release guard & multi-project drift watch (C3 & C5)."""

from __future__ import annotations

import json
import os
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
    find_version_commit,
    match_any_glob,
    normalize_rel_path,
)
from .git_utils import find_git_executable, run_git as _run_git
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
        if live_tag and live_version:
            ver_commit = find_version_commit(
                root,
                version_file,
                target_version=live_version,
                version_field=version_field,
            )
            if ver_commit:
                warnings.append(
                    f"live tag '{live_tag}' not found locally; falling back to version_file commit {ver_commit}"
                )
                base_ref = ver_commit
            else:
                warnings.append(f"live tag '{live_tag}' not found locally; falling back to latest tag")
        if base_ref is None:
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


# Re-exported from drift_watch for backward compatibility
from .drift_watch import (  # noqa: E402, F401
    DriftReport,
    ProjectDriftEntry,
    discover_projects_json,
    drift_watch,
)
