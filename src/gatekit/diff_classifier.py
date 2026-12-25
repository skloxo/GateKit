"""Smart 4-source git diff classifier with strict docs_only allowlist and Fail-Closed escalation (C1 & C2)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .git_utils import (
    find_git_executable,
    match_any_glob,
    match_glob,
    normalize_rel_path,
    run_git as _run_git,
)
from .manifest import load_manifest, normalize_version, parse_version_text


def discover_latest_tag(repo_root: str | Path, tag_prefix: str = "v") -> str | None:
    """Return the latest reachable git tag matching tag_prefix (or any tag as fallback)."""
    root = Path(repo_root).resolve()
    if tag_prefix:
        res = _run_git(root, ["describe", "--tags", "--match", f"{tag_prefix}*", "--abbrev=0"])
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    res = _run_git(root, ["describe", "--tags", "--abbrev=0"])
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip()
    return None


def find_version_commit(
    repo_root: str | Path,
    version_file: str,
    *,
    target_version: str | None = None,
    version_field: str = "version",
    max_commits: int = 30,
) -> str | None:
    """Locate the latest commit SHA touching version_file (optionally matching target_version)."""
    if not version_file:
        return None
    root = Path(repo_root).resolve()
    rel_file = normalize_rel_path(version_file)
    res = _run_git(root, ["log", f"-n{max_commits}", "--format=%h", "--", rel_file])
    if res.returncode != 0 or not res.stdout.strip():
        return None
    shas = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    if not target_version:
        return shas[0] if shas else None
    want = normalize_version(target_version)
    suffix = Path(rel_file).suffix
    for sha in shas:
        show = _run_git(root, ["show", f"{sha}:{rel_file}"])
        if show.returncode != 0:
            continue
        parsed = parse_version_text(show.stdout, suffix, version_field=version_field)
        if parsed and normalize_version(parsed) == want:
            return sha
    return None


def _is_commit_strictly_newer(repo_root: Path, older_ref: str, newer_ref: str) -> bool:
    """Return True if newer_ref has commits after older_ref."""
    res = _run_git(repo_root, ["rev-list", "--count", f"{older_ref}..{newer_ref}"])
    return res.returncode == 0 and res.stdout.strip().isdigit() and int(res.stdout.strip()) > 0


@dataclass
class ChangesetResult:
    """Result of collecting the 4-source union git changeset."""

    files: list[str] = field(default_factory=list)
    committed: list[str] = field(default_factory=list)
    staged: list[str] = field(default_factory=list)
    unstaged: list[str] = field(default_factory=list)
    untracked: list[str] = field(default_factory=list)
    base_ref: str | None = None
    missing_base_tag: bool = False
    error: str | None = None


def collect_changeset(
    repo_root: str | Path,
    *,
    base_ref: str | None = None,
    tag_prefix: str = "v",
) -> ChangesetResult:
    """Collect 4-source union changeset:
    git diff --name-only <base_ref>..HEAD
    U git diff --cached --name-only
    U git diff --name-only
    U git ls-files --others --exclude-standard
    """
    root = Path(repo_root).resolve()
    try:
        inside = _run_git(root, ["rev-parse", "--is-inside-work-tree"])
        if inside.returncode != 0 or inside.stdout.strip().lower() != "true":
            return ChangesetResult(error=f"not a git work tree: {inside.stderr.strip() or root}")

        resolved_base: str | None = None
        missing_base_tag = False

        if base_ref is not None:
            verify = _run_git(root, ["rev-parse", "--verify", f"{base_ref}^{{commit}}"])
            if verify.returncode != 0:
                return ChangesetResult(error=f"base_ref not found: {base_ref}")
            resolved_base = base_ref
        else:
            tag = discover_latest_tag(root, tag_prefix=tag_prefix)
            if tag:
                resolved_base = tag
            else:
                missing_base_tag = True

        committed: list[str] = []
        if resolved_base is not None:
            r1 = _run_git(root, ["diff", "--name-only", f"{resolved_base}..HEAD"])
            if r1.returncode != 0:
                return ChangesetResult(
                    base_ref=resolved_base,
                    error=f"git diff {resolved_base}..HEAD failed: {r1.stderr.strip()}",
                )
            committed = sorted({normalize_rel_path(l) for l in r1.stdout.splitlines() if l.strip()})

        r2 = _run_git(root, ["diff", "--cached", "--name-only"])
        if r2.returncode != 0:
            return ChangesetResult(
                base_ref=resolved_base,
                error=f"git diff --cached failed: {r2.stderr.strip()}",
            )
        staged = sorted({normalize_rel_path(l) for l in r2.stdout.splitlines() if l.strip()})

        r3 = _run_git(root, ["diff", "--name-only"])
        if r3.returncode != 0:
            return ChangesetResult(
                base_ref=resolved_base,
                error=f"git diff failed: {r3.stderr.strip()}",
            )
        unstaged = sorted({normalize_rel_path(l) for l in r3.stdout.splitlines() if l.strip()})

        r4 = _run_git(root, ["ls-files", "--others", "--exclude-standard"])
        if r4.returncode != 0:
            return ChangesetResult(
                base_ref=resolved_base,
                error=f"git ls-files --others failed: {r4.stderr.strip()}",
            )
        untracked = sorted({normalize_rel_path(l) for l in r4.stdout.splitlines() if l.strip()})

        union_files = sorted(set(committed) | set(staged) | set(unstaged) | set(untracked))
        return ChangesetResult(
            files=union_files,
            committed=committed,
            staged=staged,
            unstaged=unstaged,
            untracked=untracked,
            base_ref=resolved_base,
            missing_base_tag=missing_base_tag,
            error=None,
        )
    except Exception as exc:
        return ChangesetResult(error=f"git execution error: {exc}")


@dataclass
class ClassificationResult:
    """Domain routing & risk escalation outcome for a changeset."""

    mode: str
    domains: list[str]
    files: list[str]
    escalated: bool
    reason: str
    base_ref: str | None = None
    full_trigger_hits: list[str] = field(default_factory=list)
    unmatched_files: list[str] = field(default_factory=list)
    domain_files: dict[str, list[str]] = field(default_factory=dict)
    sources: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "domains": list(self.domains),
            "files": list(self.files),
            "escalated": self.escalated,
            "reason": self.reason,
            "base_ref": self.base_ref,
            "full_trigger_hits": list(self.full_trigger_hits),
            "unmatched_files": list(self.unmatched_files),
            "domain_files": {k: list(v) for k, v in self.domain_files.items()},
            "sources": {k: list(v) for k, v in self.sources.items()},
        }


def classify_files(
    files: list[str],
    domains: dict[str, list[str]],
    full_triggers: list[str],
    *,
    docs_only_domain: str = "docs_only",
    strict_release: bool = False,
    base_ref: str | None = None,
    missing_base_tag: bool = False,
    git_error: str | None = None,
    sources: dict[str, list[str]] | None = None,
) -> ClassificationResult:
    """Classify normalized changed files with strict docs_only allowlist & Fail-Closed escalation."""
    all_declared = sorted(domains.keys()) or ["full"]
    norm_files = sorted({normalize_rel_path(f) for f in files if normalize_rel_path(f)})
    src_map = sources or {}

    if git_error:
        return ClassificationResult(
            mode="full",
            domains=all_declared,
            files=norm_files,
            escalated=True,
            reason=f"git_error: {git_error}",
            base_ref=base_ref,
            sources=src_map,
        )

    if missing_base_tag:
        return ClassificationResult(
            mode="full",
            domains=all_declared,
            files=norm_files,
            escalated=True,
            reason="missing_base_tag_fail_closed",
            base_ref=base_ref,
            sources=src_map,
        )

    if not norm_files:
        reason = "empty_changeset_strict_release" if strict_release else "empty_changeset_fail_closed"
        return ClassificationResult(
            mode="full",
            domains=all_declared,
            files=[],
            escalated=True,
            reason=reason,
            base_ref=base_ref,
            sources=src_map,
        )

    full_trigger_hits: list[str] = []
    unmatched_files: list[str] = []
    domain_files: dict[str, list[str]] = {d: [] for d in domains}
    file_matched_domains: dict[str, set[str]] = {}

    for f in norm_files:
        if match_any_glob(f, full_triggers):
            full_trigger_hits.append(f)
        matched: set[str] = set()
        for d_name, patterns in domains.items():
            if match_any_glob(f, patterns):
                domain_files[d_name].append(f)
                matched.add(d_name)
        file_matched_domains[f] = matched
        if not matched:
            unmatched_files.append(f)

    # Prune empty domain buckets for readability
    non_empty_domain_files = {k: v for k, v in domain_files.items() if v}

    if full_trigger_hits:
        return ClassificationResult(
            mode="full",
            domains=all_declared,
            files=norm_files,
            escalated=True,
            reason=f"full_triggers_matched: {', '.join(full_trigger_hits[:5])}",
            base_ref=base_ref,
            full_trigger_hits=full_trigger_hits,
            unmatched_files=unmatched_files,
            domain_files=non_empty_domain_files,
            sources=src_map,
        )

    if unmatched_files:
        return ClassificationResult(
            mode="full",
            domains=all_declared,
            files=norm_files,
            escalated=True,
            reason=f"unmatched_files_fail_closed: {', '.join(unmatched_files[:5])}",
            base_ref=base_ref,
            unmatched_files=unmatched_files,
            domain_files=non_empty_domain_files,
            sources=src_map,
        )

    # Strict allowlist downgrade: non-empty AND 100% match docs_only AND 0 match any non-docs domain
    docs_patterns = domains.get(docs_only_domain, [])
    if docs_patterns and all(
        file_matched_domains[f] == {docs_only_domain} for f in norm_files
    ):
        return ClassificationResult(
            mode="docs_only",
            domains=[docs_only_domain],
            files=norm_files,
            escalated=False,
            reason="strict_docs_only_allowlist",
            base_ref=base_ref,
            domain_files=non_empty_domain_files,
            sources=src_map,
        )

    matched_domains = sorted(non_empty_domain_files.keys())
    non_docs_matched = sorted(d for d in matched_domains if d != docs_only_domain)
    all_non_docs_declared = sorted(d for d in domains if d != docs_only_domain)

    if len(all_non_docs_declared) > 1 and set(non_docs_matched) >= set(all_non_docs_declared):
        return ClassificationResult(
            mode="full",
            domains=matched_domains,
            files=norm_files,
            escalated=False,
            reason="all_code_domains_matched",
            base_ref=base_ref,
            domain_files=non_empty_domain_files,
            sources=src_map,
        )

    if len(non_docs_matched) == 1:
        single = non_docs_matched[0]
        return ClassificationResult(
            mode=single,
            domains=matched_domains,
            files=norm_files,
            escalated=False,
            reason=f"single_domain:{single}",
            base_ref=base_ref,
            domain_files=non_empty_domain_files,
            sources=src_map,
        )

    return ClassificationResult(
        mode="scoped",
        domains=matched_domains,
        files=norm_files,
        escalated=False,
        reason=f"multi_domain:{','.join(non_docs_matched)}",
        base_ref=base_ref,
        domain_files=non_empty_domain_files,
        sources=src_map,
    )


def classify_repo(
    repo_root: str | Path,
    manifest: dict[str, Any] | None = None,
    *,
    base_ref: str | None = None,
    strict_release: bool = False,
) -> ClassificationResult:
    """Inspect a git repo's 4-source changeset and classify it against gate_manifest.json."""
    root = Path(repo_root).resolve()
    cfg = manifest if manifest is not None else load_manifest(root)
    proj = cfg.get("project", {})
    tag_prefix = proj.get("tag_prefix", "v")
    docs_domain = cfg.get("release", {}).get("docs_only_deploy_allowlist_domain", "docs_only")

    resolved_base = base_ref
    if resolved_base is None and not strict_release:
        version_file = str(proj.get("version_file") or "")
        version_field = str(proj.get("version_field") or "version")
        if version_file:
            latest_tag = discover_latest_tag(root, tag_prefix=tag_prefix)
            ver_commit = find_version_commit(
                root, version_file, version_field=version_field
            )
            if (
                latest_tag
                and ver_commit
                and _is_commit_strictly_newer(root, latest_tag, ver_commit)
            ):
                resolved_base = ver_commit

    cs = collect_changeset(root, base_ref=resolved_base, tag_prefix=tag_prefix)
    return classify_files(
        cs.files,
        cfg.get("domains", {}),
        cfg.get("full_triggers", []),
        docs_only_domain=docs_domain,
        strict_release=strict_release,
        base_ref=cs.base_ref,
        missing_base_tag=cs.missing_base_tag,
        git_error=cs.error,
        sources={
            "committed": cs.committed,
            "staged": cs.staged,
            "unstaged": cs.unstaged,
            "untracked": cs.untracked,
        },
    )


def select_gates_for_classification(
    gates: list[dict[str, Any]],
    mode: str,
    domains: list[str],
    *,
    include_optional: bool = False,
) -> list[dict[str, Any]]:
    """Select gates from manifest that apply to the classified mode & domains."""
    domain_set = set(domains)
    selected: list[dict[str, Any]] = []
    for g in gates:
        if g.get("optional", False) and not include_optional:
            continue
        g_domains = set(g.get("domains", ["*"]))
        if mode == "full":
            selected.append(g)
        elif mode == "docs_only":
            if "docs_only" in g_domains or "*" in g_domains or "all" in g_domains:
                selected.append(g)
        else:
            if "*" in g_domains or "all" in g_domains or not g_domains.isdisjoint(domain_set):
                selected.append(g)
    return selected


def parse_only_gate_ids(raw_values: list[str] | None) -> list[str]:
    """Parse repeatable/comma-separated --only gate IDs while preserving order."""
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_values or []:
        for part in str(item).split(","):
            gid = part.strip()
            if gid and gid not in seen:
                seen.add(gid)
                out.append(gid)
    return out


def filter_gates_by_selection(
    manifest_gates: list[dict[str, Any]],
    selected: list[dict[str, Any]],
    *,
    only_ids: list[str] | None = None,
    static_only: bool = False,
) -> list[dict[str, Any]]:
    """Apply --only and/or --static-only filters; raise ValueError on unknown IDs."""
    result = list(selected)
    if only_ids:
        by_id = {str(g["id"]): g for g in manifest_gates}
        unknown = [gid for gid in only_ids if gid not in by_id]
        if unknown:
            avail = ", ".join(sorted(by_id))
            raise ValueError(f"Unknown gate id(s): {', '.join(unknown)}. Available: {avail}")
        result = [by_id[gid] for gid in only_ids]
    if static_only:
        result = [g for g in result if str(g.get("tier", "heavy")) == "static"]
        if only_ids and not result:
            raise ValueError("No static-tier gates matched the --only selection.")
    return result
