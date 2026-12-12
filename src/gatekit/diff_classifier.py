"""Smart 4-source git diff classifier with strict docs_only allowlist and Fail-Closed escalation (C1 & C2)."""

from __future__ import annotations

import functools
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .manifest import load_manifest


@functools.lru_cache(maxsize=1)
def find_git_executable() -> str:
    """Resolve git binary from PATH, with Windows fallback for standard/portable Git installs."""
    override = os.environ.get("GATEKIT_GIT_BIN")
    if override and Path(override).is_file():
        return override
    found = shutil.which("git")
    if found:
        return found
    if os.name == "nt":
        candidates: list[Path] = [
            Path(r"C:\Program Files\Git\cmd\git.exe"),
            Path(r"C:\Program Files (x86)\Git\cmd\git.exe"),
            Path.home() / "AppData" / "Local" / "Programs" / "Git" / "cmd" / "git.exe",
        ]
        wb_versions = Path(r"C:\Program Files\WorkBuddy\versions")
        if wb_versions.is_dir():
            for ver_dir in sorted(wb_versions.iterdir(), reverse=True):
                candidates.append(ver_dir / "resources" / "vendor" / "PortableGit" / "cmd" / "git.exe")
        for cand in candidates:
            if cand.is_file():
                return str(cand)
    return "git"


def normalize_rel_path(path: str) -> str:
    """Normalize Windows/POSIX relative paths to clean forward-slash paths."""
    norm = path.strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


@functools.lru_cache(maxsize=1024)
def _compile_glob(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX glob with true `**` multi-directory support to a regex."""
    pat = normalize_rel_path(pattern)
    i = 0
    n = len(pat)
    out: list[str] = [r"\A"]
    while i < n:
        if pat[i : i + 3] == "**/":
            out.append("(?:.+/)?")
            i += 3
        elif pat[i : i + 2] == "**":
            out.append(".*")
            i += 2
        elif pat[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            out.append("[^/]")
            i += 1
        elif pat[i] == "[":
            j = i + 1
            if j < n and pat[j] in ("!", "^"):
                j += 1
            if j < n and pat[j] == "]":
                j += 1
            while j < n and pat[j] != "]":
                j += 1
            if j >= n:
                out.append(r"\[")
                i += 1
            else:
                stuff = pat[i + 1 : j].replace("\\", "\\\\")
                if stuff.startswith("!"):
                    stuff = "^" + stuff[1:]
                elif stuff.startswith("^"):
                    stuff = "\\" + stuff
                out.append(f"[{stuff}]")
                i = j + 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    out.append(r"\Z")
    return re.compile("".join(out))


def match_glob(path: str, pattern: str) -> bool:
    """Match a relative path against a POSIX glob pattern (normalizing backslashes)."""
    norm_path = normalize_rel_path(path)
    if not norm_path:
        return False
    return _compile_glob(pattern).match(norm_path) is not None


def match_any_glob(path: str, patterns: list[str]) -> bool:
    """Return True if path matches any glob pattern in patterns."""
    norm_path = normalize_rel_path(path)
    return any(_compile_glob(p).match(norm_path) is not None for p in patterns)


def _run_git(repo_root: Path, args: list[str], timeout_s: float = 15.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [find_git_executable(), "-c", "core.quotepath=false", "-c", "safe.directory=*", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
    )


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
    tag_prefix = cfg.get("project", {}).get("tag_prefix", "v")
    docs_domain = cfg.get("release", {}).get("docs_only_deploy_allowlist_domain", "docs_only")

    cs = collect_changeset(root, base_ref=base_ref, tag_prefix=tag_prefix)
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
