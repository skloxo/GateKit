"""Declarative CHANGELOG quality, conciseness & plain-language builtin gate (zero external deps)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .manifest import DEFAULT_MANIFEST_NAME, extract_nested_field, normalize_version, read_local_version

_HEADER_RE = re.compile(r"^##\s+\[v?(\d+\.\d+\.\d+)\]\s*-\s*(\d{4}-\d{2}-\d{2})\s*(?:\((.+)\))?\s*$")

PLAIN_LANGUAGE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("markdown_link", re.compile(r"\[[^\]]+\]\([^)]+\)")),
    ("backtick", re.compile(r"`")),
    ("source_filename", re.compile(r"(?<![A-Za-z0-9_])[A-Za-z0-9_.-]+\.(?:py|tsx?|jsx?|json|sql|md|sh|ya?ml|css|html)(?![A-Za-z0-9_])", re.IGNORECASE)),
    ("route_or_cli_flag", re.compile(r"(?:^|[\s(（])(?:/api/|#/|backend/|frontend/|scripts/|src/|--[a-z][a-z0-9-]*)")),
    ("snake_case_id", re.compile(r"(?<![A-Za-z0-9_])[a-z][a-z0-9]*(?:_[a-z0-9]+)+(?![A-Za-z0-9_])")),
    ("upper_const_id", re.compile(r"(?<![A-Za-z0-9_])[A-Z]{2,}(?:_[A-Z0-9]+)+(?![A-Za-z0-9_])")),
    ("camel_case_id", re.compile(r"(?<![A-Za-z0-9_])(?:[a-z]+[A-Z][a-zA-Z0-9]*|[A-Z][a-z]+[A-Z][a-zA-Z0-9]*)(?![A-Za-z0-9_])")),
)


def _parse_semver(ver: str) -> tuple[int, int, int]:
    parts = [int(p) for p in normalize_version(ver).split(".")[:3]]
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


def _strip_bold(text: str) -> str:
    return re.sub(r"\*\*([^*]+)\*\*", r"\1", text).strip()


def _compile_rules(
    *,
    plain_language: bool,
    forbidden_terms: list[str] | None,
    forbid_patterns: list[str | dict[str, Any]] | None,
) -> list[tuple[str, re.Pattern[str]]]:
    rules: list[tuple[str, re.Pattern[str]]] = list(PLAIN_LANGUAGE_RULES) if plain_language else []
    terms = [str(t).strip() for t in (forbidden_terms or []) if str(t).strip()]
    if terms:
        joined = "|".join(re.escape(t) for t in terms)
        rules.append(("forbidden_term", re.compile(rf"(?<![A-Za-z0-9_-])(?:{joined})(?![A-Za-z0-9_-])", re.IGNORECASE)))
    for idx, item in enumerate(forbid_patterns or []):
        if isinstance(item, str) and item.strip():
            rules.append((f"pattern_{idx + 1}", re.compile(item)))
        elif isinstance(item, dict) and item.get("pattern"):
            flags = re.IGNORECASE if item.get("ignore_case") else 0
            rules.append((str(item.get("name") or f"pattern_{idx + 1}"), re.compile(str(item["pattern"]), flags)))
    return rules


def _check_text(text: str, label: str, max_len: int | None, rules: list[tuple[str, re.Pattern[str]]]) -> list[str]:
    errors: list[str] = []
    plain = _strip_bold(text)
    if max_len is not None and len(plain) > max_len:
        errors.append(f"{label}: length {len(plain)}/{max_len} exceeded ({plain[:40]}...)")
    for rname, rx in rules:
        m = rx.search(text)
        if m:
            errors.append(f"{label} [{rname}] matched `{m.group(0)}`: {plain[:50]}")
    return errors


def _collect_sections(lines: list[str]) -> list[dict[str, Any]]:
    sections: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for idx, raw in enumerate(lines, start=1):
        line = raw.strip()
        m = _HEADER_RE.match(line)
        if m:
            if cur is not None:
                sections.append(cur)
            cur = {"version": m.group(1), "date": m.group(2), "title": (m.group(3) or "").strip(), "line": idx, "items": []}
        elif cur is not None and line.startswith("- "):
            cur["items"].append((idx, line[2:].strip()))
    if cur is not None:
        sections.append(cur)
    return sections


def _resolve_current_version(repo_root: Path) -> str | None:
    manifest_file = repo_root / DEFAULT_MANIFEST_NAME
    if manifest_file.is_file():
        try:
            proj = json.loads(manifest_file.read_text(encoding="utf-8")).get("project") or {}
            if isinstance(proj, dict) and proj.get("version_file"):
                sf = str(proj["version_file"])
                sfield = str(proj.get("version_field") or ("project.version" if sf.endswith(".toml") else "version"))
                return normalize_version(read_local_version(repo_root, version_file=sf, version_field=sfield)) or None
        except Exception:
            pass
    return None


def run_changelog_guard_gate(
    repo_root: Path,
    *,
    changelog_path: str = "CHANGELOG.md",
    since_version: str | None = None,
    require_current_version: bool = False,
    require_title: bool = False,
    title_max_len: int | None = None,
    min_items: int = 1,
    max_items: int | None = None,
    item_max_len: int | None = None,
    section_max_len: int | None = None,
    plain_language: bool = False,
    forbidden_terms: list[str] | None = None,
    forbid_patterns: list[str | dict[str, Any]] | None = None,
    extra_text_fields: list[dict[str, Any]] | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Validate CHANGELOG structure, conciseness budgets, and optional plain-language rules."""
    cl_file = repo_root / changelog_path
    if not cl_file.is_file():
        msg = f"changelog_guard: {changelog_path} not found"
        return False, msg, {"checked_versions": 0, "violations_count": 1, "details": [msg]}

    rules = _compile_rules(plain_language=plain_language, forbidden_terms=forbidden_terms, forbid_patterns=forbid_patterns)
    sections = _collect_sections(cl_file.read_text(encoding="utf-8", errors="replace").splitlines())
    min_ver = _parse_semver(since_version) if since_version else None
    violations: list[str] = []
    checked = 0
    seen_versions: set[str] = set()

    for sec in sections:
        ver = sec["version"]
        seen_versions.add(ver)
        if min_ver is not None and _parse_semver(ver) < min_ver:
            continue
        checked += 1
        ln = sec["line"]
        title = sec["title"]
        if require_title and not title:
            violations.append(f"{changelog_path}:{ln} v{ver}: missing section title in parentheses")
        elif title:
            violations.extend(_check_text(title, f"{changelog_path}:{ln} v{ver} title", title_max_len, rules))

        items: list[tuple[int, str]] = sec["items"]
        if len(items) < min_items or (max_items is not None and len(items) > max_items):
            bounds = f"{min_items}~{max_items}" if max_items is not None else f">={min_items}"
            violations.append(f"{changelog_path}:{ln} v{ver}: item count {len(items)} out of range ({bounds})")

        total_len = 0
        for item_ln, item_txt in items:
            total_len += len(_strip_bold(item_txt))
            violations.extend(_check_text(item_txt, f"{changelog_path}:{item_ln} v{ver}", item_max_len, rules))
        if section_max_len is not None and total_len > section_max_len:
            violations.append(f"{changelog_path}:{ln} v{ver}: section length {total_len}/{section_max_len} exceeded")

    if require_current_version:
        cur_ver = _resolve_current_version(repo_root)
        if cur_ver and cur_ver not in seen_versions:
            violations.append(f"{changelog_path}: missing section for current version v{cur_ver}")

    for spec in extra_text_fields or []:
        rel = str(spec.get("path") or "").strip()
        fld = str(spec.get("field") or "").strip()
        if not rel or not fld:
            continue
        fpath = repo_root / rel
        if not fpath.is_file():
            if spec.get("required", False):
                violations.append(f"{rel}: file not found for field '{fld}'")
            continue
        try:
            val = extract_nested_field(json.loads(fpath.read_text(encoding="utf-8")), fld)
        except Exception as exc:
            violations.append(f"{rel}: failed to read '{fld}' ({exc})")
            continue
        txt = str(val or "").strip()
        if not txt:
            if spec.get("required", True):
                violations.append(f"{rel}: missing required field '{fld}'")
        else:
            ml = int(spec["max_len"]) if spec.get("max_len") is not None else title_max_len
            violations.extend(_check_text(txt, f"{rel} {fld}", ml, rules))

    meta = {"checked_versions": checked, "violations_count": len(violations), "details": violations[:20]}
    if violations:
        return False, f"changelog_guard failed ({len(violations)} violation(s); first: {violations[0]})", meta
    return True, f"changelog_guard OK ({checked} version(s) audited, 0 violations)", meta
