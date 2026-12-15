"""Zero-dependency orphan script and orphan SQLite table static guards."""

from __future__ import annotations

import ast
import fnmatch
import os
import re
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any

from .audit_gates import AuditGateResult
from .git_utils import normalize_rel_path
from .ratchet_utils import evaluate_rule_ratchets, load_ratchet_limits

DEFAULT_SCRIPT_DIRS = ("scripts", "backend/scripts")
DEFAULT_SCRIPT_EXTS = (".py", ".ps1", ".sh", ".bat", ".cmd", ".js", ".ts", ".mjs")
DEFAULT_ONE_OFF_PATTERNS = ("migrate_v*", "backfill_*", "one_off_*")
DEFAULT_TABLE_ALLOWLIST = frozenset({"alembic_version"})
SKIP_DIRS = frozenset({
    ".git", "node_modules", "dist", "build", "__pycache__", ".venv", "venv",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", "archive", "htmlcov", ".tox",
})
TEXT_EXTS = frozenset({
    ".py", ".ps1", ".sh", ".bat", ".cmd", ".js", ".ts", ".tsx", ".jsx", ".mjs",
    ".json", ".yml", ".yaml", ".toml", ".md", ".txt", ".ini", ".cfg", ".sql",
    ".dockerfile", ".mk", ".env",
})
TEXT_NAMES = frozenset({"Dockerfile", "Makefile", "Justfile", "Procfile", "Jenkinsfile"})
_FILE_TOK_RE = re.compile(r"[A-Za-z0-9_.-]+")
_IDENT_TOK_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _matches_any(rel: str, name: str, patterns: list[str]) -> bool:
    for pat in patterns:
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(name, pat):
            return True
    return False


def _extract_py_imported_stems(text: str) -> set[str]:
    stems: set[str] = set()
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return stems
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                stems.update(p for p in alias.name.split(".") if p)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                stems.update(p for p in node.module.split(".") if p)
            for alias in node.names:
                if alias.name and alias.name != "*":
                    stems.add(alias.name)
    return stems


def _file_age_days(root: Path, path: Path, rel: str, now_ts: float) -> float:
    try:
        res = subprocess.run(
            ["git", "log", "-1", "--format=%ct", "--", rel],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=5,
        )
        raw = (res.stdout or "").strip()
        if res.returncode == 0 and raw.isdigit():
            return max(0.0, (now_ts - float(int(raw))) / 86400.0)
    except Exception:
        pass
    try:
        return max(0.0, (now_ts - path.stat().st_mtime) / 86400.0)
    except OSError:
        return 0.0


def _iter_repo_text_files(root: Path) -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        if rel_dir.startswith(".agents/gatekit/telemetry"):
            dirnames[:] = []
            continue
        for fname in filenames:
            p = Path(dirpath) / fname
            if p.suffix.lower() in TEXT_EXTS or fname in TEXT_NAMES:
                try:
                    if p.stat().st_size <= 1_048_576:
                        found.append(p)
                except OSError:
                    continue
    return found


def run_orphan_script_gate(
    project_root: Path,
    *,
    scan_dirs: list[str] | None = None,
    extensions: list[str] | None = None,
    allowlist: list[str] | None = None,
    one_off_patterns: list[str] | None = None,
    one_off_max_age_days: int = 14,
    max_count: int | None = None,
    ratchet: dict[str, Any] | str | Path | None = None,
) -> AuditGateResult:
    """Detect zero-reference orphan scripts, cross-dir duplicates, and stale one-off migrations."""
    t0 = time.perf_counter()
    root = Path(project_root).resolve()
    dirs = [root / d for d in (scan_dirs or DEFAULT_SCRIPT_DIRS) if (root / d).is_dir()]
    if not dirs:
        return AuditGateResult(
            gate="orphan_script_guard",
            passed=True,
            skipped=True,
            skip_reason="no script scan_dirs found",
            duration_s=round(time.perf_counter() - t0, 3),
        )

    exts = {e.lower() if e.startswith(".") else f".{e.lower()}" for e in (extensions or DEFAULT_SCRIPT_EXTS)}
    allow = [str(a) for a in (allowlist or [])]
    one_offs = [str(p) for p in (one_off_patterns if one_off_patterns is not None else DEFAULT_ONE_OFF_PATTERNS)]

    scripts: list[tuple[Path, str]] = []
    seen_paths: set[Path] = set()
    for base in dirs:
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fname in sorted(filenames):
                if fname in {"__init__.py", "conftest.py"}:
                    continue
                p = (Path(dirpath) / fname).resolve()
                if p in seen_paths or p.suffix.lower() not in exts:
                    continue
                rel = normalize_rel_path(str(p.relative_to(root)))
                if allow and _matches_any(rel, fname, allow):
                    continue
                seen_paths.add(p)
                scripts.append((p, rel))

    if not scripts:
        return AuditGateResult(
            gate="orphan_script_guard",
            passed=True,
            duration_s=round(time.perf_counter() - t0, 3),
            summary="clean (0 scripts)",
        )

    counts: dict[str, int] = {}
    samples: dict[str, list[str]] = {}

    def _record(rule_id: str, msg: str) -> None:
        counts[rule_id] = counts.get(rule_id, 0) + 1
        bucket = samples.setdefault(rule_id, [])
        if len(bucket) < 15:
            bucket.append(msg)

    by_name: dict[str, list[str]] = {}
    for p, rel in scripts:
        by_name.setdefault(p.name.lower(), []).append(rel)
    for name_key, rels in sorted(by_name.items()):
        if len(rels) > 1:
            _record("duplicate_script", f"[duplicate_script] {name_key} -> {', '.join(sorted(rels))}")

    unreferenced: dict[Path, str] = {p: rel for p, rel in scripts}
    for text_file in _iter_repo_text_files(root):
        if not unreferenced:
            break
        resolved_tf = text_file.resolve()
        try:
            content = resolved_tf.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        file_tokens = set(_FILE_TOK_RE.findall(content))
        ident_tokens = set(_IDENT_TOK_RE.findall(content))
        py_stems = _extract_py_imported_stems(content) if resolved_tf.suffix.lower() == ".py" else set()
        matched_now: list[Path] = []
        for sp in unreferenced:
            if sp == resolved_tf:
                continue
            if sp.name in file_tokens:
                matched_now.append(sp)
            elif sp.suffix.lower() == ".py" and (sp.stem in py_stems or sp.stem in ident_tokens):
                matched_now.append(sp)
        for sp in matched_now:
            del unreferenced[sp]

    for _sp, rel in sorted(unreferenced.items(), key=lambda x: x[1]):
        _record("orphan_script", f"[orphan_script] {rel} (0 references)")

    if one_off_max_age_days > 0 and one_offs:
        now_ts = time.time()
        for sp, rel in sorted(scripts, key=lambda x: x[1]):
            if _matches_any(rel, sp.name, one_offs):
                age_d = _file_age_days(root, sp, rel, now_ts)
                if age_d > float(one_off_max_age_days):
                    _record(
                        "stale_one_off",
                        f"[stale_one_off] {rel} (age={int(age_d)}d > {one_off_max_age_days}d)",
                    )

    dt = round(time.perf_counter() - t0, 3)
    limits, err = load_ratchet_limits(root, ratchet)
    if err:
        return AuditGateResult(gate="orphan_script_guard", passed=False, errors=1, duration_s=dt, summary=err, details=[err])

    total = sum(counts.values())
    all_details = [m for rid in sorted(samples) for m in samples[rid]][:15]
    if limits:
        passed, breaches, details, tighten = evaluate_rule_ratchets(counts, samples, limits=limits)
        hint = f"; tighten: {', '.join(tighten[:3])}" if tighten else ""
        summary = f"ratchet_breaches={breaches} (total={total})" if not passed else f"ratchet_ok (total={total}{hint})"
        return AuditGateResult(gate="orphan_script_guard", passed=passed, errors=breaches, duration_s=dt, summary=summary, details=details)

    if max_count is not None:
        cap = int(max_count)
        if total > cap:
            details = [f"[ratchet] orphan_script_guard: {total} > max_count={cap} (+{total - cap})", *all_details[:14]]
            return AuditGateResult(
                gate="orphan_script_guard", passed=False, errors=total - cap, duration_s=dt,
                summary=f"ratchet_breaches={total - cap} (total={total})", details=details,
            )
        hint = f"; tighten: {total}<{cap}" if total < cap else ""
        return AuditGateResult(gate="orphan_script_guard", passed=True, duration_s=dt, summary=f"ratchet_ok ({total}/{cap}{hint})")

    return AuditGateResult(
        gate="orphan_script_guard",
        passed=total == 0,
        errors=total,
        duration_s=dt,
        summary=f"clean ({len(scripts)} scripts)" if total == 0 else f"findings={total}",
        details=all_details,
    )


def run_orphan_table_gate(
    project_root: Path,
    *,
    db_path: str,
    code_dirs: list[str] | None = None,
    allowlist: list[str] | None = None,
    strict: bool = False,
) -> AuditGateResult:
    """Detect empty SQLite tables (0 rows) that also have 0 references in backend code."""
    t0 = time.perf_counter()
    root = Path(project_root).resolve()
    db_file = Path(db_path)
    if not db_file.is_absolute():
        db_file = root / db_file
    if not db_file.is_file():
        return AuditGateResult(
            gate="orphan_table_guard",
            passed=not strict,
            errors=1 if strict else 0,
            skipped=not strict,
            skip_reason="" if strict else f"db_path not found: {db_path}",
            summary=f"missing db_path: {db_path}" if strict else "",
            duration_s=round(time.perf_counter() - t0, 3),
        )

    allowed = set(DEFAULT_TABLE_ALLOWLIST) | {str(a) for a in (allowlist or [])}
    empty_tables: list[str] = []
    conn: sqlite3.Connection | None = None
    try:
        try:
            conn = sqlite3.connect(f"file:{db_file.resolve().as_posix()}?mode=ro", uri=True)
        except sqlite3.Error:
            conn = sqlite3.connect(str(db_file))
        cur = conn.cursor()
        rows = cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()
        for (tname,) in rows:
            if tname in allowed:
                continue
            escaped = tname.replace('"', '""')
            if cur.execute(f'SELECT 1 FROM "{escaped}" LIMIT 1').fetchone() is None:
                empty_tables.append(str(tname))
    except sqlite3.Error as exc:
        dt = round(time.perf_counter() - t0, 3)
        return AuditGateResult(
            gate="orphan_table_guard", passed=False, errors=1, duration_s=dt,
            summary=f"sqlite error: {exc}", details=[str(exc)],
        )
    finally:
        if conn is not None:
            conn.close()

    if not empty_tables:
        return AuditGateResult(
            gate="orphan_table_guard", passed=True,
            duration_s=round(time.perf_counter() - t0, 3), summary="clean (0 empty tables)",
        )

    scan_bases = [root / d for d in (code_dirs or ("backend/app", "src", "app")) if (root / d).is_dir()]
    if not scan_bases:
        scan_bases = [root]

    unreferenced = set(empty_tables)
    for base in scan_bases:
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fname in filenames:
                if not unreferenced:
                    break
                p = Path(dirpath) / fname
                if p.suffix.lower() not in {".py", ".sql", ".ts", ".tsx", ".js"}:
                    continue
                try:
                    tokens = set(_IDENT_TOK_RE.findall(p.read_text(encoding="utf-8", errors="replace")))
                except OSError:
                    continue
                unreferenced -= tokens

    dt = round(time.perf_counter() - t0, 3)
    orphans = sorted(unreferenced)
    details = [f"[orphan_table] {t} (0 rows, 0 code refs)" for t in orphans[:15]]
    return AuditGateResult(
        gate="orphan_table_guard",
        passed=len(orphans) == 0,
        errors=len(orphans),
        duration_s=dt,
        summary="clean" if not orphans else f"orphan_tables={len(orphans)}",
        details=details,
    )
