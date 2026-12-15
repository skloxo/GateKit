"""Generic Anti-Fake-Data & Anti-Demo static gate (zero external deps)."""

from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Any

DEFAULT_DEMO_PATTERNS: tuple[str, ...] = (
    r"\bDEMO_ONLY\b",
    r"@demo-only",
    r"\bMOCK_DATA_ONLY\b",
    r"//\s*TODO:\s*(?:mock|demo)\s*only",
    r"\bfake_persistence\b",
    r"\bmock-apply\b",
)
RE_MICRO_FONT = re.compile(r"\btext-\[(?:8|9|10|11)px\]")
DEFAULT_SKIP_DIRS = frozenset({"node_modules", ".git", "__pycache__", "dist", "build", ".venv", "venv"})
DEFAULT_EXTS = frozenset({".py", ".ts", ".tsx", ".js", ".jsx"})
DEFAULT_SEED_FILE_HINTS = ("seed", "init_db", "migrate", "ssot")


def _is_test_file(rel_posix: str, name: str) -> bool:
    low = name.lower()
    if low.startswith("test_") or ".test." in low or ".spec." in low:
        return True
    parts = set(rel_posix.lower().split("/"))
    return bool(parts & {"tests", "__tests__", "__mocks__", "test"})


def _scan_seed_only_models(
    root: Path,
    models_dir: Path,
    backend_dir: Path,
    ignore_models: set[str],
) -> list[str]:
    if not models_dir.is_dir() or not backend_dir.is_dir():
        return []
    model_re = re.compile(r"class\s+([A-Za-z0-9_]+)\([^)]*Base[^)]*\)\s*:")
    models: dict[str, str] = {}
    for p in models_dir.rglob("*.py"):
        txt = p.read_text(encoding="utf-8", errors="replace")
        for cls_name in model_re.findall(txt):
            if cls_name not in ignore_models:
                models[cls_name] = p.relative_to(root).as_posix()
    if not models:
        return []

    py_texts: list[tuple[Path, str]] = []
    for p in backend_dir.rglob("*.py"):
        rel = p.relative_to(root).as_posix()
        if _is_test_file(rel, p.name) or models_dir in p.parents:
            continue
        py_texts.append((p, p.read_text(encoding="utf-8", errors="replace")))

    findings: list[str] = []
    for cls_name, model_rel in sorted(models.items()):
        seed_hits: list[str] = []
        prod_hits: list[str] = []
        write_tokens = (f"session.add({cls_name}", f"db.add({cls_name}", f"insert({cls_name}", f"update({cls_name}")
        for p, txt in py_texts:
            if any(tok in txt for tok in write_tokens):
                rel = p.relative_to(root).as_posix()
                if any(h in p.name.lower() for h in DEFAULT_SEED_FILE_HINTS):
                    seed_hits.append(rel)
                else:
                    prod_hits.append(rel)
        if seed_hits and not prod_hits:
            findings.append(f"[seed_only_model] {cls_name} ({model_rel}) -> only written in {', '.join(seed_hits[:3])}")
    return findings


def run_anti_fake_data_gate(
    project_root: Path,
    *,
    scan_dirs: list[str] | None = None,
    extra_patterns: list[str] | None = None,
    exclude: list[str] | None = None,
    check_demo_markers: bool = True,
    check_micro_fonts: bool = False,
    check_seed_only_models: bool = False,
    models_dir: str | None = None,
    backend_dir: str | None = None,
    ignore_models: list[str] | None = None,
) -> Any:
    """Detect forbidden demo/mock markers, optional micro-fonts, and optional seed-only ORM tables."""
    from .audit_gates import AuditGateResult
    from .git_utils import match_any_glob

    t0 = time.perf_counter()
    root = Path(project_root).resolve()
    roots = [root / d for d in scan_dirs if (root / d).exists()] if scan_dirs else [
        root / d for d in ("src", "frontend/src", "backend/app") if (root / d).exists()
    ]
    demo_res = [re.compile(p, re.IGNORECASE) for p in (*DEFAULT_DEMO_PATTERNS, *(extra_patterns or ()))]
    excl = list(exclude or [])
    findings: list[str] = []
    scanned = 0

    for base in roots:
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in DEFAULT_SKIP_DIRS]
            for fname in filenames:
                fpath = Path(dirpath) / fname
                if fpath.suffix.lower() not in DEFAULT_EXTS:
                    continue
                rel = fpath.relative_to(root).as_posix()
                if _is_test_file(rel, fname) or (excl and match_any_glob(rel, excl)):
                    continue
                scanned += 1
                try:
                    lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines()
                except OSError:
                    continue
                for idx, line in enumerate(lines, start=1):
                    if check_demo_markers:
                        for rx in demo_res:
                            m = rx.search(line)
                            if m:
                                findings.append(f"[demo_marker] {rel}:{idx} -> {m.group(0)}")
                                break
                    if check_micro_fonts:
                        mf = RE_MICRO_FONT.search(line)
                        if mf:
                            findings.append(f"[micro_font] {rel}:{idx} -> {mf.group(0)} (<12px)")

    if check_seed_only_models:
        m_dir = root / (models_dir or "backend/app/models")
        b_dir = root / (backend_dir or "backend/app")
        findings.extend(_scan_seed_only_models(root, m_dir, b_dir, set(ignore_models or ())))

    dt = round(time.perf_counter() - t0, 3)
    ok = len(findings) == 0
    return AuditGateResult(
        gate="anti_fake_data",
        passed=ok,
        errors=len(findings),
        duration_s=dt,
        summary=f"clean (scanned={scanned})" if ok else f"violations={len(findings)}",
        details=findings[:20],
    )
