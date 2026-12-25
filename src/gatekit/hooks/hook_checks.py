"""Stdlib-only single-file checks used by ast_guard_hook (runs under `python -E -s -S`)."""
from __future__ import annotations

import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

MAX_FINDINGS = 3
DEFAULT_BLOAT_EXCLUDED = frozenset({
    "init_db.py", "database.py", "types.ts", "openapi.d.ts",
    "index.ts", "package-lock.json", "vite-env.d.ts", "conftest.py",
})
DEFAULT_BLOAT_SKIP_PARTS = frozenset({"i18n", "__pycache__", "node_modules", "dist"})

_CL_HEADER_RE = re.compile(r"^##\s+\[v?(\d+\.\d+\.\d+)\]\s*-\s*(\d{4}-\d{2}-\d{2})\s*(?:\((.+)\))?\s*$")
_PLAIN_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("markdown_link", re.compile(r"\[[^\]]+\]\([^)]+\)")),
    ("backtick", re.compile(r"`")),
    ("source_filename", re.compile(r"(?<![A-Za-z0-9_])[A-Za-z0-9_.-]+\.(?:py|tsx?|jsx?|json|sql|md|sh|ya?ml|css|html)(?![A-Za-z0-9_])", re.IGNORECASE)),
    ("route_or_cli_flag", re.compile(r"(?:^|[\s(（])(?:/api/|#/|backend/|frontend/|scripts/|src/|--[a-z][a-z0-9-]*)")),
    ("snake_case_id", re.compile(r"(?<![A-Za-z0-9_])[a-z][a-z0-9]*(?:_[a-z0-9]+)+(?![A-Za-z0-9_])")),
    ("upper_const_id", re.compile(r"(?<![A-Za-z0-9_])[A-Z]{2,}(?:_[A-Z0-9]+)+(?![A-Za-z0-9_])")),
    ("camel_case_id", re.compile(r"(?<![A-Za-z0-9_])(?:[a-z]+[A-Z][a-zA-Z0-9]*|[A-Z][a-z]+[A-Z][a-zA-Z0-9]*)(?![A-Za-z0-9_])")),
)


def read_json_safe(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def find_manifest_gate_config(manifest_data: dict[str, Any], builtin_name: str) -> dict[str, Any] | None:
    for gate in manifest_data.get("gates") or []:
        if isinstance(gate, dict) and gate.get("builtin") == builtin_name:
            cfg = gate.get("config")
            return cfg if isinstance(cfg, dict) else {}
    return None


def rel_under_any(rel: str, prefixes: list[str]) -> bool:
    if not prefixes:
        return True
    for raw in prefixes:
        p = str(raw).replace("\\", "/").strip("/")
        if p in {"", "."} or rel == p or rel.startswith(p + "/"):
            return True
    return False


def match_glob(rel: str, pattern: str) -> bool:
    pat = str(pattern).replace("\\", "/").lstrip("./")
    if pat in {"**/*", "*"}:
        return True
    if fnmatch.fnmatch(rel, pat):
        return True
    if "/**/" in pat and fnmatch.fnmatch(rel, pat.replace("/**/", "/")):
        return True
    if pat.startswith("**/") and fnmatch.fnmatch(rel, pat[3:]):
        return True
    return False


def check_code_bloat_file(target: Path, manifest_path: Path, manifest_data: dict[str, Any]) -> list[str]:
    """Check single edited file against manifest `code_bloat` hard_cap + optional ratchet (~0.5ms)."""
    if target.suffix.lower() not in {".py", ".ts", ".tsx"}:
        return []
    cfg = find_manifest_gate_config(manifest_data, "code_bloat")
    if cfg is None:
        return []
    try:
        rel = target.relative_to(manifest_path.parent).as_posix()
    except ValueError:
        return []
    scan_dirs = [str(d) for d in (cfg.get("scan_dirs") or [])]
    if not rel_under_any(rel, scan_dirs):
        return []
    excl = set(cfg.get("excluded_names") or DEFAULT_BLOAT_EXCLUDED)
    skip_parts = set(cfg.get("skip_parts") or DEFAULT_BLOAT_SKIP_PARTS)
    if target.name in excl or any(part in skip_parts for part in target.parts):
        return []
    hard_cap = int(cfg.get("hard_cap", 300))
    try:
        cnt = sum(1 for ln in target.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip())
    except OSError:
        return []
    if cnt <= hard_cap:
        return []
    ratchet = cfg.get("ratchet")
    allowed: int | None = None
    if isinstance(ratchet, dict) and rel in ratchet:
        allowed = int(ratchet[rel])
    elif isinstance(ratchet, str) and ratchet.strip():
        rpath = Path(ratchet)
        if not rpath.is_absolute():
            rpath = manifest_path.parent / rpath
        rmap = read_json_safe(rpath)
        if rel in rmap:
            try:
                allowed = int(rmap[rel])
            except (TypeError, ValueError):
                allowed = None
    if allowed is None:
        return [f"[code_bloat] {target.name}:{cnt} -> {cnt} lines exceeds hard_cap {hard_cap}"]
    if cnt > allowed:
        return [f"[code_bloat] {target.name}:{cnt} -> {cnt} lines exceeds ratchet {allowed}"]
    return []


def check_shared_registry(target: Path, manifest_path: Path | None, manifest_data: dict[str, Any]) -> list[str]:
    """Check a single edited file against gate_manifest.json shared_registry (stdlib-only)."""
    if manifest_path is None:
        return []
    registry = manifest_data.get("shared_registry") or []
    if not isinstance(registry, list) or not registry:
        return []
    try:
        rel = target.relative_to(manifest_path.parent).as_posix()
        lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return []

    hits: list[str] = []
    for entry in registry:
        if not isinstance(entry, dict):
            continue
        comp = str(entry.get("component") or "").strip().replace("\\", "/").lstrip("./")
        patterns = entry.get("forbid_patterns") or []
        if not comp or rel == comp or not isinstance(patterns, list):
            continue
        excludes = [str(e) for e in (entry.get("exclude") or [])]
        if any(match_glob(rel, ex) for ex in excludes):
            continue
        paths = entry.get("paths") or ["**/*"]
        if not any(match_glob(rel, str(p)) for p in paths):
            continue
        rid = str(entry.get("id") or Path(comp).stem)
        msg = str(entry.get("message") or f"Reuse {comp}")
        skip_comments = bool(entry.get("skip_comments", False))
        rx_flags = re.IGNORECASE if entry.get("ignore_case") else 0
        for ln_no, ln in enumerate(lines, 1):
            if skip_comments and ln.strip().startswith(("#", "//", "/*", "*", "{/*")):
                continue
            if any(re.search(str(p), ln, rx_flags) for p in patterns):
                hits.append(f"[{rid}] {target.name}:{ln_no} -> reuse {comp} ({msg})")
                break
        if len(hits) >= MAX_FINDINGS:
            break
    return hits


def find_ruff() -> Path | None:
    env_bin = os.environ.get("RUFF_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)
    exe = "ruff.exe" if sys.platform == "win32" else "ruff"
    candidates = [
        Path.home() / ".local" / "bin" / exe,
        Path(sys.executable).parent / "Scripts" / exe,
        Path(sys.executable).parent / exe,
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    found = shutil.which(exe) or shutil.which("ruff")
    return Path(found) if found else None


def _parse_ruff_ignores_fallback(text: str, *, is_pyproject: bool) -> list[str]:
    """Zero-dep fallback parser for Python 3.10 (no stdlib tomllib)."""
    codes: list[str] = []
    in_section = not is_pyproject
    active_key = False
    buf = ""
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip()
            in_section = (sec in {"tool.ruff", "tool.ruff.lint"}) if is_pyproject else (sec in {"", "lint"})
            active_key = False
            buf = ""
            continue
        if not in_section:
            continue
        if not active_key:
            m = re.match(r"^(?:ignore|extend-ignore)\s*=\s*(.*)$", line)
            if m:
                buf = m.group(1)
                active_key = "]" not in buf
        else:
            buf += " " + line
            active_key = "]" not in line
        if not active_key and buf:
            for item in re.findall(r'["\']([^"\']+)["\']', buf):
                s = item.strip()
                if s and s not in codes:
                    codes.append(s)
            buf = ""
    return codes


def project_ruff_ignores(cwd: Path, config_file: str | None = None) -> list[str]:
    try:
        import tomllib
    except ImportError:
        tomllib = None  # type: ignore[assignment]
    files = [cwd / config_file] if config_file else [cwd / ".ruff.toml", cwd / "ruff.toml", cwd / "pyproject.toml"]
    for path in files:
        if not path.is_file():
            continue
        raw_text = path.read_text(encoding="utf-8", errors="replace")
        if tomllib is None:
            vals = _parse_ruff_ignores_fallback(raw_text, is_pyproject=(path.name == "pyproject.toml"))
            if vals:
                return vals
            continue
        try:
            doc = tomllib.loads(raw_text)
        except Exception:
            continue
        sec = (doc.get("tool") or {}).get("ruff") if path.name == "pyproject.toml" else doc
        if not isinstance(sec, dict):
            continue
        lint = sec.get("lint") if isinstance(sec.get("lint"), dict) else {}
        vals = [
            str(x).strip()
            for t in (lint, sec)
            for k in ("ignore", "extend-ignore")
            if isinstance(t.get(k), list)
            for x in t[k]
            if str(x).strip()
        ]
        return list(dict.fromkeys(vals))
    return []


def check_ruff_file(
    target: Path,
    cwd: Path,
    manifest_data: dict[str, Any] | None = None,
    *,
    ruff_finder: Callable[[], Path | None] = find_ruff,
    run_fn: Callable[..., Any] = subprocess.run,
) -> list[str]:
    """Run single-file ruff check (manifest-aware select/ignore/targets) with strict timeout (fail-open)."""
    if target.suffix.lower() != ".py":
        return []
    ruff = ruff_finder()
    if ruff is None:
        return []
    cfg = find_manifest_gate_config(manifest_data or {}, "ruff") or {}
    targets = [str(t) for t in (cfg.get("targets") or [])]
    rel = target.relative_to(cwd).as_posix() if cwd in target.parents else target.name
    if targets and not rel_under_any(rel, targets):
        return []
    select = [str(s) for s in cfg["select"]] if isinstance(cfg.get("select"), list) and cfg["select"] else ["E9", "F63", "F7", "F82"]
    ignore = [str(i) for i in cfg["ignore"]] if isinstance(cfg.get("ignore"), list) and cfg["ignore"] else []
    config_file = str(cfg["config_file"]) if cfg.get("config_file") else None
    max_cx = cfg.get("max_complexity")
    merged_ignore = list(dict.fromkeys(project_ruff_ignores(cwd, config_file=config_file) + ignore))
    if max_cx is not None and int(max_cx) > 0 and not any(s.upper() in {"C90", "C901"} for s in select):
        select.append("C901")
    cmd = [str(ruff), "check", "--select", ",".join(select)]
    if merged_ignore:
        cmd.extend(["--ignore", ",".join(merged_ignore)])
    if max_cx is not None and int(max_cx) > 0:
        cmd.extend(["--config", f"lint.mccabe.max-complexity={int(max_cx)}"])
    cmd.extend(["--output-format", "json", "--no-fix", str(target)])
    try:
        res = run_fn(cmd, cwd=str(cwd), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1.5)
        raw = res.stdout.strip()
        items = json.loads(raw) if raw.startswith("[") else []
    except Exception:
        return []
    hits: list[str] = []
    for it in items:
        if not isinstance(it, dict):
            continue
        code = it.get("code")
        loc = it.get("location")
        if not code or not isinstance(loc, dict):
            continue
        ln = int(loc.get("row", 0) or 0)
        msg = str(it.get("message") or "").strip().splitlines()[0] if it.get("message") else ""
        hits.append(f"[ruff:{code}] {target.name}:{ln} -> {msg}")
        if len(hits) >= MAX_FINDINGS:
            break
    return hits


def _strip_bold(text: str) -> str:
    return re.sub(r"\*\*([^*]+)\*\*", r"\1", text).strip()


def _extract_dotted(data: dict[str, Any], field_path: str) -> Any:
    cur: Any = data
    for part in field_path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _compile_cl_rules(cfg: dict[str, Any]) -> list[tuple[str, re.Pattern[str]]]:
    rules: list[tuple[str, re.Pattern[str]]] = list(_PLAIN_RULES) if cfg.get("plain_language") else []
    terms = [str(t).strip() for t in (cfg.get("forbidden_terms") or []) if str(t).strip()]
    if terms:
        joined = "|".join(re.escape(t) for t in terms)
        rules.append(("forbidden_term", re.compile(rf"(?<![A-Za-z0-9_-])(?:{joined})(?![A-Za-z0-9_-])", re.IGNORECASE)))
    for idx, item in enumerate(cfg.get("forbid_patterns") or []):
        if isinstance(item, str) and item.strip():
            rules.append((f"pattern_{idx + 1}", re.compile(item)))
        elif isinstance(item, dict) and item.get("pattern"):
            flags = re.IGNORECASE if item.get("ignore_case") else 0
            rules.append((str(item.get("name") or f"pattern_{idx + 1}"), re.compile(str(item["pattern"]), flags)))
    return rules


def _check_cl_text(text: str, label: str, max_len: int | None, rules: list[tuple[str, re.Pattern[str]]]) -> list[str]:
    errs: list[str] = []
    plain = _strip_bold(text)
    if max_len is not None and len(plain) > max_len:
        errs.append(f"[changelog_guard] {label} -> length {len(plain)}/{max_len} exceeded")
    for rname, rx in rules:
        m = rx.search(text)
        if m:
            errs.append(f"[changelog_guard:{rname}] {label} -> matched `{m.group(0)}`")
    return errs


def check_changelog_file(target: Path, manifest_path: Path, manifest_data: dict[str, Any]) -> tuple[bool, list[str]]:
    """Shift-left check for edited CHANGELOG.md (top section) or extra_text_fields JSON (e.g. version.json)."""
    cfg = find_manifest_gate_config(manifest_data, "changelog_guard")
    if cfg is None:
        return False, []
    try:
        rel = target.relative_to(manifest_path.parent).as_posix()
    except ValueError:
        return False, []
    cl_rel = str(cfg.get("changelog_path") or "CHANGELOG.md").replace("\\", "/").lstrip("./")
    extra_fields = [s for s in (cfg.get("extra_text_fields") or []) if isinstance(s, dict)]
    matched_extras = [s for s in extra_fields if str(s.get("path") or "").replace("\\", "/").lstrip("./") == rel]
    if rel != cl_rel and not matched_extras:
        return False, []

    rules = _compile_cl_rules(cfg)
    title_max = int(cfg["title_max_len"]) if cfg.get("title_max_len") is not None else None
    item_max = int(cfg["item_max_len"]) if cfg.get("item_max_len") is not None else None
    sec_max = int(cfg["section_max_len"]) if cfg.get("section_max_len") is not None else None
    min_items = int(cfg.get("min_items", 1))
    max_items = int(cfg["max_items"]) if cfg.get("max_items") is not None else None
    hits: list[str] = []

    if rel == cl_rel:
        try:
            lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return True, []
        top_sec: dict[str, Any] | None = None
        for idx, raw in enumerate(lines, 1):
            ln = raw.strip()
            m = _CL_HEADER_RE.match(ln)
            if m:
                if top_sec is not None:
                    break
                top_sec = {"version": m.group(1), "title": (m.group(3) or "").strip(), "line": idx, "items": []}
            elif top_sec is not None and ln.startswith("- "):
                top_sec["items"].append((idx, ln[2:].strip()))
        if top_sec is not None:
            ver, title, hdr_ln = top_sec["version"], top_sec["title"], top_sec["line"]
            if cfg.get("require_title") and not title:
                hits.append(f"[changelog_guard] {target.name}:{hdr_ln} -> v{ver} missing title in parens")
            elif title:
                hits.extend(_check_cl_text(title, f"{target.name}:{hdr_ln}", title_max, rules))
            items: list[tuple[int, str]] = top_sec["items"]
            if len(items) < min_items or (max_items is not None and len(items) > max_items):
                hits.append(f"[changelog_guard] {target.name}:{hdr_ln} -> v{ver} item count {len(items)} out of range")
            total_len = 0
            for item_ln, item_txt in items:
                total_len += len(_strip_bold(item_txt))
                hits.extend(_check_cl_text(item_txt, f"{target.name}:{item_ln}", item_max, rules))
            if sec_max is not None and total_len > sec_max:
                hits.append(f"[changelog_guard] {target.name}:{hdr_ln} -> v{ver} section {total_len}/{sec_max} exceeded")

    for spec in matched_extras:
        fld = str(spec.get("field") or "").strip()
        if not fld:
            continue
        data = read_json_safe(target)
        val = str(_extract_dotted(data, fld) or "").strip()
        if val:
            ml = int(spec["max_len"]) if spec.get("max_len") is not None else title_max
            hits.extend(_check_cl_text(val, f"{target.name}:{fld}", ml, rules))

    return True, hits[:MAX_FINDINGS]
