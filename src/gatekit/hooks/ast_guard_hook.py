"""Fail-Open Antigravity PostToolUse + PreInvocation hook for instant single-file ast-grep checks.

Runs under `python -X utf8 -E -s -S` (stdlib-only, ~40ms cold start):
- Uses `sys.stdin.readline()` (never `read()`) to avoid pipe deadlock.
- Writes UTF-8 bytes directly to `sys.stdout.buffer`, silences stderr, always exits 0.
- Stores ephemeral alerts in `$TEMP/gatekit_hooks/` via atomic PID-temp + `os.replace()`.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

EDIT_TOOLS = frozenset({
    "edit_file",
    "write_file",
    "replace_file_content",
    "multi_replace_file_content",
    "write_to_file",
})
CODE_SUFFIXES = frozenset({".py", ".ts", ".tsx", ".js", ".jsx", ".css"})
PATH_KEYS = ("Path", "TargetFile", "AbsolutePath", "path", "file_path", "target_file")
MAX_FINDINGS = 3
MAX_MSG_CHARS = 480
DEFAULT_BLOAT_EXCLUDED = frozenset({
    "init_db.py", "database.py", "types.ts", "openapi.d.ts",
    "index.ts", "package-lock.json", "vite-env.d.ts", "conftest.py",
})
DEFAULT_BLOAT_SKIP_PARTS = frozenset({"i18n", "__pycache__", "node_modules", "dist"})


def _find_manifest_gate_config(manifest_data: dict[str, Any], builtin_name: str) -> dict[str, Any] | None:
    for gate in manifest_data.get("gates") or []:
        if isinstance(gate, dict) and gate.get("builtin") == builtin_name:
            cfg = gate.get("config")
            return cfg if isinstance(cfg, dict) else {}
    return None


def _rel_under_any(rel: str, prefixes: list[str]) -> bool:
    if not prefixes:
        return True
    for raw in prefixes:
        p = str(raw).replace("\\", "/").strip("/")
        if p in {"", "."} or rel == p or rel.startswith(p + "/"):
            return True
    return False


def _check_code_bloat_file(target: Path, manifest_path: Path, manifest_data: dict[str, Any]) -> list[str]:
    """Check single edited file against manifest `code_bloat` hard_cap + optional ratchet (~0.5ms)."""
    if target.suffix.lower() not in {".py", ".ts", ".tsx"}:
        return []
    cfg = _find_manifest_gate_config(manifest_data, "code_bloat")
    if cfg is None:
        return []
    try:
        rel = target.relative_to(manifest_path.parent).as_posix()
    except ValueError:
        return []
    scan_dirs = [str(d) for d in (cfg.get("scan_dirs") or [])]
    if not _rel_under_any(rel, scan_dirs):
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
        rmap = _read_json_safe(rpath)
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


def _emit(payload: dict[str, Any]) -> None:
    raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8", errors="replace")
    sys.stdout.buffer.write(raw)
    sys.stdout.buffer.flush()


def _session_state_path(payload: dict[str, Any]) -> Path:
    anchor = (
        str(payload.get("artifactDirectoryPath") or "")
        or str(payload.get("transcriptPath") or "")
        or str(payload.get("conversationId") or "")
        or "default"
    )
    digest = hashlib.sha256(anchor.encode("utf-8", errors="replace")).hexdigest()[:16]
    state_dir = Path(tempfile.gettempdir()) / "gatekit_hooks"
    state_dir.mkdir(parents=True, exist_ok=True)
    return state_dir / f"ast_{digest}.json"


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    tmp = path.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def _read_json_safe(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _extract_edited_path(payload: dict[str, Any]) -> Path | None:
    tc = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    raw_name = str(tc.get("name") or payload.get("tool_name") or payload.get("toolName") or "").strip().lower()
    tool_name = raw_name.rsplit(":", 1)[-1]
    if tool_name not in EDIT_TOOLS:
        return None
    args = tc.get("arguments") or tc.get("args") or tc.get("input") or payload.get("tool_input") or {}
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except Exception:
            return None
    if not isinstance(args, dict):
        return None
    for key in PATH_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return Path(val.strip())
    return None


def _find_upward(target_file: Path, filename: str, max_depth: int = 10) -> Path | None:
    cur = target_file.parent
    for _ in range(max_depth):
        cand = cur / filename
        if cand.is_file():
            return cand
        if cur.parent == cur:
            break
        cur = cur.parent
    return None


def _find_sgconfig(target_file: Path, max_depth: int = 10) -> Path | None:
    return _find_upward(target_file, "sgconfig.yml", max_depth=max_depth)


def _match_glob(rel: str, pattern: str) -> bool:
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


def _check_shared_registry(target: Path) -> list[str]:
    """Check a single edited file against gate_manifest.json shared_registry (stdlib-only)."""
    manifest_path = _find_upward(target, "gate_manifest.json")
    if manifest_path is None:
        return []
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        registry = data.get("shared_registry") or []
        if not isinstance(registry, list) or not registry:
            return []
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
        if any(_match_glob(rel, ex) for ex in excludes):
            continue
        paths = entry.get("paths") or ["**/*"]
        if not any(_match_glob(rel, str(p)) for p in paths):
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


def _find_ast_grep() -> Path | None:
    env_bin = os.environ.get("AST_GREP_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)
    exe = "ast-grep.exe" if sys.platform == "win32" else "ast-grep"
    home_bin = Path.home() / ".gemini" / "tools" / "ast-grep" / exe
    if home_bin.is_file():
        return home_bin
    found = shutil.which(exe) or shutil.which("ast-grep")
    return Path(found) if found else None


def _find_ruff() -> Path | None:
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


def _project_ruff_ignores(cwd: Path, config_file: str | None = None) -> list[str]:
    try:
        import tomllib
    except Exception:
        return []
    files = [cwd / config_file] if config_file else [cwd / ".ruff.toml", cwd / "ruff.toml", cwd / "pyproject.toml"]
    for path in files:
        if not path.is_file():
            continue
        try:
            doc = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        sec = (doc.get("tool") or {}).get("ruff") if path.name == "pyproject.toml" else doc
        if not isinstance(sec, dict):
            continue
        lint = sec.get("lint") if isinstance(sec.get("lint"), dict) else {}
        vals = [str(x).strip() for t in (lint, sec) for k in ("ignore", "extend-ignore") if isinstance(t.get(k), list) for x in t[k] if str(x).strip()]
        return list(dict.fromkeys(vals))
    return []


def _check_ruff_file(target: Path, cwd: Path, manifest_data: dict[str, Any] | None = None) -> list[str]:
    """Run single-file ruff check (manifest-aware select/ignore/targets) with strict timeout (fail-open)."""
    if target.suffix.lower() != ".py":
        return []
    ruff = _find_ruff()
    if ruff is None:
        return []
    cfg = _find_manifest_gate_config(manifest_data or {}, "ruff") or {}
    targets = [str(t) for t in (cfg.get("targets") or [])]
    rel = target.relative_to(cwd).as_posix() if cwd in target.parents else target.name
    if targets and not _rel_under_any(rel, targets):
        return []
    select = [str(s) for s in cfg["select"]] if isinstance(cfg.get("select"), list) and cfg["select"] else ["E9", "F63", "F7", "F82"]
    ignore = [str(i) for i in cfg["ignore"]] if isinstance(cfg.get("ignore"), list) and cfg["ignore"] else []
    config_file = str(cfg["config_file"]) if cfg.get("config_file") else None
    max_cx = cfg.get("max_complexity")
    merged_ignore = list(dict.fromkeys(_project_ruff_ignores(cwd, config_file=config_file) + ignore))
    if max_cx is not None and int(max_cx) > 0 and not any(s.upper() in {"C90", "C901"} for s in select):
        select.append("C901")
    cmd = [str(ruff), "check", "--select", ",".join(select)]
    if merged_ignore:
        cmd.extend(["--ignore", ",".join(merged_ignore)])
    if max_cx is not None and int(max_cx) > 0:
        cmd.extend(["--config", f"lint.mccabe.max-complexity={int(max_cx)}"])
    cmd.extend(["--output-format", "json", "--no-fix", str(target)])
    try:
        res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1.5)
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


def _resolve_hook_metrics_path(anchor_dir: Path | None = None) -> Path:
    env_path = os.environ.get("GATEKIT_METRICS_PATH", "").strip()
    if env_path:
        return Path(env_path).expanduser()
    env_dir = os.environ.get("GATEKIT_METRICS_DIR", "").strip()
    shard_dir: Path | None = Path(env_dir).expanduser() if env_dir else None
    if shard_dir is None and anchor_dir is not None:
        cur = anchor_dir
        for _ in range(10):
            cand = cur / ".agents" / "gatekit" / "telemetry"
            if cand.is_dir():
                shard_dir = cand
                break
            if cur.parent == cur:
                break
            cur = cur.parent
    if shard_dir is not None:
        host = re.sub(r"[^a-z0-9_-]+", "-", socket.gethostname().lower()).strip("-") or "node"
        if sys.platform == "win32":
            os_tag = "win"
        elif sys.platform == "darwin":
            os_tag = "mac"
        elif "microsoft" in platform.release().lower():
            os_tag = "wsl"
        else:
            os_tag = "linux"
        return shard_dir / f"metrics_{host}_{os_tag}.jsonl"
    return Path.home() / ".gemini" / "gatekit" / "metrics.jsonl"


def _record_hook_metric(
    project: str,
    passed: bool,
    errors_count: int,
    duration_s: float,
    anchor_dir: Path | None = None,
) -> None:
    """Append one stdlib-only hook telemetry line to sharded or local metrics.jsonl (fail-open)."""
    if os.environ.get("GATEKIT_DISABLE_METRICS", "").strip() in {"1", "true", "yes"}:
        return
    target = _resolve_hook_metrics_path(anchor_dir)
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "command": "hook",
        "project": project or "unknown",
        "mode": "post_tool",
        "passed": bool(passed),
        "duration_s": round(float(duration_s), 3),
        "gates_total": 1,
        "gates_passed": 1 if passed else 0,
        "gates_failed": 0 if passed else errors_count,
        "gates_skipped": 0,
    }
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass


def handle_post_tool(payload: dict[str, Any]) -> dict[str, Any]:
    target = _extract_edited_path(payload)
    if target is None or not target.is_file() or target.suffix.lower() not in CODE_SUFFIXES:
        return {}
    resolved = target.resolve()
    manifest_path = _find_upward(resolved, "gate_manifest.json")
    cfg = _find_sgconfig(resolved)
    if cfg is None and manifest_path is None:
        return {}

    root_dir = manifest_path.parent if manifest_path is not None else cfg.parent
    manifest_data = _read_json_safe(manifest_path) if manifest_path is not None else {}
    project_name = str((manifest_data.get("project") or {}).get("name") or "").strip() or root_dir.name
    errs: list[str] = []
    ran_any = False
    t0 = time.perf_counter()

    sg = _find_ast_grep() if cfg is not None else None
    if cfg is not None and sg is not None:
        ran_any = True
        try:
            res = subprocess.run(
                [str(sg), "scan", "-c", str(cfg), "--json=compact", str(resolved)],
                cwd=str(cfg.parent),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=2.0,
            )
            items = json.loads(res.stdout) if res.stdout.strip().startswith("[") else []
            for it in items:
                if str(it.get("severity", "error")).lower() != "error":
                    continue
                ln = int(it.get("range", {}).get("start", {}).get("line", 0)) + 1
                rule_id = str(it.get("ruleId") or "rule")
                msg = str(it.get("message") or "").strip().splitlines()[0] if it.get("message") else ""
                errs.append(f"[{rule_id}] {target.name}:{ln} -> {msg}")
                if len(errs) >= MAX_FINDINGS:
                    break
        except Exception:
            pass

    if manifest_path is not None and len(errs) < MAX_FINDINGS:
        ran_any = True
        for hit in _check_shared_registry(resolved):
            errs.append(hit)
            if len(errs) >= MAX_FINDINGS:
                break
        if len(errs) < MAX_FINDINGS:
            for hit in _check_code_bloat_file(resolved, manifest_path, manifest_data):
                errs.append(hit)
                if len(errs) >= MAX_FINDINGS:
                    break

    if resolved.suffix.lower() == ".py" and len(errs) < MAX_FINDINGS:
        ruff_hits = _check_ruff_file(resolved, root_dir, manifest_data)
        if ruff_hits:
            ran_any = True
            for hit in ruff_hits:
                errs.append(hit)
                if len(errs) >= MAX_FINDINGS:
                    break

    if ran_any:
        _record_hook_metric(
            project_name,
            passed=(len(errs) == 0),
            errors_count=len(errs),
            duration_s=time.perf_counter() - t0,
            anchor_dir=root_dir,
        )

    state_path = _session_state_path(payload)
    state = _read_json_safe(state_path)
    key = str(resolved)
    if errs:
        state[key] = errs
        _atomic_write_json(state_path, state)
    elif key in state:
        state.pop(key, None)
        _atomic_write_json(state_path, state)
    return {}


def handle_pre_invocation(payload: dict[str, Any]) -> dict[str, Any]:
    state_path = _session_state_path(payload)
    state = _read_json_safe(state_path)
    if not state:
        return {}

    lines: list[str] = []
    for items in state.values():
        if isinstance(items, list):
            for entry in items:
                lines.append(f"- {entry}")
                if len(lines) >= MAX_FINDINGS:
                    break
        if len(lines) >= MAX_FINDINGS:
            break

    try:
        _atomic_write_json(state_path, {})
    except Exception:
        pass

    if not lines:
        return {}
    msg = f"[GK-HOOK] GateKit ast-grep 拦截到 {len(lines)} 处违规，请先修复再继续：\n" + "\n".join(lines)
    if len(msg) > MAX_MSG_CHARS:
        msg = msg[: MAX_MSG_CHARS - 3] + "..."
    return {"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    event = args[0].strip().lower() if args else ""
    try:
        line = sys.stdin.readline()
        payload = json.loads(line) if line and line.strip().startswith("{") else {}
        if not isinstance(payload, dict):
            payload = {}
        if event == "post-tool":
            _emit(handle_post_tool(payload))
        elif event == "pre-invocation":
            _emit(handle_pre_invocation(payload))
        else:
            _emit({})
    except BaseException:
        try:
            _emit({})
        except BaseException:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
