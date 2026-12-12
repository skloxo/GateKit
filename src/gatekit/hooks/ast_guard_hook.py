"""Fail-Open Antigravity PostToolUse + PreInvocation hook for instant single-file ast-grep checks.

Runs under `python -X utf8 -E -s -S` (stdlib-only, ~40ms cold start):
- Uses `sys.stdin.readline()` (never `read()`) to avoid pipe deadlock.
- Writes UTF-8 bytes directly to `sys.stdout.buffer`, silences stderr, always exits 0.
- Stores ephemeral alerts in `$TEMP/gatekit_hooks/` via atomic PID-temp + `os.replace()`.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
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
CODE_SUFFIXES = frozenset({".py", ".ts", ".tsx", ".js", ".jsx"})
PATH_KEYS = ("Path", "TargetFile", "path", "file_path", "target_file")
MAX_FINDINGS = 3
MAX_MSG_CHARS = 480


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
    tool_name = str(tc.get("name") or payload.get("tool_name") or payload.get("toolName") or "").strip().lower()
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


def _find_sgconfig(target_file: Path, max_depth: int = 10) -> Path | None:
    cur = target_file.parent
    for _ in range(max_depth):
        cand = cur / "sgconfig.yml"
        if cand.is_file():
            return cand
        if cur.parent == cur:
            break
        cur = cur.parent
    return None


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


def _record_hook_metric(project: str, passed: bool, errors_count: int, duration_s: float) -> None:
    """Append one stdlib-only hook telemetry line to metrics.jsonl (fail-open)."""
    if os.environ.get("GATEKIT_DISABLE_METRICS", "").strip() in {"1", "true", "yes"}:
        return
    env_path = os.environ.get("GATEKIT_METRICS_PATH", "").strip()
    target = Path(env_path).expanduser() if env_path else (Path.home() / ".gemini" / "gatekit" / "metrics.jsonl")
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
    cfg = _find_sgconfig(target.resolve())
    if cfg is None:
        return {}
    sg = _find_ast_grep()
    if sg is None:
        return {}

    t0 = time.perf_counter()
    res = subprocess.run(
        [str(sg), "scan", "-c", str(cfg), "--json=compact", str(target.resolve())],
        cwd=str(cfg.parent),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=2.0,
    )
    dt = time.perf_counter() - t0
    items = json.loads(res.stdout) if res.stdout.strip().startswith("[") else []
    errs: list[str] = []
    for it in items:
        if str(it.get("severity", "error")).lower() != "error":
            continue
        ln = int(it.get("range", {}).get("start", {}).get("line", 0)) + 1
        rule_id = str(it.get("ruleId") or "rule")
        msg = str(it.get("message") or "").strip().splitlines()[0] if it.get("message") else ""
        errs.append(f"[{rule_id}] {target.name}:{ln} -> {msg}")
        if len(errs) >= MAX_FINDINGS:
            break

    _record_hook_metric(cfg.parent.name, passed=(len(errs) == 0), errors_count=len(errs), duration_s=dt)

    state_path = _session_state_path(payload)
    state = _read_json_safe(state_path)
    key = str(target.resolve())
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
    return {"injectSteps": [{"ephemeralMessage": msg}]}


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
