"""Fail-Open Antigravity PostToolUse + PreInvocation hook for instant single-file checks.

Runs under `python -X utf8 -E -s -S` (stdlib-only, ~40ms cold start):
- Uses `sys.stdin.readline()` (never `read()`) to avoid pipe deadlock.
- Writes UTF-8 bytes directly to `sys.stdout.buffer`, silences stderr, always exits 0.
- Stores ephemeral alerts in `$TEMP/gatekit_hooks/` via atomic PID-temp + `os.replace()`.
"""
from __future__ import annotations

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

try:
    from . import hook_checks as _checks
except ImportError:
    import importlib.util as _importlib_util

    _spec = _importlib_util.spec_from_file_location(
        "hook_checks", Path(__file__).with_name("hook_checks.py")
    )
    if _spec is None or _spec.loader is None:
        raise ImportError("hook_checks.py not found next to ast_guard_hook.py") from None
    _checks = _importlib_util.module_from_spec(_spec)  # type: ignore[assignment]
    _spec.loader.exec_module(_checks)

EDIT_TOOLS = frozenset({
    "edit_file",
    "write_file",
    "replace_file_content",
    "multi_replace_file_content",
    "write_to_file",
})
CODE_SUFFIXES = frozenset({".py", ".ts", ".tsx", ".js", ".jsx", ".css"})
CHANGELOG_SUFFIXES = frozenset({".md", ".json"})
PATH_KEYS = ("Path", "TargetFile", "AbsolutePath", "path", "file_path", "target_file")
MAX_FINDINGS = _checks.MAX_FINDINGS
MAX_MSG_CHARS = 480

_read_json_safe = _checks.read_json_safe
_match_glob = _checks.match_glob
_find_ruff = _checks.find_ruff
_check_code_bloat_file = _checks.check_code_bloat_file
_check_changelog_file = _checks.check_changelog_file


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


def _check_shared_registry(target: Path) -> list[str]:
    manifest_path = _find_upward(target, "gate_manifest.json")
    manifest_data = _read_json_safe(manifest_path) if manifest_path is not None else {}
    return _checks.check_shared_registry(target, manifest_path, manifest_data)


def _check_ruff_file(target: Path, cwd: Path, manifest_data: dict[str, Any] | None = None) -> list[str]:
    return _checks.check_ruff_file(
        target,
        cwd,
        manifest_data,
        ruff_finder=_find_ruff,
        run_fn=subprocess.run,
    )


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
    if target is None or not target.is_file():
        return {}
    suffix = target.suffix.lower()
    is_code = suffix in CODE_SUFFIXES
    is_cl_cand = suffix in CHANGELOG_SUFFIXES
    if not is_code and not is_cl_cand:
        return {}

    resolved = target.resolve()
    manifest_path = _find_upward(resolved, "gate_manifest.json")
    cfg = _find_sgconfig(resolved) if is_code else None
    if cfg is None and manifest_path is None:
        return {}

    root_dir = manifest_path.parent if manifest_path is not None else cfg.parent
    manifest_data = _read_json_safe(manifest_path) if manifest_path is not None else {}
    project_name = str((manifest_data.get("project") or {}).get("name") or "").strip() or root_dir.name
    errs: list[str] = []
    ran_any = False
    t0 = time.perf_counter()

    if is_cl_cand and manifest_path is not None:
        matched_cl, cl_hits = _check_changelog_file(resolved, manifest_path, manifest_data)
        if matched_cl:
            ran_any = True
            errs.extend(cl_hits)
        if not is_code and not matched_cl:
            return {}

    sg = _find_ast_grep() if (is_code and cfg is not None) else None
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

    if is_code and manifest_path is not None and len(errs) < MAX_FINDINGS:
        ran_any = True
        for hit in _checks.check_shared_registry(resolved, manifest_path, manifest_data):
            errs.append(hit)
            if len(errs) >= MAX_FINDINGS:
                break
        if len(errs) < MAX_FINDINGS:
            for hit in _check_code_bloat_file(resolved, manifest_path, manifest_data):
                errs.append(hit)
                if len(errs) >= MAX_FINDINGS:
                    break

    if suffix == ".py" and len(errs) < MAX_FINDINGS:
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
        state[key] = errs[:MAX_FINDINGS]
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
