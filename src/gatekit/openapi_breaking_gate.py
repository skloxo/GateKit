"""OpenAPI breaking-change compatibility gate (`oasdiff` adapter + stdlib structural fallback)."""

from __future__ import annotations

import json
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})


def _load_spec_from_cmd(cmd: list[str], cwd: Path, timeout_s: float) -> tuple[dict[str, Any] | None, str]:
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=max(5.0, timeout_s))
    if res.returncode != 0:
        err = (res.stderr or res.stdout or f"exit={res.returncode}").strip().splitlines()[0]
        return None, f"spec command failed: {err[:180]}"
    try:
        obj = json.loads(res.stdout)
        return (obj, "") if isinstance(obj, dict) else (None, "spec command did not emit JSON object")
    except json.JSONDecodeError as exc:
        return None, f"invalid OpenAPI JSON: {exc}"


def _load_spec_from_git(root: Path, git_ref: str, rel_file: str) -> tuple[dict[str, Any] | None, str]:
    from .diff_classifier import find_git_executable

    git_bin = find_git_executable()
    if not git_bin:
        return None, "git executable not found"
    res = subprocess.run(
        [git_bin, "-C", str(root), "show", f"{git_ref}:{rel_file.replace(chr(92), '/')}"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10.0,
    )
    if res.returncode != 0:
        return None, f"base spec not found at {git_ref}:{rel_file}"
    try:
        obj = json.loads(res.stdout)
        return (obj, "") if isinstance(obj, dict) else (None, "git base spec is not a JSON object")
    except json.JSONDecodeError as exc:
        return None, f"invalid base OpenAPI JSON: {exc}"


def _extract_response_props(op: dict[str, Any]) -> set[str]:
    responses = op.get("responses")
    if not isinstance(responses, dict):
        return set()
    props: set[str] = set()
    for code in ("200", "201"):
        r = responses.get(code)
        if not isinstance(r, dict):
            continue
        schema = ((r.get("content") or {}).get("application/json") or {}).get("schema")
        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
            props.update(str(k) for k in schema["properties"].keys())
    return props


def _diff_openapi_stdlib(base: dict[str, Any], rev: dict[str, Any], ignore_checks: set[str]) -> list[str]:
    """Zero-dependency structural breaking-change detector (removed routes/methods, new required params, removed response fields)."""
    base_paths = base.get("paths") if isinstance(base.get("paths"), dict) else {}
    rev_paths = rev.get("paths") if isinstance(rev.get("paths"), dict) else {}
    violations: list[str] = []

    for path, b_ops in sorted(base_paths.items()):
        if not isinstance(b_ops, dict):
            continue
        r_ops = rev_paths.get(path)
        if not isinstance(r_ops, dict):
            if "endpoint-removed" not in ignore_checks:
                violations.append(f"[endpoint-removed] {path}")
            continue
        for method, b_op in sorted(b_ops.items()):
            if str(method).lower() not in _HTTP_METHODS or not isinstance(b_op, dict):
                continue
            r_op = r_ops.get(method)
            if not isinstance(r_op, dict):
                if "endpoint-removed" not in ignore_checks:
                    violations.append(f"[endpoint-removed] {str(method).upper()} {path}")
                continue
            b_req = {
                (str(p.get("in", "")), str(p.get("name", "")))
                for p in (b_op.get("parameters") or [])
                if isinstance(p, dict) and p.get("required")
            }
            for p in r_op.get("parameters") or []:
                if isinstance(p, dict) and p.get("required"):
                    key = (str(p.get("in", "")), str(p.get("name", "")))
                    if key not in b_req and "required-param-added" not in ignore_checks:
                        violations.append(f"[required-param-added] {str(method).upper()} {path} added required {key[0]} param '{key[1]}'")
            if "response-field-removed" not in ignore_checks:
                removed_fields = sorted(_extract_response_props(b_op) - _extract_response_props(r_op))
                for fld in removed_fields:
                    violations.append(f"[response-field-removed] {str(method).upper()} {path} removed response field '{fld}'")
    return violations


def run_openapi_breaking_gate(
    project_root: Path,
    *,
    engine: str = "auto",
    openapi_file: str | None = None,
    openapi_cmd: list[str] | None = None,
    base_file: str | None = None,
    base_cmd: list[str] | None = None,
    base_ref: str | None = None,
    ignore_checks: list[str] | None = None,
    fail_on: str = "ERR",
    strict: bool = False,
    timeout_s: float = 60.0,
) -> Any:
    """Compare base vs current OpenAPI spec for breaking changes via `oasdiff` or stdlib fallback."""
    from .audit_gates import AuditGateResult, find_tool_binary
    from .diff_classifier import discover_latest_tag

    t0 = time.perf_counter()
    root = Path(project_root).resolve()
    eng = engine.strip().lower()
    oasdiff_bin = find_tool_binary("oasdiff", "oasdiff", "OASDIFF_BIN")
    if eng == "oasdiff" and oasdiff_bin is None:
        return AuditGateResult("openapi_breaking:oasdiff", passed=not strict, errors=1 if strict else 0, skipped=not strict, skip_reason="" if strict else "oasdiff not installed")

    # Load current (rev) spec
    if openapi_file and (root / openapi_file).is_file():
        rev_spec = json.loads((root / openapi_file).read_text(encoding="utf-8"))
    elif openapi_cmd:
        rev_spec, err = _load_spec_from_cmd(openapi_cmd, root, timeout_s)
        if rev_spec is None:
            return AuditGateResult("openapi_breaking", False, errors=1, duration_s=round(time.perf_counter() - t0, 3), summary=err)
    else:
        return AuditGateResult("openapi_breaking", passed=not strict, errors=1 if strict else 0, skipped=not strict, skip_reason="" if strict else "missing openapi_file or openapi_cmd")

    # Load base spec
    base_spec: dict[str, Any] | None = None
    if base_file and (root / base_file).is_file():
        base_spec = json.loads((root / base_file).read_text(encoding="utf-8"))
    elif base_cmd:
        base_spec, err = _load_spec_from_cmd(base_cmd, root, timeout_s)
        if base_spec is None:
            return AuditGateResult("openapi_breaking", False, errors=1, duration_s=round(time.perf_counter() - t0, 3), summary=err)
    elif openapi_file:
        ref = base_ref or discover_latest_tag(root)
        if ref:
            base_spec, _ = _load_spec_from_git(root, ref, openapi_file)

    if base_spec is None:
        return AuditGateResult("openapi_breaking", passed=not strict, errors=1 if strict else 0, skipped=not strict, skip_reason="" if strict else "no base OpenAPI spec found")

    ignored = {str(c) for c in (ignore_checks or [])}
    if eng in {"auto", "oasdiff"} and oasdiff_bin is not None:
        with tempfile.TemporaryDirectory(prefix="gk_oasdiff_") as tmp:
            bpath = Path(tmp) / "base.json"
            rpath = Path(tmp) / "rev.json"
            bpath.write_text(json.dumps(base_spec), encoding="utf-8")
            rpath.write_text(json.dumps(rev_spec), encoding="utf-8")
            cmd = [str(oasdiff_bin), "breaking", str(bpath), str(rpath), "--format", "json"]
            if fail_on:
                cmd.extend(["--fail-on", str(fail_on)])
            res = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=max(5.0, timeout_s))
        dt = round(time.perf_counter() - t0, 3)
        raw = (res.stdout or "").strip()
        items = json.loads(raw) if raw.startswith("[") else []
        details = [
            f"[{it.get('id', 'breaking')}] {it.get('operation', '')} {it.get('path', '')} -> {it.get('text', '')}".strip()
            for it in items
            if isinstance(it, dict) and str(it.get("id", "")) not in ignored
        ]
        ok = len(details) == 0 and (res.returncode == 0 or bool(items))
        return AuditGateResult("openapi_breaking:oasdiff", passed=ok, errors=len(details) if not ok else 0, duration_s=dt, summary=f"breaking={len(details)}", details=details[:15])

    violations = _diff_openapi_stdlib(base_spec, rev_spec, ignored)
    dt = round(time.perf_counter() - t0, 3)
    return AuditGateResult(
        gate="openapi_breaking:stdlib",
        passed=len(violations) == 0,
        errors=len(violations),
        duration_s=dt,
        summary=f"breaking={len(violations)}",
        details=violations[:15],
    )
