"""Generic declarative frontend-backend API contract cross-check gate."""

from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path
from typing import Any

_PARAM_OPENAPI_RE = re.compile(r"\{[^}]+\}")
_PARAM_JS_RE = re.compile(r"\$\{[^}]+\}")
_FRONTEND_EXTS = frozenset({".ts", ".tsx", ".js", ".jsx"})
_SKIP_DIRS = frozenset({"node_modules", "dist", "build", ".git", ".venv", "__pycache__"})
_TEST_DIRS = frozenset({"__tests__", "__mocks__"})
_TEST_FILE_RE = re.compile(r"\.(?:test|spec)\.[A-Za-z0-9]+$", re.IGNORECASE)
_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_CALL_METHOD_PREFIX_RE = re.compile(r"\.(get|post|put|patch|delete)\s*(?:<[^>]+>)?\s*\(\s*$", re.IGNORECASE)
_INLINE_METHOD_OPT_RE = re.compile(r"""\bmethod\s*:\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']""", re.IGNORECASE)


def normalize_api_route(raw: str) -> str:
    """Normalize a URL path by stripping query strings, trailing slashes, and parameter names."""
    path = raw.strip().split("?", 1)[0].split("#", 1)[0]
    path = _PARAM_JS_RE.sub("{}", path)
    path = _PARAM_OPENAPI_RE.sub("{}", path)
    if len(path) > 1:
        path = path.rstrip("/")
    return path


def extract_frontend_route_calls(
    frontend_root: Path,
    api_prefix: str = "/api",
    *,
    include_tests: bool = False,
) -> tuple[dict[str, list[str]], list[tuple[str, str, str]]]:
    """Scan frontend TS/JS sources for API routes and explicitly stated HTTP methods."""
    prefix = "/" + api_prefix.strip("/") if api_prefix.strip("/") else ""
    if not frontend_root.exists():
        return {}, []
    escaped = re.escape(prefix)
    rx = re.compile(rf"""["'`]({escaped}(?:/[A-Za-z0-9_.\-${{}}]+)*(?:[?#][^"'`\s]*)?)["'`]""")
    found: dict[str, list[str]] = {}
    method_calls: list[tuple[str, str, str]] = []
    for fpath in sorted(frontend_root.rglob("*")):
        if not fpath.is_file() or fpath.suffix.lower() not in _FRONTEND_EXTS:
            continue
        if any(p in _SKIP_DIRS for p in fpath.parts):
            continue
        if not include_tests and (any(p in _TEST_DIRS for p in fpath.parts) or _TEST_FILE_RE.search(fpath.name)):
            continue
        lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines()
        for idx, line in enumerate(lines):
            ln_no = idx + 1
            for m in rx.finditer(line):
                norm = normalize_api_route(m.group(1))
                if not norm or norm == prefix:
                    continue
                loc = f"{fpath.name}:{ln_no}"
                found.setdefault(norm, []).append(loc)
                pre = line[: m.start()]
                pm = _CALL_METHOD_PREFIX_RE.search(pre)
                if pm:
                    method_calls.append((pm.group(1).upper(), norm, loc))
                else:
                    window = "\n".join([line[m.end() :], *lines[idx + 1 : idx + 5]])[:240]
                    window = window.split(";", 1)[0]
                    mm = _INLINE_METHOD_OPT_RE.search(window)
                    if mm:
                        method_calls.append((mm.group(1).upper(), norm, loc))
    return found, method_calls


def extract_frontend_routes(
    frontend_root: Path,
    api_prefix: str = "/api",
    *,
    include_tests: bool = False,
) -> dict[str, list[str]]:
    """Scan frontend TS/JS sources for API route strings starting with api_prefix."""
    found, _ = extract_frontend_route_calls(frontend_root, api_prefix=api_prefix, include_tests=include_tests)
    return found


def load_backend_route_methods(
    project_root: Path,
    *,
    openapi_file: str | None = None,
    openapi_cmd: list[str] | None = None,
    api_prefix: str = "/api",
    timeout_s: float = 60.0,
) -> tuple[dict[str, set[str]] | None, str]:
    """Load normalized backend OpenAPI paths -> allowed HTTP methods mapping."""
    raw_text = ""
    if openapi_file:
        fpath = project_root / openapi_file
        if not fpath.is_file():
            return None, f"missing openapi_file: {openapi_file}"
        raw_text = fpath.read_text(encoding="utf-8", errors="replace")
    elif openapi_cmd:
        eff_timeout = max(5.0, float(timeout_s))
        try:
            res = subprocess.run(
                openapi_cmd,
                cwd=str(project_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=eff_timeout,
            )
        except subprocess.TimeoutExpired:
            return None, f"openapi_cmd timed out after {eff_timeout:.0f}s"
        if res.returncode != 0:
            err = (res.stderr or res.stdout or f"exit={res.returncode}").strip().splitlines()[0]
            return None, f"openapi_cmd failed: {err[:180]}"
        raw_text = res.stdout.strip()
    else:
        return None, "missing openapi_file or openapi_cmd"

    try:
        spec = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        return None, f"invalid OpenAPI JSON: {exc}"
    paths_obj = spec.get("paths")
    if not isinstance(paths_obj, dict):
        return None, "OpenAPI JSON missing 'paths' object"

    prefix = "/" + api_prefix.strip("/") if api_prefix.strip("/") else ""
    routes: dict[str, set[str]] = {}
    for p, ops in paths_obj.items():
        norm = normalize_api_route(str(p))
        if not prefix or norm == prefix or norm.startswith(prefix + "/"):
            methods = {str(k).upper() for k in ops.keys() if str(k).lower() in _HTTP_METHODS} if isinstance(ops, dict) else set()
            routes.setdefault(norm, set()).update(methods)
    return routes, ""


def load_backend_routes(
    project_root: Path,
    *,
    openapi_file: str | None = None,
    openapi_cmd: list[str] | None = None,
    api_prefix: str = "/api",
    timeout_s: float = 60.0,
) -> tuple[set[str] | None, str]:
    """Load normalized backend OpenAPI paths from a JSON file or stdout command."""
    route_map, err = load_backend_route_methods(
        project_root, openapi_file=openapi_file, openapi_cmd=openapi_cmd, api_prefix=api_prefix, timeout_s=timeout_s
    )
    return (set(route_map.keys()), "") if route_map is not None else (None, err)


def check_api_contract(
    project_root: Path,
    *,
    frontend_dir: str = "frontend/src",
    api_prefix: str = "/api",
    openapi_file: str | None = None,
    openapi_cmd: list[str] | None = None,
    ignore_paths: list[str] | None = None,
    strict_zombie_routes: bool = False,
    include_tests: bool = False,
    timeout_s: float = 60.0,
    strict: bool = False,
) -> dict[str, Any]:
    """Cross-check frontend API calls against backend OpenAPI routes."""
    t0 = time.perf_counter()
    root = Path(project_root).resolve()
    fe_root = root / frontend_dir
    if not fe_root.exists() or (not openapi_file and not openapi_cmd):
        if strict:
            return {"gate": "api_contract", "passed": False, "errors": 1, "summary": "missing frontend_dir or openapi source"}
        return {"gate": "api_contract", "passed": True, "skipped": True, "skip_reason": "unconfigured api_contract"}

    backend_map, err = load_backend_route_methods(
        root, openapi_file=openapi_file, openapi_cmd=openapi_cmd, api_prefix=api_prefix, timeout_s=timeout_s
    )
    dt = round(time.perf_counter() - t0, 3)
    if backend_map is None:
        return {"gate": "api_contract", "passed": False, "errors": 1, "duration_s": dt, "summary": err}

    ignored = {normalize_api_route(p) for p in (ignore_paths or [])}
    fe_calls, fe_method_calls = extract_frontend_route_calls(fe_root, api_prefix=api_prefix, include_tests=include_tests)
    fe_routes = set(fe_calls.keys()) - ignored
    be_routes = set(backend_map.keys()) - ignored

    phantoms = sorted(fe_routes - be_routes)
    zombies = sorted(be_routes - fe_routes)
    mismatches: list[str] = []
    seen_mm: set[tuple[str, str]] = set()
    for method, route, loc in fe_method_calls:
        if route in ignored or route not in backend_map:
            continue
        allowed = backend_map[route]
        if allowed and method not in allowed and (method, route) not in seen_mm:
            seen_mm.add((method, route))
            mismatches.append(f"[method_mismatch] {method} {route} (allowed: {', '.join(sorted(allowed))}; called at {loc})")

    details: list[str] = []
    for r in phantoms[:10]:
        locs = ", ".join(fe_calls[r][:2])
        details.append(f"[phantom_call] {r} (called at {locs})")
    details.extend(mismatches[:10])
    for r in zombies[:10]:
        details.append(f"[zombie_route] {r} (no frontend caller)")

    err_count = len(phantoms) + len(mismatches) + (len(zombies) if strict_zombie_routes else 0)
    warn_count = 0 if strict_zombie_routes else len(zombies)
    passed = err_count == 0
    mm_part = f", method_mismatch={len(mismatches)}" if mismatches else ""
    return {
        "gate": "api_contract",
        "passed": passed,
        "errors": err_count,
        "warnings": warn_count,
        "duration_s": dt,
        "summary": f"matched={len(fe_routes & be_routes)}, phantom={len(phantoms)}, zombie={len(zombies)}{mm_part}",
        "details": details[:15],
    }


def run_api_contract_gate(
    project_root: Path,
    *,
    frontend_dir: str = "frontend/src",
    api_prefix: str = "/api",
    openapi_file: str | None = None,
    openapi_cmd: list[str] | None = None,
    ignore_paths: list[str] | None = None,
    strict_zombie_routes: bool = False,
    include_tests: bool = False,
    timeout_s: float = 60.0,
    strict: bool = False,
) -> Any:
    """Run declarative frontend-backend API contract cross-check."""
    from .audit_gates import AuditGateResult

    return AuditGateResult(
        **check_api_contract(
            project_root,
            frontend_dir=frontend_dir,
            api_prefix=api_prefix,
            openapi_file=openapi_file,
            openapi_cmd=openapi_cmd,
            ignore_paths=ignore_paths,
            strict_zombie_routes=strict_zombie_routes,
            include_tests=include_tests,
            timeout_s=timeout_s,
            strict=strict,
        )
    )
