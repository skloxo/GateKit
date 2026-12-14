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


def normalize_api_route(raw: str) -> str:
    """Normalize a URL path by stripping query strings, trailing slashes, and parameter names."""
    path = raw.strip().split("?", 1)[0].split("#", 1)[0]
    path = _PARAM_JS_RE.sub("{}", path)
    path = _PARAM_OPENAPI_RE.sub("{}", path)
    if len(path) > 1:
        path = path.rstrip("/")
    return path


def extract_frontend_routes(
    frontend_root: Path,
    api_prefix: str = "/api",
    *,
    include_tests: bool = False,
) -> dict[str, list[str]]:
    """Scan frontend TS/JS sources for API route strings starting with api_prefix."""
    prefix = "/" + api_prefix.strip("/") if api_prefix.strip("/") else ""
    if not frontend_root.exists():
        return {}
    escaped = re.escape(prefix)
    # Match quoted or template-literal paths beginning with api_prefix
    rx = re.compile(rf"""["'`]({escaped}(?:/[A-Za-z0-9_.\-${{}}]+)*(?:[?#][^"'`\s]*)?)["'`]""")
    found: dict[str, list[str]] = {}
    for fpath in sorted(frontend_root.rglob("*")):
        if not fpath.is_file() or fpath.suffix.lower() not in _FRONTEND_EXTS:
            continue
        if any(p in _SKIP_DIRS for p in fpath.parts):
            continue
        if not include_tests and (any(p in _TEST_DIRS for p in fpath.parts) or _TEST_FILE_RE.search(fpath.name)):
            continue
        text = fpath.read_text(encoding="utf-8", errors="ignore")
        for ln_no, line in enumerate(text.splitlines(), 1):
            for m in rx.finditer(line):
                norm = normalize_api_route(m.group(1))
                if not norm or norm == prefix:
                    continue
                found.setdefault(norm, []).append(f"{fpath.name}:{ln_no}")
    return found


def load_backend_routes(
    project_root: Path,
    *,
    openapi_file: str | None = None,
    openapi_cmd: list[str] | None = None,
    api_prefix: str = "/api",
    timeout_s: float = 60.0,
) -> tuple[set[str] | None, str]:
    """Load normalized backend OpenAPI paths from a JSON file or stdout command."""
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
    routes: set[str] = set()
    for p in paths_obj.keys():
        norm = normalize_api_route(str(p))
        if not prefix or norm == prefix or norm.startswith(prefix + "/"):
            routes.add(norm)
    return routes, ""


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

    backend_routes, err = load_backend_routes(
        root, openapi_file=openapi_file, openapi_cmd=openapi_cmd, api_prefix=api_prefix, timeout_s=timeout_s
    )
    dt = round(time.perf_counter() - t0, 3)
    if backend_routes is None:
        return {"gate": "api_contract", "passed": False, "errors": 1, "duration_s": dt, "summary": err}

    ignored = {normalize_api_route(p) for p in (ignore_paths or [])}
    fe_calls = extract_frontend_routes(fe_root, api_prefix=api_prefix, include_tests=include_tests)
    fe_routes = set(fe_calls.keys()) - ignored
    be_routes = backend_routes - ignored

    phantoms = sorted(fe_routes - be_routes)
    zombies = sorted(be_routes - fe_routes)

    details: list[str] = []
    for r in phantoms[:10]:
        locs = ", ".join(fe_calls[r][:2])
        details.append(f"[phantom_call] {r} (called at {locs})")
    for r in zombies[:10]:
        details.append(f"[zombie_route] {r} (no frontend caller)")

    err_count = len(phantoms) + (len(zombies) if strict_zombie_routes else 0)
    warn_count = 0 if strict_zombie_routes else len(zombies)
    passed = err_count == 0
    return {
        "gate": "api_contract",
        "passed": passed,
        "errors": err_count,
        "warnings": warn_count,
        "duration_s": dt,
        "summary": f"matched={len(fe_routes & be_routes)}, phantom={len(phantoms)}, zombie={len(zombies)}",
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
