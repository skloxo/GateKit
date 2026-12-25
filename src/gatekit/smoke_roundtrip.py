"""Generic declarative no-Mock persistence round-trip smoke gate."""

from __future__ import annotations

import fnmatch
import json
import os
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _open_url(req_or_url: str | urllib.request.Request, timeout: float):
    raw_url = req_or_url.full_url if isinstance(req_or_url, urllib.request.Request) else req_or_url
    host = (urllib.parse.urlsplit(raw_url).hostname or "").lower()
    if host in _LOCAL_HOSTS:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        return opener.open(req_or_url, timeout=timeout)
    return urllib.request.urlopen(req_or_url, timeout=timeout)


def _wait_for_health(url: str, timeout_s: float = 15.0) -> tuple[bool, str]:
    deadline = time.monotonic() + max(0.5, timeout_s)
    last_err = "unreachable"
    while time.monotonic() < deadline:
        try:
            with _open_url(url, timeout=1.5) as resp:
                if 200 <= resp.status < 400:
                    return True, ""
                last_err = f"HTTP {resp.status}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.15)
    return False, f"health_url {url} not ready within {timeout_s}s ({last_err})"


def _stop_proc(proc: subprocess.Popen[str] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=2.0)


def _origin_from_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    return f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else url.rstrip("/")


def _collect_parameterless_get_paths(spec: dict[str, Any], exclude_paths: list[str] | None = None) -> list[str]:
    paths_obj = spec.get("paths")
    if not isinstance(paths_obj, dict):
        return []
    excludes = [str(p) for p in (exclude_paths or [])]
    targets: list[str] = []
    for path, ops in sorted(paths_obj.items()):
        if "{" in path or not isinstance(ops, dict):
            continue
        get_op = ops.get("get")
        if not isinstance(get_op, dict):
            continue
        if any(fnmatch.fnmatch(path, ex) for ex in excludes):
            continue
        params = list(ops.get("parameters") or []) + list(get_op.get("parameters") or [])
        has_required = any(
            isinstance(p, dict) and bool(p.get("required")) and str(p.get("in", "")).lower() in {"path", "query", "header", "cookie"}
            for p in params
        )
        if not has_required:
            targets.append(str(path))
    return targets


def _run_openapi_get_sweep(
    base_url: str,
    *,
    openapi_path: str = "/openapi.json",
    auth_header_env: str | None = None,
    auth_header_name: str = "Authorization",
    auth_scheme: str = "Bearer",
    exclude_paths: list[str] | None = None,
    max_endpoints: int = 100,
    per_request_timeout_s: float = 5.0,
    allow_remote: bool = False,
) -> tuple[bool, str, list[str]]:
    parsed = urllib.parse.urlsplit(base_url)
    host = (parsed.hostname or "").lower()
    if not allow_remote and host not in _LOCAL_HOSTS:
        return False, f"openapi_get_sweep refused non-local host '{host}' (set allow_remote=true to override)", []

    headers = {"Accept": "application/json", "User-Agent": "GateKit-SmokeSweep/1.0"}
    if auth_header_env:
        tok = os.environ.get(str(auth_header_env), "").strip()
        if tok:
            headers[auth_header_name] = f"{auth_scheme} {tok}".strip() if auth_scheme else tok

    spec_url = f"{base_url.rstrip('/')}/{openapi_path.lstrip('/')}"
    try:
        req = urllib.request.Request(spec_url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=max(1.0, per_request_timeout_s)) as resp:
            spec = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception as exc:
        return False, f"failed to fetch OpenAPI spec at {spec_url}", [str(exc)[:240]]

    endpoints = _collect_parameterless_get_paths(spec, exclude_paths=exclude_paths)[: max(1, int(max_endpoints))]
    failures: list[str] = []
    for path in endpoints:
        url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=max(1.0, per_request_timeout_s)) as resp:
                if resp.status >= 500:
                    failures.append(f"[sweep_500] GET {path} -> HTTP {resp.status}")
        except urllib.error.HTTPError as exc:
            if exc.code >= 500:
                failures.append(f"[sweep_500] GET {path} -> HTTP {exc.code}")
        except Exception as exc:
            failures.append(f"[sweep_err] GET {path} -> {str(exc)[:140]}")

    ok = len(failures) == 0
    return ok, f"openapi_get_sweep checked={len(endpoints)}, failures={len(failures)}", failures[:15]


def run_smoke_roundtrip(
    project_root: Path,
    *,
    smoke_cmd: list[str] | None = None,
    setup_cmd: list[str] | None = None,
    server_cmd: list[str] | None = None,
    health_url: str | None = None,
    teardown_cmd: list[str] | None = None,
    cwd: str = ".",
    startup_timeout_s: float = 15.0,
    timeout_s: float = 60.0,
    openapi_get_sweep: bool = False,
    base_url: str | None = None,
    openapi_path: str = "/openapi.json",
    auth_header_env: str | None = None,
    exclude_paths: list[str] | None = None,
    max_endpoints: int = 100,
    per_request_timeout_s: float = 5.0,
    allow_remote: bool = False,
) -> Any:
    """Execute setup -> optional server+health -> optional smoke_cmd -> optional OpenAPI GET sweep -> teardown."""
    from .audit_gates import AuditGateResult

    t0 = time.perf_counter()
    work_dir = (Path(project_root).resolve() / cwd).resolve()
    proc: subprocess.Popen[str] | None = None
    try:
        if setup_cmd:
            s_res = subprocess.run(
                setup_cmd,
                cwd=str(work_dir),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
            )
            if s_res.returncode != 0:
                dt = round(time.perf_counter() - t0, 3)
                err = (s_res.stderr or s_res.stdout or f"exit={s_res.returncode}").strip()
                return AuditGateResult("smoke_roundtrip", False, errors=1, duration_s=dt, summary="setup_cmd failed", details=[err[:240]])

        if server_cmd:
            proc = subprocess.Popen(
                server_cmd,
                cwd=str(work_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            if health_url:
                ready, h_err = _wait_for_health(health_url, timeout_s=startup_timeout_s)
                if not ready:
                    dt = round(time.perf_counter() - t0, 3)
                    return AuditGateResult("smoke_roundtrip", False, errors=1, duration_s=dt, summary="server readiness failed", details=[h_err[:240]])

        summaries: list[str] = []
        if smoke_cmd:
            res = subprocess.run(
                smoke_cmd,
                cwd=str(work_dir),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
            )
            if res.returncode != 0:
                dt = round(time.perf_counter() - t0, 3)
                out_lines = [ln.strip() for ln in ((res.stdout or "") + "\n" + (res.stderr or "")).splitlines() if ln.strip()]
                return AuditGateResult(
                    gate="smoke_roundtrip",
                    passed=False,
                    errors=1,
                    duration_s=dt,
                    summary=f"smoke_cmd failed (exit={res.returncode})",
                    details=out_lines[-5:],
                )
            summaries.append("roundtrip passed")

        if openapi_get_sweep:
            eff_base = (base_url or (_origin_from_url(health_url) if health_url else "")).strip()
            if not eff_base:
                dt = round(time.perf_counter() - t0, 3)
                return AuditGateResult("smoke_roundtrip", False, errors=1, duration_s=dt, summary="openapi_get_sweep requires base_url or health_url")
            sw_ok, sw_summary, sw_details = _run_openapi_get_sweep(
                eff_base,
                openapi_path=openapi_path,
                auth_header_env=auth_header_env,
                exclude_paths=exclude_paths,
                max_endpoints=max_endpoints,
                per_request_timeout_s=per_request_timeout_s,
                allow_remote=allow_remote,
            )
            if not sw_ok:
                dt = round(time.perf_counter() - t0, 3)
                return AuditGateResult("smoke_roundtrip", False, errors=max(1, len(sw_details)), duration_s=dt, summary=sw_summary, details=sw_details)
            summaries.append(sw_summary)

        dt = round(time.perf_counter() - t0, 3)
        return AuditGateResult(
            gate="smoke_roundtrip",
            passed=True,
            errors=0,
            duration_s=dt,
            summary="; ".join(summaries) if summaries else "roundtrip passed",
            details=[],
        )
    finally:
        _stop_proc(proc)
        if teardown_cmd:
            try:
                subprocess.run(
                    teardown_cmd,
                    cwd=str(work_dir),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30.0,
                )
            except Exception:
                pass
