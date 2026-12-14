"""Generic declarative no-Mock persistence round-trip smoke gate."""

from __future__ import annotations

import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


def _wait_for_health(url: str, timeout_s: float = 15.0) -> tuple[bool, str]:
    deadline = time.monotonic() + max(0.5, timeout_s)
    last_err = "unreachable"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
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


def run_smoke_roundtrip(
    project_root: Path,
    *,
    smoke_cmd: list[str],
    setup_cmd: list[str] | None = None,
    server_cmd: list[str] | None = None,
    health_url: str | None = None,
    teardown_cmd: list[str] | None = None,
    cwd: str = ".",
    startup_timeout_s: float = 15.0,
    timeout_s: float = 60.0,
) -> Any:
    """Execute setup -> optional server+health -> smoke_cmd -> teardown."""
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

        res = subprocess.run(
            smoke_cmd,
            cwd=str(work_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
        )
        dt = round(time.perf_counter() - t0, 3)
        ok = res.returncode == 0
        out_lines = [ln.strip() for ln in ((res.stdout or "") + "\n" + (res.stderr or "")).splitlines() if ln.strip()]
        return AuditGateResult(
            gate="smoke_roundtrip",
            passed=ok,
            errors=0 if ok else 1,
            duration_s=dt,
            summary="roundtrip passed" if ok else f"smoke_cmd failed (exit={res.returncode})",
            details=[] if ok else out_lines[-5:],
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
