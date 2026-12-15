"""Gate execution primitives: GateSpec, GateResult, isolated runtime builder, and single-gate executor."""
from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

TIER_ORDER = ("static", "heavy", "e2e", "perf")


def recommended_pytest_workers(
    parallel: bool = True,
    *,
    concurrent_gates: int = 1,
    max_workers_cap: int | None = None,
) -> int:
    """Throttle pytest-xdist workers across concurrent gates to prevent CPU thrashing."""
    cpus = os.cpu_count() or 4
    gates = max(1, int(concurrent_gates))
    if max_workers_cap is not None:
        cap = max(1, int(max_workers_cap))
        per_gate = max(2, cpus // gates) if gates > 1 else max(1, cpus)
        return min(cap, per_gate)
    if parallel:
        base_budget = max(2, cpus // 2)
        platform_cap = 4 if sys.platform == "win32" else 8
        total_budget = min(platform_cap, base_budget)
        return max(2, total_budget // gates) if gates > 1 else total_budget
    workers = max(1, cpus)
    return min(6, workers) if sys.platform == "win32" else min(16, workers)


def default_max_workers() -> int:
    cpus = os.cpu_count() or 4
    return min(4, max(2, cpus // 2))


@dataclass
class GateRunContext:
    """Isolated runtime context passed to each gate execution."""

    gate_id: str
    repo_root: Path
    cwd: Path
    tmp_root: Path
    pytest_cache_dir: Path | None = None
    hypothesis_dir: Path | None = None
    env: dict[str, str] = field(default_factory=dict)


@dataclass
class GateSpec:
    """Declarative or callable gate specification."""

    id: str
    name: str = ""
    tier: str = "heavy"
    domains: list[str] = field(default_factory=lambda: ["*"])
    cwd: str = "."
    cmd: list[str] | None = None
    fn: Callable[[GateRunContext], Any] | None = None
    env: dict[str, str] = field(default_factory=dict)
    locks: list[str] = field(default_factory=list)
    depends_on: list[str] = field(default_factory=list)
    isolated_pytest_cache: bool = False
    isolated_hypothesis: bool = False
    auto_pytest_xdist: bool = False
    xdist_workers: int | str | None = None
    xdist_max_workers: int | None = None
    wsl_ext4: dict[str, Any] | None = None
    timeout_s: float = 600.0

    def __post_init__(self) -> None:
        if not self.name:
            self.name = self.id
        if self.cmd is None and self.fn is None:
            raise ValueError(f"GateSpec {self.id!r} requires either cmd or fn")

    @classmethod
    def from_dict(cls, raw: dict[str, Any], *, strict: bool = False) -> GateSpec:
        fn = raw.get("fn")
        if fn is None and raw.get("builtin"):
            from .builtin_gates import resolve_builtin_gate

            fn = resolve_builtin_gate(str(raw["builtin"]), raw.get("config"), strict=strict)
        return cls(
            id=str(raw["id"]),
            name=str(raw.get("name") or raw["id"]),
            tier=str(raw.get("tier", "heavy")),
            domains=list(raw.get("domains", ["*"])),
            cwd=str(raw.get("cwd", ".")),
            cmd=list(raw["cmd"]) if raw.get("cmd") is not None else None,
            fn=fn,
            env=dict(raw.get("env", {})),
            locks=list(raw.get("locks", [])),
            depends_on=list(raw.get("depends_on", [])),
            isolated_pytest_cache=bool(raw.get("isolated_pytest_cache", False)),
            isolated_hypothesis=bool(raw.get("isolated_hypothesis", False)),
            auto_pytest_xdist=bool(raw.get("auto_pytest_xdist", False)),
            xdist_workers=raw.get("xdist_workers"),
            xdist_max_workers=int(raw["xdist_max_workers"]) if raw.get("xdist_max_workers") is not None else None,
            wsl_ext4=dict(raw["wsl_ext4"]) if isinstance(raw.get("wsl_ext4"), dict) else None,
            timeout_s=float(raw.get("timeout_s", 600.0)),
        )


@dataclass
class GateResult:
    """Execution outcome of a single gate."""

    id: str
    name: str
    tier: str
    passed: bool
    skipped: bool = False
    skip_reason: str = ""
    returncode: int = 0
    duration_s: float = 0.0
    started_monotonic: float = 0.0
    finished_monotonic: float = 0.0
    stdout: str = ""
    stderr: str = ""
    message: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    cmd_executed: list[str] | None = None
    injected_env: dict[str, str] = field(default_factory=dict)
    locks: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "tier": self.tier,
            "passed": self.passed,
            "skipped": self.skipped,
            "skip_reason": self.skip_reason,
            "returncode": self.returncode,
            "duration_s": round(self.duration_s, 3),
            "message": self.message,
            "details": self.details,
            "locks": list(self.locks),
        }


def _resolve_executable(cmd0: str) -> str:
    if cmd0 in ("python", "python3"):
        return sys.executable
    resolved = shutil.which(cmd0)
    return resolved if resolved else cmd0


def _build_gate_runtime(
    spec: GateSpec,
    repo_root: Path,
    tmp_root: Path,
    *,
    concurrent_xdist_gates: int = 1,
) -> tuple[GateRunContext, list[str] | None, dict[str, str]]:
    repo_root = Path(repo_root).resolve()
    safe_id = re.sub(r"[^a-zA-Z0-9_.-]+", "_", spec.id)
    gate_cwd = Path(spec.cwd)
    gate_cwd = (repo_root / gate_cwd).resolve() if not gate_cwd.is_absolute() else gate_cwd.resolve()

    injected_env: dict[str, str] = dict(spec.env)
    pytest_cache_dir: Path | None = None
    hypothesis_dir: Path | None = None

    cmd_exec: list[str] | None = None
    if spec.cmd is not None:
        cmd_exec = [_resolve_executable(spec.cmd[0]), *spec.cmd[1:]]

    is_wsl_cmd = bool(cmd_exec and Path(cmd_exec[0]).stem.lower() == "wsl")

    if spec.isolated_pytest_cache:
        if is_wsl_cmd:
            wsl_cache = f"/tmp/gatekit_pytest_{safe_id}_{os.getpid()}"
            if cmd_exec is not None:
                cmd_exec.extend(["-o", f"cache_dir={wsl_cache}"])
        else:
            pytest_cache_dir = tmp_root / f"pytest_{safe_id}"
            pytest_cache_dir.mkdir(parents=True, exist_ok=True)
            if cmd_exec is not None:
                cmd_exec.extend(["-o", f"cache_dir={pytest_cache_dir}"])

    if spec.isolated_hypothesis:
        if is_wsl_cmd:
            injected_env["HYPOTHESIS_DATABASE_DIRECTORY"] = f"/tmp/gatekit_hyp_{safe_id}_{os.getpid()}"
        else:
            hypothesis_dir = tmp_root / f"hyp_{safe_id}"
            hypothesis_dir.mkdir(parents=True, exist_ok=True)
            injected_env["HYPOTHESIS_DATABASE_DIRECTORY"] = str(hypothesis_dir)

    want_xdist = spec.auto_pytest_xdist or spec.xdist_workers is not None
    if want_xdist and cmd_exec is not None and not is_wsl_cmd:
        has_n = "-n" in cmd_exec or any(a.startswith(("-n=", "--numprocesses")) for a in cmd_exec)
        if not has_n and importlib.util.find_spec("xdist") is not None:
            if isinstance(spec.xdist_workers, int) and not isinstance(spec.xdist_workers, bool) and spec.xdist_workers >= 1:
                workers = spec.xdist_workers
            else:
                workers = recommended_pytest_workers(
                    parallel=True,
                    concurrent_gates=concurrent_xdist_gates,
                    max_workers_cap=spec.xdist_max_workers,
                )
            cmd_exec.extend(["-n", str(workers)])

    if spec.wsl_ext4 and cmd_exec is not None and not is_wsl_cmd:
        from .wsl_ext4_runner import build_wsl_ext4_command

        wrapped = build_wsl_ext4_command(cmd_exec, repo_root=repo_root, gate_cwd=gate_cwd, wsl_ext4_cfg=spec.wsl_ext4)
        if wrapped is not None:
            cmd_exec = wrapped

    full_env = os.environ.copy()
    full_env.setdefault("PYTHONUTF8", "1")
    full_env.setdefault("PYTHONIOENCODING", "utf-8")
    full_env.update(injected_env)

    ctx = GateRunContext(
        gate_id=spec.id,
        repo_root=repo_root,
        cwd=gate_cwd,
        tmp_root=tmp_root,
        pytest_cache_dir=pytest_cache_dir,
        hypothesis_dir=hypothesis_dir,
        env=full_env,
    )
    return ctx, cmd_exec, injected_env


def _execute_single_gate(
    spec: GateSpec,
    repo_root: Path,
    tmp_root: Path,
    *,
    concurrent_xdist_gates: int = 1,
) -> GateResult:
    ctx, cmd_exec, injected_env = _build_gate_runtime(
        spec, repo_root, tmp_root, concurrent_xdist_gates=concurrent_xdist_gates
    )
    t0 = time.monotonic()

    if spec.fn is not None:
        from .audit_gates import AuditGateResult

        try:
            raw = spec.fn(ctx)
            t1 = time.monotonic()
            skipped = False
            skip_reason = ""
            if isinstance(raw, AuditGateResult):
                passed = bool(raw.passed)
                skipped = bool(raw.skipped)
                skip_reason = raw.skip_reason
                msg = raw.summary or raw.skip_reason
                details = raw.to_dict()
            elif isinstance(raw, tuple):
                passed = bool(raw[0])
                msg = str(raw[1]) if len(raw) > 1 else ""
                details = raw[2] if len(raw) > 2 and isinstance(raw[2], dict) else {}
            else:
                passed = bool(raw)
                msg = "passed" if passed else "failed"
                details = {}
            return GateResult(
                id=spec.id,
                name=spec.name,
                tier=spec.tier,
                passed=passed,
                skipped=skipped,
                skip_reason=skip_reason,
                returncode=0 if passed else 1,
                duration_s=t1 - t0,
                started_monotonic=t0,
                finished_monotonic=t1,
                message=msg,
                details=details,
                cmd_executed=cmd_exec,
                injected_env=injected_env,
                locks=list(spec.locks),
            )
        except Exception as exc:
            t1 = time.monotonic()
            return GateResult(
                id=spec.id,
                name=spec.name,
                tier=spec.tier,
                passed=False,
                returncode=1,
                duration_s=t1 - t0,
                started_monotonic=t0,
                finished_monotonic=t1,
                stderr=str(exc),
                message=f"exception: {exc}",
                cmd_executed=cmd_exec,
                injected_env=injected_env,
                locks=list(spec.locks),
            )

    assert cmd_exec is not None
    try:
        proc = subprocess.run(
            cmd_exec,
            cwd=str(ctx.cwd),
            env=ctx.env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=spec.timeout_s,
        )
        t1 = time.monotonic()
        passed = proc.returncode == 0
        msg = "passed" if passed else f"exit code {proc.returncode}"
        return GateResult(
            id=spec.id,
            name=spec.name,
            tier=spec.tier,
            passed=passed,
            returncode=proc.returncode,
            duration_s=t1 - t0,
            started_monotonic=t0,
            finished_monotonic=t1,
            stdout=proc.stdout,
            stderr=proc.stderr,
            message=msg,
            cmd_executed=cmd_exec,
            injected_env=injected_env,
            locks=list(spec.locks),
        )
    except subprocess.TimeoutExpired as exc:
        t1 = time.monotonic()
        return GateResult(
            id=spec.id,
            name=spec.name,
            tier=spec.tier,
            passed=False,
            returncode=124,
            duration_s=t1 - t0,
            started_monotonic=t0,
            finished_monotonic=t1,
            stdout=exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""),
            stderr=exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or ""),
            message=f"timed out after {spec.timeout_s}s",
            cmd_executed=cmd_exec,
            injected_env=injected_env,
            locks=list(spec.locks),
        )
    except OSError as exc:
        t1 = time.monotonic()
        return GateResult(
            id=spec.id,
            name=spec.name,
            tier=spec.tier,
            passed=False,
            returncode=127,
            duration_s=t1 - t0,
            started_monotonic=t0,
            finished_monotonic=t1,
            stderr=str(exc),
            message=f"os error: {exc}",
            cmd_executed=cmd_exec,
            injected_env=injected_env,
            locks=list(spec.locks),
        )
