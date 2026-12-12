"""Resource-lock-aware parallel DAG scheduler with pytest/Hypothesis tmp isolation and Fail-Fast (C4)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

TIER_ORDER = ("static", "heavy", "e2e", "perf")


def recommended_pytest_workers(parallel: bool = True) -> int:
    """Throttle pytest-xdist workers under parallel gate execution to avoid Windows CPU thrashing."""
    cpus = os.cpu_count() or 4
    if parallel:
        return max(2, cpus // 2)
    return max(1, cpus)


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


@dataclass
class ScheduleResult:
    """Aggregated outcome of a scheduled gate run."""

    all_passed: bool
    results: list[GateResult]
    total_duration_s: float
    fail_fast_triggered: bool = False
    tmp_root_cleaned: bool = True

    def failed_gates(self) -> list[GateResult]:
        return [r for r in self.results if not r.passed and not r.skipped]

    def skipped_gates(self) -> list[GateResult]:
        return [r for r in self.results if r.skipped]

    def to_dict(self) -> dict[str, Any]:
        return {
            "all_passed": self.all_passed,
            "total_duration_s": round(self.total_duration_s, 3),
            "fail_fast_triggered": self.fail_fast_triggered,
            "results": [r.to_dict() for r in self.results],
        }


def _validate_dag(specs: list[GateSpec]) -> None:
    by_id = {s.id: s for s in specs}
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done

    def dfs(gid: str, path: list[str]) -> None:
        st = state.get(gid, 0)
        if st == 1:
            raise ValueError(f"Cyclic gate dependency detected: {' -> '.join(path + [gid])}")
        if st == 2:
            return
        state[gid] = 1
        for dep in by_id[gid].depends_on:
            if dep in by_id:
                dfs(dep, path + [gid])
        state[gid] = 2

    for s in specs:
        dfs(s.id, [])


def _resolve_executable(cmd0: str) -> str:
    if cmd0 in ("python", "python3"):
        return sys.executable
    resolved = shutil.which(cmd0)
    return resolved if resolved else cmd0


def _build_gate_runtime(
    spec: GateSpec,
    repo_root: Path,
    tmp_root: Path,
) -> tuple[GateRunContext, list[str] | None, dict[str, str]]:
    safe_id = re.sub(r"[^a-zA-Z0-9_.-]+", "_", spec.id)
    gate_cwd = Path(spec.cwd)
    if not gate_cwd.is_absolute():
        gate_cwd = (repo_root / gate_cwd).resolve()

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


def _execute_single_gate(spec: GateSpec, repo_root: Path, tmp_root: Path) -> GateResult:
    ctx, cmd_exec, injected_env = _build_gate_runtime(spec, repo_root, tmp_root)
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


def _run_tier_dag(
    tier_specs: list[GateSpec],
    completed: dict[str, GateResult],
    scheduled_ids: set[str],
    repo_root: Path,
    tmp_root: Path,
    *,
    max_workers: int,
    no_fail_fast: bool,
) -> None:
    if not tier_specs:
        return

    pending: list[GateSpec] = list(tier_specs)
    running: dict[Future[GateResult], GateSpec] = {}
    active_locks: set[str] = set()

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        while pending or running:
            progressed = False
            still_pending: list[GateSpec] = []

            for spec in pending:
                relevant_deps = [d for d in spec.depends_on if d in scheduled_ids]
                if not all(d in completed for d in relevant_deps):
                    still_pending.append(spec)
                    continue

                failed_deps = [d for d in relevant_deps if not completed[d].passed]
                if failed_deps and not no_fail_fast:
                    completed[spec.id] = GateResult(
                        id=spec.id,
                        name=spec.name,
                        tier=spec.tier,
                        passed=False,
                        skipped=True,
                        skip_reason=f"dependency_failed:{','.join(failed_deps)}",
                        message=f"skipped due to failed dependency: {', '.join(failed_deps)}",
                        locks=list(spec.locks),
                    )
                    progressed = True
                    continue

                gate_locks = set(spec.locks)
                if len(running) < max_workers and gate_locks.isdisjoint(active_locks):
                    active_locks.update(gate_locks)
                    fut = pool.submit(_execute_single_gate, spec, repo_root, tmp_root)
                    running[fut] = spec
                    progressed = True
                else:
                    still_pending.append(spec)

            pending = still_pending

            if running:
                done, _ = wait(list(running.keys()), return_when=FIRST_COMPLETED)
                for fut in done:
                    spec = running.pop(fut)
                    active_locks.difference_update(spec.locks)
                    completed[spec.id] = fut.result()
            elif pending and not progressed:
                # Defensive guard against cross-tier unsatisfied dependencies
                for spec in pending:
                    completed[spec.id] = GateResult(
                        id=spec.id,
                        name=spec.name,
                        tier=spec.tier,
                        passed=False,
                        skipped=True,
                        skip_reason="unsatisfied_dependencies",
                        message="skipped: dependencies could not be scheduled in current tier",
                        locks=list(spec.locks),
                    )
                break


def _cleanup_tmp_dir(tmp_root: Path) -> bool:
    for delay in (0.0, 0.05, 0.15):
        if delay:
            time.sleep(delay)
        try:
            shutil.rmtree(tmp_root)
            return True
        except FileNotFoundError:
            return True
        except OSError:
            continue
    shutil.rmtree(tmp_root, ignore_errors=True)
    return not tmp_root.exists()


def run_gates_parallel(
    gates: list[GateSpec | dict[str, Any]],
    repo_root: str | Path,
    *,
    max_workers: int | None = None,
    serial: bool = False,
    no_fail_fast: bool = False,
    strict: bool = False,
) -> ScheduleResult:
    """Execute gates with tier ordering, Fail-Fast on static failure, DAG deps, and resource locks."""
    root = Path(repo_root).resolve()
    specs: list[GateSpec] = [
        g if isinstance(g, GateSpec) else GateSpec.from_dict(g, strict=strict) for g in gates
    ]
    _validate_dag(specs)

    effective_workers = 1 if serial else max(1, int(max_workers or default_max_workers()))
    scheduled_ids = {s.id for s in specs}

    # Group by tier preserving canonical tier ordering
    tiers_present: list[str] = [t for t in TIER_ORDER if any(s.tier == t for s in specs)]
    for s in specs:
        if s.tier not in tiers_present:
            tiers_present.append(s.tier)

    tmp_root = Path(tempfile.mkdtemp(prefix="gatekit_"))
    t_start = time.monotonic()
    completed: dict[str, GateResult] = {}
    fail_fast_triggered = False

    try:
        for tier in tiers_present:
            tier_specs = [s for s in specs if s.tier == tier]
            if fail_fast_triggered:
                for spec in tier_specs:
                    completed[spec.id] = GateResult(
                        id=spec.id,
                        name=spec.name,
                        tier=spec.tier,
                        passed=False,
                        skipped=True,
                        skip_reason="fail_fast_static_failed",
                        message="skipped by fail-fast after static tier failure",
                        locks=list(spec.locks),
                    )
                continue

            _run_tier_dag(
                tier_specs,
                completed,
                scheduled_ids,
                root,
                tmp_root,
                max_workers=effective_workers,
                no_fail_fast=no_fail_fast,
            )

            if tier == "static" and not no_fail_fast:
                static_failed = any(
                    not completed[s.id].passed for s in tier_specs if s.id in completed
                )
                if static_failed:
                    fail_fast_triggered = True
    finally:
        cleaned = _cleanup_tmp_dir(tmp_root)

    ordered_results = [completed[s.id] for s in specs if s.id in completed]
    all_passed = all(r.passed for r in ordered_results)
    total_duration = time.monotonic() - t_start

    return ScheduleResult(
        all_passed=all_passed,
        results=ordered_results,
        total_duration_s=total_duration,
        fail_fast_triggered=fail_fast_triggered,
        tmp_root_cleaned=cleaned,
    )
