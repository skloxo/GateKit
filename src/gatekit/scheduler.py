"""Resource-lock-aware parallel DAG scheduler with pytest/Hypothesis tmp isolation and Fail-Fast (C4)."""

from __future__ import annotations

import shutil
import tempfile
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .gate_runner import (
    TIER_ORDER,
    GateResult,
    GateRunContext,
    GateSpec,
    _build_gate_runtime,
    _execute_single_gate,
    default_max_workers,
    recommended_pytest_workers,
)

__all__ = [
    "TIER_ORDER",
    "GateRunContext",
    "GateSpec",
    "GateResult",
    "ScheduleResult",
    "recommended_pytest_workers",
    "default_max_workers",
    "run_gates_parallel",
    "_build_gate_runtime",
    "_execute_single_gate",
]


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
    xdist_count = sum(1 for s in tier_specs if s.auto_pytest_xdist or s.xdist_workers == "auto")
    concurrent_xdist_gates = max(1, min(max_workers, xdist_count))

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
                    fut = pool.submit(
                        _execute_single_gate,
                        spec,
                        repo_root,
                        tmp_root,
                        concurrent_xdist_gates=concurrent_xdist_gates,
                    )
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
