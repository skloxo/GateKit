"""CLI command handlers for GateKit."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from . import get_version_info
from .advisor import analyze_project_governance
from .audit_gates import run_project_audits
from .telemetry_digest import (
    compute_digest,
    extract_rule_hits,
    format_digest_text,
    record_advise_signals,
    record_failure_event,
    record_schedule_metric,
)
from .diff_classifier import (
    classify_repo,
    filter_gates_by_selection,
    parse_only_gate_ids,
    select_gates_for_classification,
)
from .doctor import run_doctor
from .hook_installer import install_antigravity_hook, uninstall_antigravity_hook
from .manifest import ManifestError, load_manifest, read_local_version
from .metrics import compute_stats, format_stats_text, load_metrics, record_feedback, record_metric
from .release_guard import drift_watch, verify_release_readiness
from .scaffold import scaffold_project
from .scheduler import run_gates_parallel
from .stamp import DEFAULT_SUMMARY_PATH, write_qa_stamp


def _format_failure_log(
    r: Any,
    *,
    verbose: bool = False,
    max_lines: int = 20,
    max_chars: int = 800,
) -> list[str]:
    """Format stdout/stderr tail (or full output with --verbose) for a failed gate."""
    chunks: list[str] = []
    out = (getattr(r, "stdout", "") or "").strip()
    err = (getattr(r, "stderr", "") or "").strip()
    if out:
        chunks.append(out)
    if err:
        chunks.append(err)
    if not chunks:
        det = getattr(r, "details", None)
        if isinstance(det, dict):
            raw_items = det.get("details") or det.get("violations")
            if isinstance(raw_items, list) and raw_items:
                chunks.append("\n".join(str(item) for item in raw_items))
            elif isinstance(raw_items, str) and raw_items.strip():
                chunks.append(raw_items.strip())
    combined = "\n".join(chunks).strip()
    if not combined:
        return []
    lines = combined.splitlines()
    if verbose:
        return [f"    | {line}" for line in lines]

    truncated = False
    if len(lines) > max_lines:
        lines = lines[-max_lines:]
        truncated = True
    joined = "\n".join(lines)
    if len(joined) > max_chars:
        joined = joined[-max_chars:]
        lines = joined.splitlines()
        truncated = True
    formatted = [f"    | {line}" for line in lines]
    if truncated:
        formatted.insert(0, "    ... (showing tail; pass --verbose for full output)")
    return formatted


def _cmd_verify(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    try:
        manifest = load_manifest(repo, args.manifest)
    except ManifestError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1

    proj = manifest["project"]
    docs_domain = manifest["release"].get("docs_only_deploy_allowlist_domain", "docs_only")

    only_ids = parse_only_gate_ids(getattr(args, "only", None))
    static_only = bool(getattr(args, "static_only", False))
    is_filtered = bool(only_ids or static_only)

    classification_dict: dict[str, Any] | None = None
    if only_ids and not (args.full or args.strict or args.docs_only):
        mode, domains, reason = "only", ["only"], f"filtered_only:{','.join(only_ids)}"
        selected = []
    else:
        if args.full or args.strict:
            mode = "full"
            domains = sorted(manifest["domains"].keys()) or ["full"]
            reason = "forced_strict" if args.strict else "forced_full"
        elif args.docs_only:
            mode, domains, reason = docs_domain, [docs_domain], "forced_docs_only"
        else:
            cls = classify_repo(repo, manifest, base_ref=args.base_ref, strict_release=bool(args.strict))
            mode, domains, reason, classification_dict = cls.mode, cls.domains, cls.reason, cls.to_dict()
        selected = select_gates_for_classification(
            manifest["gates"], mode=mode, domains=domains, include_optional=bool(args.include_optional)
        )

    try:
        selected = filter_gates_by_selection(
            manifest["gates"], selected, only_ids=only_ids, static_only=static_only
        )
    except ValueError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1
    if static_only:
        mode = "static_only" if not only_ids else f"{mode}:static_only"
        reason = f"{reason}:static_only"

    sched = run_gates_parallel(
        selected,
        repo,
        max_workers=args.max_workers,
        serial=bool(args.serial),
        no_fail_fast=bool(args.no_fail_fast),
        strict=bool(args.strict),
    )

    local_ver = read_local_version(
        repo,
        version_file=proj["version_file"],
        version_field=proj["version_field"],
    ) or ""
    summary_path = proj.get("summary_path", DEFAULT_SUMMARY_PATH)

    stamp_dict: dict[str, Any] | None = None
    if not is_filtered:
        try:
            stamp_dict = write_qa_stamp(
                repo,
                mode=mode,
                domains=domains,
                all_passed=sched.all_passed,
                version=local_ver,
                summary_path=summary_path,
                extra={
                    "project": proj["name"],
                    "gatekit_version": get_version_info(),
                    "gatekit_run": sched.to_dict(),
                },
            )
        except Exception as exc:
            print(f"[WARN] Could not write QA stamp: {exc}", file=sys.stderr)

    skipped_n = len(sched.skipped_gates())
    failed_n = len(sched.failed_gates())
    record_schedule_metric(sched, project=proj["name"], mode=mode, command="verify")

    if args.json:
        payload = {
            "mode": mode,
            "domains": domains,
            "reason": reason,
            "classification": classification_dict,
            "schedule": sched.to_dict(),
            "qa_stamp": stamp_dict,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f">>> GateKit Verify [{proj['name']}] mode={mode} domains={domains} ({reason})")
        for r in sched.results:
            tag = "SKIP" if r.skipped else ("PASS" if r.passed else "FAIL")
            extra_msg = f" ({r.skip_reason or r.message})" if (r.skipped or not r.passed) else ""
            print(f"  [{tag}] {r.id} [{r.tier}] {r.duration_s:.2f}s{extra_msg}")
            if not r.passed and not r.skipped:
                for line in _format_failure_log(r, verbose=bool(getattr(args, "verbose", False))):
                    print(line)
        status = "SUCCESS" if sched.all_passed else "FAILED"
        passed_n = len(sched.results) - failed_n - skipped_n
        stamp_fp = str((stamp_dict or {}).get("tree_fingerprint") or "-")[:8]
        gk_tag = "PASS" if sched.all_passed else "FAIL"
        print(
            f">>> {status}: {len(sched.results)} gate(s), "
            f"{len(sched.failed_gates())} failed, {len(sched.skipped_gates())} skipped "
            f"in {sched.total_duration_s:.2f}s"
        )
        print(
            f"[GK-PROOF] {proj['name']} v{local_ver or '-'} | mode={mode} | "
            f"{gk_tag} {passed_n}/{len(sched.results)} | {sched.total_duration_s:.2f}s | stamp={stamp_fp}"
        )
        print(
            f"[GK-RATE] gatekit feedback --project {proj['name']} --recall <1-5> --fp <N> --smoothness <1-5> --note \"...\"  # (5=best)"
        )
    return 0 if sched.all_passed else 1


def _cmd_release_check(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    try:
        manifest = load_manifest(repo, args.manifest)
    except ManifestError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1

    t0 = time.perf_counter()
    res = verify_release_readiness(
        repo,
        manifest,
        docs_only=bool(args.docs_only),
        allow_dirty=bool(args.allow_dirty),
        offline_ok=bool(args.offline_ok),
        skip_stamp_check=bool(args.skip_stamp_check),
    )
    dt = time.perf_counter() - t0
    rel_mode = res.classification.mode if res.classification else ("docs_only" if args.docs_only else "-")
    record_metric(
        command="release-check",
        project=manifest["project"]["name"],
        mode=rel_mode,
        passed=res.ok,
        duration_s=dt,
    )

    if args.json:
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
    else:
        proj_name = manifest["project"]["name"]
        print(
            f">>> GateKit Release Check [{proj_name}] "
            f"local={res.local_version or '-'} live={res.live_version or '-'} base={res.base_ref or '-'}"
        )
        for w in res.warnings:
            print(f"  [WARN] {w}")
        for e in res.errors:
            print(f"  [FAIL] {e}")
        if res.ok:
            mode = res.classification.mode if res.classification else "-"
            print(f"  [PASS] Release readiness verified (classified mode={mode})")
        gk_tag = "PASS" if res.ok else "FAIL"
        print(
            f"[GK-PROOF] {proj_name} v{res.local_version or '-'} | release-check | "
            f"{gk_tag} | base={res.base_ref or '-'}"
        )
        print(
            f"[GK-RATE] gatekit feedback --project {proj_name} --recall <1-5> --fp <N> --smoothness <1-5> --note \"...\"  # (5=best)"
        )
    return 0 if res.ok else 1


def _cmd_drift_watch(args: argparse.Namespace) -> int:
    report = drift_watch(args.projects, timeout_s=float(args.timeout))
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(report.format_text())
    if args.fail_on_drift and report.any_drift:
        return 2
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    manifest: dict[str, Any] | None = None
    if args.manifest is not None:
        try:
            manifest = load_manifest(repo, args.manifest)
        except ManifestError as exc:
            print(f"[FAIL] {exc}", file=sys.stderr)
            return 1
    elif (repo / "gate_manifest.json").is_file():
        try:
            manifest = load_manifest(repo)
        except ManifestError as exc:
            print(f"[FAIL] {exc}", file=sys.stderr)
            return 1

    data_ttl = Path(args.data_ttl).resolve() if args.data_ttl else None
    shapes_ttl = Path(args.shapes_ttl).resolve() if args.shapes_ttl else None
    results = run_project_audits(
        repo,
        data_ttl=data_ttl,
        shapes_ttl=shapes_ttl,
        include_jscpd=bool(args.jscpd),
        include_knip=bool(args.knip),
        include_vulture=bool(getattr(args, "vulture", False)),
        include_anti_fake_ui=bool(getattr(args, "anti_fake_ui", False)),
        include_ruff=bool(getattr(args, "ruff", False)),
        include_deptry=bool(getattr(args, "deptry", False)),
        manifest=manifest,
        strict=bool(args.strict),
    )
    all_ok = all(r.passed for r in results)
    au_skipped = sum(1 for r in results if r.skipped)
    au_failed = sum(1 for r in results if not r.passed and not r.skipped)
    au_total = len(results)
    au_proj = manifest["project"]["name"] if manifest else repo.name
    au_rule_hits: dict[str, int] = {}
    for r in results:
        for rk, rv in extract_rule_hits(r.details).items():
            au_rule_hits[rk] = au_rule_hits.get(rk, 0) + rv
        if not r.passed and not r.skipped:
            record_failure_event(
                project=au_proj,
                command="audit",
                gate_id=r.gate,
                message=r.summary,
                snippet="\n".join(r.details[:5]),
            )
    record_metric(
        command="audit",
        project=au_proj,
        mode="strict" if args.strict else "default",
        passed=all_ok,
        duration_s=sum(r.duration_s for r in results if not r.skipped),
        gates_total=au_total,
        gates_passed=au_total - au_failed - au_skipped,
        gates_failed=au_failed,
        gates_skipped=au_skipped,
        failed_gates=[r.gate for r in results if not r.passed and not r.skipped],
        skipped_gates=[r.gate for r in results if r.skipped],
        skip_reasons={r.gate: r.skip_reason for r in results if r.skipped and r.skip_reason} or None,
        gate_durations={r.gate: r.duration_s for r in results if not r.skipped} or None,
        rule_hits=au_rule_hits or None,
    )
    if args.json:
        print(json.dumps({"passed": all_ok, "gates": [r.to_dict() for r in results]}, ensure_ascii=False, indent=2))
    else:
        print(f">>> GateKit Audit [{repo.name}]")
        for r in results:
            tag = "SKIP" if r.skipped else ("PASS" if r.passed else "FAIL")
            print(f"  [{tag}] {r.gate} {r.duration_s:.3f}s ({r.skip_reason or r.summary})")
            for d in r.details[:5]:
                print(f"       {d}")
    return 0 if all_ok else 1


from .cli_ops_commands import (  # noqa: F401
    _cmd_advise,
    _cmd_doctor,
    _cmd_escape_sync,
    _cmd_feedback,
    _cmd_hook,
    _cmd_init,
    _cmd_stats,
)
