"""Unified CLI for GateKit: verify, release-check, and drift-watch."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from . import get_version_info
from .audit_gates import run_project_audits
from .diff_classifier import classify_repo, select_gates_for_classification
from .doctor import run_doctor
from .hook_installer import install_antigravity_hook, uninstall_antigravity_hook
from .manifest import ManifestError, load_manifest, read_local_version
from .metrics import compute_stats, format_stats_text, load_metrics, record_metric
from .release_guard import drift_watch, verify_release_readiness
from .scaffold import scaffold_project
from .scheduler import run_gates_parallel
from .stamp import DEFAULT_SUMMARY_PATH, write_qa_stamp


def _configure_stdio() -> None:
    if sys.platform == "win32":
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
            except Exception:
                pass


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

    classification_dict: dict[str, Any] | None = None
    if args.full or args.strict:
        mode = "full"
        domains = sorted(manifest["domains"].keys()) or ["full"]
        reason = "forced_strict" if args.strict else "forced_full"
    elif args.docs_only:
        mode = docs_domain
        domains = [docs_domain]
        reason = "forced_docs_only"
    else:
        cls = classify_repo(
            repo,
            manifest,
            base_ref=args.base_ref,
            strict_release=bool(args.strict),
        )
        mode = cls.mode
        domains = cls.domains
        reason = cls.reason
        classification_dict = cls.to_dict()

    selected = select_gates_for_classification(
        manifest["gates"],
        mode=mode,
        domains=domains,
        include_optional=bool(args.include_optional),
    )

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

    static_dur = max((r.duration_s for r in sched.results if r.tier == "static" and not r.skipped), default=0.0)
    heavy_dur = max((r.duration_s for r in sched.results if r.tier == "heavy" and not r.skipped), default=0.0)
    skipped_n = len(sched.skipped_gates())
    failed_n = len(sched.failed_gates())
    record_metric(
        command="verify",
        project=proj["name"],
        mode=mode,
        passed=sched.all_passed,
        duration_s=sched.total_duration_s,
        static_duration_s=static_dur,
        heavy_duration_s=heavy_dur,
        gates_total=len(sched.results),
        gates_passed=len(sched.results) - failed_n - skipped_n,
        gates_failed=failed_n,
        gates_skipped=skipped_n,
    )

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
        print(
            f">>> {status}: {len(sched.results)} gate(s), "
            f"{len(sched.failed_gates())} failed, {len(sched.skipped_gates())} skipped "
            f"in {sched.total_duration_s:.2f}s"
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
        manifest=manifest,
        strict=bool(args.strict),
    )
    all_ok = all(r.passed for r in results)
    au_skipped = sum(1 for r in results if r.skipped)
    au_failed = sum(1 for r in results if not r.passed and not r.skipped)
    au_total = len(results)
    record_metric(
        command="audit",
        project=manifest["project"]["name"] if manifest else repo.name,
        mode="strict" if args.strict else "default",
        passed=all_ok,
        duration_s=sum(r.duration_s for r in results if not r.skipped),
        gates_total=au_total,
        gates_passed=au_total - au_failed - au_skipped,
        gates_failed=au_failed,
        gates_skipped=au_skipped,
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


def _cmd_init(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    try:
        res = scaffold_project(
            repo,
            stack=args.stack,
            name=args.name,
            force=bool(args.force),
            include_audit_configs=not bool(args.no_audit_configs),
            dry_run=bool(args.dry_run),
        )
    except ValueError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
    else:
        mode_tag = " (dry-run)" if res.dry_run else ""
        print(f">>> GateKit Init [{res.detected.name}] stack={res.detected.stack}{mode_tag}")
        for f in res.created:
            print(f"  [CREATE] {f}")
        for f in res.skipped:
            print(f"  [SKIP]   {f} (already exists)")
    return 0


def _cmd_hook(args: argparse.Namespace) -> int:
    if args.hook_action == "install":
        res = install_antigravity_hook(gemini_config_dir=args.config_dir)
    else:
        res = uninstall_antigravity_hook(gemini_config_dir=args.config_dir)
    if args.json:
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
    else:
        tag = "PASS" if res.dry_run_passed else "FAIL"
        print(f">>> GateKit Hook [{res.action}] [{tag}] {res.plugin_dir} ({res.message})")
    return 0 if res.dry_run_passed else 1


def _cmd_doctor(args: argparse.Namespace) -> int:
    rep = run_doctor(args.repo, projects_json_path=args.projects)
    if args.json:
        print(json.dumps(rep.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(rep.format_text())
    passed = rep.strict_ok if args.strict else rep.ok
    return 0 if passed else 1


def _cmd_stats(args: argparse.Namespace) -> int:
    records = load_metrics(args.metrics_path, project=args.project, days=args.days)
    stats = compute_stats(records, metrics_path=args.metrics_path)
    if args.json:
        print(json.dumps(stats, ensure_ascii=False, indent=2))
    else:
        print(format_stats_text(stats))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gatekit",
        description="Universal Cross-Project Smart Gate & Release Guard Engine",
    )
    parser.add_argument(
        "-V", "--version",
        action="version",
        version=f"gatekit {get_version_info()}",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # verify
    p_ver = sub.add_parser("verify", help="Run smart diff-routed or full quality gates")
    p_ver.add_argument("--repo", default=".", help="Path to target git repository")
    p_ver.add_argument("--manifest", default=None, help="Optional explicit gate_manifest.json path")
    mode_grp = p_ver.add_mutually_exclusive_group()
    mode_grp.add_argument("--auto", action="store_true", help="Auto-route domains from 4-source git diff (default)")
    mode_grp.add_argument("--full", action="store_true", help="Force full gate suite")
    mode_grp.add_argument("--docs-only", action="store_true", help="Force docs_only gate subset")
    p_ver.add_argument("--strict", action="store_true", help="Strict full verification")
    p_ver.add_argument("--serial", action="store_true", help="Execute all gates serially (max_workers=1)")
    p_ver.add_argument("--no-fail-fast", action="store_true", help="Continue heavy gates after static failure")
    p_ver.add_argument("--base-ref", default=None, help="Explicit git base ref for --auto diff")
    p_ver.add_argument("--max-workers", type=int, default=None, help="Max concurrent workers")
    p_ver.add_argument("--include-optional", action="store_true", help="Include optional e2e/perf gates")
    p_ver.add_argument("-v", "--verbose", action="store_true", help="Print full stdout/stderr for failed gates")
    p_ver.add_argument("--json", action="store_true", help="Emit JSON output")
    p_ver.set_defaults(func=_cmd_verify)

    # release-check
    p_rel = sub.add_parser("release-check", help="Validate dirty tree, live health, QA stamp, and --docs-only guard")
    p_rel.add_argument("--repo", default=".", help="Path to target git repository")
    p_rel.add_argument("--manifest", default=None, help="Optional explicit gate_manifest.json path")
    p_rel.add_argument("--docs-only", action="store_true", help="Assert 100% of changes since live tag are docs_only")
    p_rel.add_argument("--allow-dirty", action="store_true", help="Bypass clean working tree requirement")
    p_rel.add_argument("--offline-ok", action="store_true", help="Allow unreachable live health endpoint")
    p_rel.add_argument("--skip-stamp-check", action="store_true", help="Emergency bypass of QA stamp check")
    p_rel.add_argument("--json", action="store_true", help="Emit JSON output")
    p_rel.set_defaults(func=_cmd_release_check)

    # drift-watch
    p_dr = sub.add_parser("drift-watch", help="Check all registered projects for unreleased local changes")
    p_dr.add_argument("--projects", default=None, help="Path to projects.json registry")
    p_dr.add_argument("--fail-on-drift", action="store_true", help="Exit 2 when any project has drift")
    p_dr.add_argument("--timeout", type=float, default=5.0, help="Health endpoint HTTP timeout in seconds")
    p_dr.add_argument("--json", action="store_true", help="Emit JSON output")
    p_dr.set_defaults(func=_cmd_drift_watch)

    # audit (GateKit 2.0: ast-grep + SHACL + Knip + jscpd)
    p_au = sub.add_parser("audit", help="Run universal ast-grep, SHACL, Knip, and jscpd audit gates")
    p_au.add_argument("--repo", default=".", help="Path to target project directory")
    p_au.add_argument("--manifest", default=None, help="Optional explicit gate_manifest.json path")
    p_au.add_argument("--data-ttl", default=None, help="Optional RDF data.ttl for SHACL validation")
    p_au.add_argument("--shapes-ttl", default=None, help="Optional SHACL shapes.ttl")
    p_au.add_argument("--knip", action="store_true", help="Include Knip unused code/dependency check")
    p_au.add_argument("--jscpd", action="store_true", help="Include jscpd duplication ratchet check")
    p_au.add_argument("--strict", action="store_true", help="Fail instead of skipping when tools or configs are missing")
    p_au.add_argument("--json", action="store_true", help="Emit JSON output")
    p_au.set_defaults(func=_cmd_audit)

    # init (project scaffolder)
    p_in = sub.add_parser("init", help="Auto-detect project stack and scaffold GateKit configs")
    p_in.add_argument("--repo", default=".", help="Path to target project directory")
    p_in.add_argument("--stack", default=None, help="Override detected stack (pure_python/node_ts_vite/fullstack_python_vite/go_docker/custom)")
    p_in.add_argument("--name", default=None, help="Override project name")
    p_in.add_argument("--force", action="store_true", help="Overwrite existing config files")
    p_in.add_argument("--no-audit-configs", action="store_true", help="Only create gate_manifest.json")
    p_in.add_argument("--dry-run", action="store_true", help="Preview files without writing")
    p_in.add_argument("--json", action="store_true", help="Emit JSON output")
    p_in.set_defaults(func=_cmd_init)

    # hook (Antigravity PostToolUse + PreInvocation installer)
    p_hk = sub.add_parser("hook", help="Install or uninstall GateKit Fail-Open Antigravity AST guard hook")
    p_hk.add_argument("hook_action", choices=["install", "uninstall"], help="Install or uninstall hook plugin")
    p_hk.add_argument("--config-dir", default=None, help="Override Antigravity config dir (default: ~/.gemini/config)")
    p_hk.add_argument("--json", action="store_true", help="Emit JSON output")
    p_hk.set_defaults(func=_cmd_hook)

    # doctor (environment & external dependency diagnostics)
    p_doc = sub.add_parser("doctor", help="Check Python, git, projects.json, ast-grep, SHACL, knip, jscpd, and hook readiness")
    p_doc.add_argument("--repo", default=".", help="Path to target repository")
    p_doc.add_argument("--projects", default=None, help="Optional explicit projects.json path")
    p_doc.add_argument("--strict", action="store_true", help="Exit 1 if any optional dependency is missing")
    p_doc.add_argument("--json", action="store_true", help="Emit JSON output")
    p_doc.set_defaults(func=_cmd_doctor)

    # stats (local telemetry summary)
    p_st = sub.add_parser("stats", help="Summarize local GateKit telemetry (P50/P95 latency & pass rate)")
    p_st.add_argument("--project", default=None, help="Filter by project name")
    p_st.add_argument("--days", type=int, default=None, help="Filter to last N days")
    p_st.add_argument("--metrics-path", default=None, help="Override metrics.jsonl path")
    p_st.add_argument("--json", action="store_true", help="Emit JSON output")
    p_st.set_defaults(func=_cmd_stats)

    return parser


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
