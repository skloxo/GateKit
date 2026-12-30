"""Secondary CLI ops command handlers (init / hook / doctor / stats / feedback / advise / escape-sync)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .advisor import analyze_project_governance
from .doctor import run_doctor
from .hook_installer import install_antigravity_hook, uninstall_antigravity_hook
from .metrics import compute_stats, format_stats_text, load_metrics, record_feedback
from .scaffold import scaffold_project
from .telemetry_digest import compute_digest, format_digest_text, record_advise_signals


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
    extra = list(getattr(args, "extra_metrics", None) or [])
    auto_disc = not bool(getattr(args, "no_auto_discover", False))
    records = load_metrics(
        args.metrics_path,
        project=args.project,
        days=args.days,
        extra_metrics_paths=extra,
        auto_discover=auto_disc,
    )
    if getattr(args, "digest", False):
        from .telemetry_scorecard import compute_objective_scorecard, format_scorecard_lines, load_failure_events

        digest = compute_digest(records)
        failures = load_failure_events(
            args.metrics_path,
            project=args.project,
            days=args.days,
            extra_metrics_paths=extra,
            auto_discover=auto_disc,
        )
        digest["scorecard"] = compute_objective_scorecard(records, digest, failures)
        if args.json:
            print(json.dumps(digest, ensure_ascii=False, indent=2))
        else:
            print(format_digest_text(digest) + "\n" + "\n".join(format_scorecard_lines(digest["scorecard"])))
        return 0
    stats = compute_stats(
        records,
        metrics_path=args.metrics_path,
        extra_metrics_paths=extra,
        auto_discover=auto_disc,
    )
    if args.json:
        print(json.dumps(stats, ensure_ascii=False, indent=2))
    else:
        print(format_stats_text(stats))
    return 0


def _cmd_feedback(args: argparse.Namespace) -> int:
    smoothness = args.smoothness if args.smoothness is not None else args.friction
    escaped = (getattr(args, "escaped", "") or "").strip()
    try:
        written = record_feedback(
            project=args.project,
            recall=args.recall,
            fp=args.fp,
            smoothness=smoothness,
            escaped=escaped,
            note=args.note or "",
            metrics_path=args.metrics_path,
        )
    except ValueError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1
    payload = {
        "recorded": written is not None,
        "path": str(written) if written else None,
        "project": args.project,
        "recall": args.recall,
        "fp": args.fp,
        "smoothness": smoothness,
        "friction": smoothness,
        "escaped": escaped,
        "note": (args.note or "").strip(),
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        esc_str = f" escaped={escaped}" if escaped else ""
        print(
            f">>> GateKit Feedback [{args.project}] "
            f"recall={args.recall}/5 fp={args.fp} smoothness={smoothness}/5{esc_str}"
        )
    return 0


def _cmd_advise(args: argparse.Namespace) -> int:
    report = analyze_project_governance(args.repo, manifest_path=args.manifest)
    record_advise_signals(
        project=report.project,
        stack=report.stack,
        items=[i.to_dict() for i in report.items],
    )
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(report.format_text())
    return 0


def _cmd_escape_sync(args: argparse.Namespace) -> int:
    from .escape_sync import run_escape_sync_cli

    return run_escape_sync_cli(args)
