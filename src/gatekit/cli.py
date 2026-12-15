"""Unified CLI for GateKit: verify, release-check, drift-watch, audit, init, hook, doctor, stats."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

from . import get_version_info
from .self_update import check_and_refresh_gatekit
from .cli_commands import (
    _cmd_advise,
    _cmd_audit,
    _cmd_doctor,
    _cmd_drift_watch,
    _cmd_escape_sync,
    _cmd_feedback,
    _cmd_hook,
    _cmd_init,
    _cmd_release_check,
    _cmd_stats,
    _cmd_verify,
    _format_failure_log,
)


def _configure_stdio() -> None:
    if sys.platform == "win32":
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
            except Exception:
                pass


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
    parser.add_argument(
        "--no-auto-update",
        action="store_true",
        help="Skip pre-run GateKit latest-version check and refresh",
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
    p_ver.add_argument("--static-only", action="store_true", help="Run only static-tier gates (no QA stamp written)")
    p_ver.add_argument(
        "--only",
        action="append",
        default=[],
        help="Run only specific gate ID(s), comma-separated or repeatable (no QA stamp written)",
    )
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
    p_au.add_argument("--vulture", action="store_true", help="Include Vulture Python dead-code check")
    p_au.add_argument("--anti-fake-ui", action="store_true", help="Include bundled Anti-Fake-UI ast-grep ruleset")
    p_au.add_argument("--ruff", action="store_true", help="Include Ruff Python static syntax & undefined-name check")
    p_au.add_argument("--deptry", action="store_true", help="Include Deptry Python dependency hygiene check")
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
    p_st.add_argument("--metrics-path", default=None, help="Override primary metrics.jsonl path")
    p_st.add_argument(
        "--extra-metrics",
        action="append",
        default=[],
        help="Additional metrics.jsonl path(s) to merge (repeatable)",
    )
    p_st.add_argument(
        "--no-auto-discover",
        action="store_true",
        help="Disable automatic cross-environment (e.g. WSL2->Windows) metrics discovery",
    )
    p_st.add_argument(
        "--digest",
        action="store_true",
        help="Show actionable threshold alerts (low scores, frequent skips, migrate hotspots, latency regressions)",
    )
    p_st.add_argument("--json", action="store_true", help="Emit JSON output")
    p_st.set_defaults(func=_cmd_stats)

    # feedback (Agent 4-dimension rating ingestion)
    p_fb = sub.add_parser("feedback", help="Record Agent 4-dimension rating (recall/fp/smoothness) to telemetry")
    p_fb.add_argument("--project", required=True, help="Target project name")
    p_fb.add_argument("--recall", type=int, required=True, help="Recall score (1=worst..5=best)")
    p_fb.add_argument("--fp", type=int, default=0, help="False positive count (>=0, 0=best)")
    score_grp = p_fb.add_mutually_exclusive_group(required=True)
    score_grp.add_argument(
        "--smoothness",
        type=int,
        default=None,
        help="Usage smoothness score (1=bumpy..5=smooth, 5=best)",
    )
    score_grp.add_argument(
        "--friction",
        type=int,
        default=None,
        help="Legacy alias for --smoothness (1=worst..5=best; prefer --smoothness)",
    )
    p_fb.add_argument("--note", default="", help="Optional short feedback note")
    p_fb.add_argument("--escaped", default="", help="Optional escaped defect category/gate missed by GateKit")
    p_fb.add_argument("--metrics-path", default=None, help="Override metrics.jsonl path")
    p_fb.add_argument("--json", action="store_true", help="Emit JSON output")
    p_fb.set_defaults(func=_cmd_feedback)

    # advise (bidirectional governance recommendations)
    p_adv = sub.add_parser("advise", help="Inspect repo for cleanup, migrate-to-GK, and missing gate recommendations")
    p_adv.add_argument("--repo", default=".", help="Path to target repository")
    p_adv.add_argument("--manifest", default=None, help="Optional explicit gate_manifest.json path")
    p_adv.add_argument("--json", action="store_true", help="Emit JSON output")
    p_adv.set_defaults(func=_cmd_advise)

    # escape-sync (runtime GlitchTip/Sentry/JSONL escaped defect ingestion)
    p_esc = sub.add_parser("escape-sync", help="Sync unresolved runtime errors into GateKit escaped-defect telemetry")
    p_esc.add_argument("--project", required=True, help="Target project name")
    p_esc.add_argument("--repo", default=None, help="Optional repo path to load escape_sync.ignore_patterns from gate_manifest.json")
    p_esc.add_argument("--api-url", default=None, help="GlitchTip/Sentry issues REST API URL")
    p_esc.add_argument("--token-env", default="GLITCHTIP_API_TOKEN", help="Env var holding Bearer API token")
    p_esc.add_argument("--from-file", default=None, help="Local JSON array or JSONL file of runtime issues")
    p_esc.add_argument("--ignore-pattern", action="append", default=[], help="Regex pattern to ignore non-code runtime noise (repeatable)")
    p_esc.add_argument("--since-days", type=int, default=None, help="Ignore issues whose lastSeen timestamp is older than N days")
    p_esc.add_argument("--state-path", default=None, help="Override deduplication state JSON path")
    p_esc.add_argument("--metrics-path", default=None, help="Override metrics.jsonl path")
    p_esc.add_argument("--timeout", type=float, default=5.0, help="HTTP timeout in seconds (default: 5.0)")
    p_esc.add_argument("--dry-run", action="store_true", help="Preview new escaped defects without writing telemetry")
    p_esc.add_argument("--json", action="store_true", help="Emit JSON output")
    p_esc.set_defaults(func=_cmd_escape_sync)

    return parser


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = build_parser()
    raw_argv = list(sys.argv[1:]) if argv is None else list(argv)
    args = parser.parse_args(raw_argv)
    if not getattr(args, "no_auto_update", False):
        su = check_and_refresh_gatekit(command=args.command)
        if su.updated and su.message:
            print(f"[GK-UPDATE] {su.message}", file=sys.stderr)
        if su.reexec_needed:
            env = dict(os.environ, GATEKIT_SELF_UPDATED="1")
            res = subprocess.run([sys.executable, "-m", "gatekit", *raw_argv], env=env)
            return int(res.returncode)
    return int(args.func(args))


__all__ = ["_format_failure_log", "build_parser", "main"]


if __name__ == "__main__":
    sys.exit(main())
