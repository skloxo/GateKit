"""Unified registry for external single-binary builtin gate adapters."""
from __future__ import annotations

from typing import Any, Callable

EXTERNAL_BUILTINS = frozenset({"oxlint", "osv_scanner", "gitleaks", "lychee", "actionlint"})


def resolve_external_builtin(
    builtin: str,
    cfg: dict[str, Any],
    *,
    strict: bool,
) -> Callable[[Any], Any] | None:
    """Return a gate runner callable for external single-binary adapters, or None."""
    if builtin == "oxlint":
        from .oxlint_gate import run_oxlint_gate

        return lambda ctx: run_oxlint_gate(
            ctx.repo_root,
            targets=cfg.get("targets"),
            deny=cfg.get("deny"),
            allow=cfg.get("allow"),
            config_file=cfg.get("config_file"),
            strict=strict,
            timeout_s=float(cfg.get("timeout_s", 60.0)),
        )

    if builtin == "osv_scanner":
        from .osv_scanner_gate import run_osv_scanner_gate

        return lambda ctx: run_osv_scanner_gate(
            ctx.repo_root,
            lockfiles=cfg.get("lockfiles"),
            offline=bool(cfg.get("offline", False)),
            config_file=cfg.get("config_file"),
            strict=strict,
            timeout_s=float(cfg.get("timeout_s", 120.0)),
        )

    if builtin == "gitleaks":
        from .gitleaks_gate import run_gitleaks_gate

        return lambda ctx: run_gitleaks_gate(
            ctx.repo_root,
            mode=str(cfg.get("mode", "dir")),
            config_file=cfg.get("config_file"),
            strict=strict,
            timeout_s=float(cfg.get("timeout_s", 90.0)),
        )

    if builtin == "lychee":
        from .lychee_gate import run_lychee_gate

        return lambda ctx: run_lychee_gate(
            ctx.repo_root,
            targets=cfg.get("targets"),
            exclude=cfg.get("exclude"),
            offline=bool(cfg.get("offline", True)),
            strict=strict,
            timeout_s=float(cfg.get("timeout_s", 60.0)),
        )

    if builtin == "actionlint":
        from .actionlint_gate import run_actionlint_gate

        return lambda ctx: run_actionlint_gate(
            ctx.repo_root,
            targets=cfg.get("targets"),
            ignore=cfg.get("ignore"),
            strict=strict,
            timeout_s=float(cfg.get("timeout_s", 30.0)),
        )

    return None
