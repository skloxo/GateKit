"""Declarative template builders for `gatekit init` scaffolding."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .manifest import validate_manifest

if TYPE_CHECKING:
    from .scaffold import DetectedProject


def build_manifest_template(det: DetectedProject) -> dict[str, Any]:
    """Build a validated declarative gate_manifest.json dict from detected stack."""
    domains: dict[str, list[str]] = {"docs_only": ["docs/**", "*.md"]}
    full_triggers: list[str] = ["gate_manifest.json", "sgconfig.yml", ".jscpd.json"]

    if det.has_python:
        be_globs = [f"{d}/**" for d in det.python_src_dirs] or (
            ["backend/**"] if det.backend_dir == "backend" else ["**/*.py"]
        )
        if det.pytest_dir:
            be_globs.append(f"{det.pytest_dir}/**")
        domains["backend"] = be_globs
        full_triggers.extend(["pyproject.toml", "requirements*.txt"])

    if det.has_node_ts:
        fe_globs = [f"{d}/**" for d in det.ts_src_dirs] or (
            ["frontend/**"] if det.frontend_dir == "frontend" else ["src/**"]
        )
        domains["frontend"] = fe_globs
        pkg_pat = "frontend/package*.json" if det.frontend_dir == "frontend" else "package*.json"
        full_triggers.extend([pkg_pat, "vite.config.*", "tsconfig*.json"])

    if det.has_go and not det.has_python:
        domains["backend"] = ["**/*.go"]
        full_triggers.extend(["go.mod", "go.sum"])

    code_domains = [d for d in ("backend", "frontend") if d in domains] or ["*"]
    all_scan_dirs = list(dict.fromkeys(det.python_src_dirs + det.ts_src_dirs))

    gates: list[dict[str, Any]] = [
        {
            "id": "secrets_guard",
            "name": "Secrets & .env Isolation Guard",
            "tier": "static",
            "domains": ["*"],
            "builtin": "secrets_guard",
            "config": {"scan_roots": all_scan_dirs or ["."]},
        },
        {
            "id": "code_bloat",
            "name": "Per-File Code Bloat Cap",
            "tier": "static",
            "domains": code_domains,
            "builtin": "code_bloat",
            "config": {
                "scan_dirs": all_scan_dirs or ["src"],
                "soft_limit": 200,
                "hard_cap": 300,
            },
        },
        {
            "id": "ast_grep",
            "name": "AST Anti-Hand-Roll Guard",
            "tier": "static",
            "domains": code_domains,
            "builtin": "ast_grep",
            "config": {"targets": all_scan_dirs or ["src"]},
        },
    ]

    if det.has_node_ts:
        if det.has_tsconfig:
            gates.append({
                "id": "tsc",
                "name": "TypeScript Type Check (tsc)",
                "tier": "static",
                "domains": ["frontend"],
                "cwd": det.frontend_dir,
                "cmd": ["npx", "--no-install", "tsc", "--noEmit"],
            })
        knip_cfg: dict[str, Any] = {}
        if det.frontend_dir != ".":
            knip_cfg["cwd"] = det.frontend_dir
        gates.append({
            "id": "knip",
            "name": "Knip Unused Code & Dependency Check",
            "tier": "static",
            "domains": ["frontend"],
            "builtin": "knip",
            "config": knip_cfg,
            "optional": True,
        })

    gates.append({
        "id": "jscpd",
        "name": "Code Duplication Ratchet (jscpd)",
        "tier": "static",
        "domains": code_domains,
        "builtin": "jscpd",
        "optional": True,
    })

    if det.pytest_dir:
        gates.append({
            "id": "pytest",
            "name": "Python Unit Tests",
            "tier": "heavy",
            "domains": ["backend"],
            "cwd": det.backend_dir,
            "cmd": ["python", "-m", "pytest", "-o", "addopts=", "-q", "--tb=short", "tests"],
            "locks": ["backend_runtime"],
            "isolated_pytest_cache": True,
            "auto_pytest_xdist": True,
        })

    raw = {
        "schema_version": 1,
        "project": {
            "name": det.name,
            "stack": det.stack,
            "version_file": det.version_file,
            "version_field": det.version_field,
            "tag_prefix": "v",
        },
        "domains": domains,
        "full_triggers": list(dict.fromkeys(full_triggers)),
        "gates": gates,
        "release": {
            "health_url": None,
            "version_field": "version",
            "require_clean_tree": True,
            "require_qa_stamp": True,
            "require_qa_stamp_max_age_s": 1800,
        },
    }
    validate_manifest(raw)
    return raw


def starter_ast_rule(det: DetectedProject) -> tuple[str, str]:
    if det.has_node_ts:
        return (
            "scripts/ast_rules/no-debugger-tsx.yml",
            "id: no-debugger-tsx\n"
            "language: tsx\n"
            "severity: error\n"
            "message: Remove leftover debugger statement before release.\n"
            "rule:\n"
            "  pattern: debugger\n",
        )
    return (
        "scripts/ast_rules/no-pdb-breakpoint.yml",
        "id: no-pdb-breakpoint\n"
        "language: python\n"
        "severity: error\n"
        "message: Remove leftover breakpoint() call before release.\n"
        "rule:\n"
        "  pattern: breakpoint($$$A)\n",
    )
