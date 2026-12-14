"""Zero-dependency project stack detector and declarative config scaffolder (`gatekit init`)."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .manifest import SUPPORTED_STACKS, validate_manifest

_SKIP_TOP_DIRS = frozenset({
    ".git", ".venv", "venv", "node_modules", "dist", "build", "__pycache__",
    "tests", "test", "test_data", "scripts", "script", "scratch", "docs",
    "assets", "public", "reports", "archive", "third_party", "upstream-ref",
    "evals", "benchmark", "examples", "wheels",
})


@dataclass
class DetectedProject:
    name: str
    stack: str
    has_python: bool
    has_node_ts: bool
    has_go: bool
    backend_dir: str
    frontend_dir: str
    version_file: str
    version_field: str
    python_src_dirs: list[str] = field(default_factory=list)
    ts_src_dirs: list[str] = field(default_factory=list)
    pytest_dir: str | None = None
    has_tsconfig: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class InitResult:
    repo: str
    detected: DetectedProject
    created: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    dry_run: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo": self.repo,
            "detected": self.detected.to_dict(),
            "created": list(self.created),
            "skipped": list(self.skipped),
            "dry_run": self.dry_run,
        }


def _dir_has_suffix(directory: Path, suffixes: tuple[str, ...], max_scan: int = 80) -> bool:
    if not directory.is_dir():
        return False
    for idx, p in enumerate(directory.rglob("*")):
        if idx >= max_scan:
            break
        if p.is_file() and p.suffix.lower() in suffixes:
            return True
    return False


def _package_json_is_code_project(pkg_path: Path) -> bool:
    try:
        data = json.loads(pkg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return True
    if not isinstance(data, dict):
        return False
    return bool(data.get("dependencies") or data.get("devDependencies") or data.get("scripts"))


def detect_project_stack(
    repo_root: str | Path,
    *,
    stack_override: str | None = None,
    name_override: str | None = None,
) -> DetectedProject:
    """Inspect a repository directory and infer stack, source roots, and version SSOT."""
    root = Path(repo_root).resolve()

    has_backend_sub = (root / "backend").is_dir() and any(
        (root / "backend" / f).exists() for f in ("app", "pyproject.toml", "requirements.txt")
    )
    has_frontend_sub = (root / "frontend" / "package.json").is_file()

    has_python = has_backend_sub or any(
        (root / f).is_file() for f in ("pyproject.toml", "requirements.txt", "setup.py")
    )
    has_node_markers = any(
        (root / f).is_file() for f in ("tsconfig.json", "vite.config.ts", "vite.config.js")
    )
    has_root_pkg = (root / "package.json").is_file()
    has_root_ts_src = (root / "src").is_dir() and _dir_has_suffix(root / "src", (".ts", ".tsx", ".js", ".jsx"))
    has_node_ts = has_frontend_sub or has_node_markers or has_root_ts_src or (
        has_root_pkg and _package_json_is_code_project(root / "package.json")
    )
    has_go = (root / "go.mod").is_file()

    if stack_override:
        if stack_override not in SUPPORTED_STACKS:
            raise ValueError(f"Unsupported stack: {stack_override!r}")
        stack = stack_override
        if stack == "pure_python":
            has_python, has_node_ts, has_go = True, False, False
        elif stack == "node_ts_vite":
            has_python, has_node_ts, has_go = False, True, False
        elif stack == "go_docker":
            has_python, has_node_ts, has_go = False, False, True
        elif stack == "fullstack_python_vite":
            has_python, has_node_ts = True, True
    elif has_python and has_node_ts:
        stack = "fullstack_python_vite"
    elif has_python:
        stack = "pure_python"
    elif has_node_ts:
        stack = "node_ts_vite"
    elif has_go:
        stack = "go_docker"
    else:
        stack = "custom"

    backend_dir = "backend" if has_backend_sub else "."
    frontend_dir = "frontend" if has_frontend_sub else "."
    fe_root = (root / frontend_dir) if frontend_dir != "." else root
    has_tsconfig = (fe_root / "tsconfig.json").is_file()

    # Version SSOT detection
    if (root / "version.json").is_file():
        version_file, version_field = "version.json", "version"
    elif (root / "pyproject.toml").is_file():
        version_file, version_field = "pyproject.toml", "project.version"
    elif (root / "package.json").is_file():
        version_file, version_field = "package.json", "version"
    elif (root / "frontend" / "package.json").is_file():
        version_file, version_field = "frontend/package.json", "version"
    else:
        version_file, version_field = "version.json", "version"

    # Python source dirs
    py_dirs: list[str] = []
    if has_python:
        for cand in ("backend/app", "app"):
            if (root / cand).is_dir():
                py_dirs.append(cand)
        if (root / "src").is_dir() and _dir_has_suffix(root / "src", (".py",)):
            py_dirs.append("src")
        if not py_dirs:
            for child in sorted(root.iterdir()):
                if (
                    child.is_dir()
                    and not child.name.startswith(".")
                    and child.name not in _SKIP_TOP_DIRS
                    and not child.name.endswith(".egg-info")
                    and (child / "__init__.py").is_file()
                ):
                    py_dirs.append(child.name)
                    if len(py_dirs) >= 5:
                        break

    # TS/JS source dirs
    ts_dirs: list[str] = []
    if has_node_ts:
        for cand in ("frontend/src", "src"):
            if (root / cand).is_dir() and _dir_has_suffix(root / cand, (".ts", ".tsx", ".js", ".jsx")):
                if cand not in ts_dirs:
                    ts_dirs.append(cand)

    pytest_dir: str | None = None
    if has_python:
        if (root / "backend" / "tests").is_dir():
            pytest_dir = "backend/tests"
        elif (root / "tests").is_dir():
            pytest_dir = "tests"

    return DetectedProject(
        name=(name_override or root.name).strip(),
        stack=stack,
        has_python=has_python,
        has_node_ts=has_node_ts,
        has_go=has_go,
        backend_dir=backend_dir,
        frontend_dir=frontend_dir,
        version_file=version_file,
        version_field=version_field,
        python_src_dirs=py_dirs,
        ts_src_dirs=ts_dirs,
        pytest_dir=pytest_dir,
        has_tsconfig=has_tsconfig,
    )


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


def _starter_ast_rule(det: DetectedProject) -> tuple[str, str]:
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


def _write_if_allowed(
    root: Path,
    rel_path: str,
    content: str,
    *,
    force: bool,
    dry_run: bool,
    created: list[str],
    skipped: list[str],
) -> None:
    target = root / rel_path
    if target.exists() and not force:
        skipped.append(rel_path)
        return
    if not dry_run:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    created.append(rel_path)


def scaffold_project(
    repo_root: str | Path,
    *,
    stack: str | None = None,
    name: str | None = None,
    force: bool = False,
    include_audit_configs: bool = True,
    dry_run: bool = False,
) -> InitResult:
    """Generate declarative GateKit config templates without overwriting existing files."""
    root = Path(repo_root).resolve()
    det = detect_project_stack(root, stack_override=stack, name_override=name)
    created: list[str] = []
    skipped: list[str] = []

    manifest_obj = build_manifest_template(det)
    _write_if_allowed(
        root,
        "gate_manifest.json",
        json.dumps(manifest_obj, ensure_ascii=False, indent=2) + "\n",
        force=force,
        dry_run=dry_run,
        created=created,
        skipped=skipped,
    )

    if include_audit_configs:
        _write_if_allowed(
            root,
            "sgconfig.yml",
            "ruleDirs:\n  - scripts/ast_rules\n",
            force=force,
            dry_run=dry_run,
            created=created,
            skipped=skipped,
        )
        rule_path, rule_body = _starter_ast_rule(det)
        _write_if_allowed(
            root,
            rule_path,
            rule_body,
            force=force,
            dry_run=dry_run,
            created=created,
            skipped=skipped,
        )
        if det.has_node_ts:
            for extra_rel, extra_body in (
                (
                    "scripts/ast_rules/no-empty-catch-tsx.yml",
                    "id: no-empty-catch-tsx\nlanguage: tsx\nseverity: error\n"
                    "message: Do not silently swallow exceptions in an empty catch block.\n"
                    "rule:\n  any:\n    - pattern: try { $$$A } catch ($ERR) {}\n    - pattern: try { $$$A } catch {}\n",
                ),
                (
                    "scripts/ast_rules/no-noop-onclick-tsx.yml",
                    "id: no-noop-onclick-tsx\nlanguage: tsx\nseverity: error\n"
                    "message: Dead no-op onClick handler detected; wire real action or remove control.\n"
                    "rule:\n  pattern: onClick={() => {}}\n",
                ),
            ):
                _write_if_allowed(
                    root, extra_rel, extra_body, force=force, dry_run=dry_run, created=created, skipped=skipped
                )

        scan_paths = det.python_src_dirs + det.ts_src_dirs or ["src"]
        jscpd_cfg = {
            "threshold": 5,
            "minLines": 8,
            "minTokens": 60,
            "reporters": ["console"],
            "path": list(dict.fromkeys(scan_paths)),
            "ignore": [
                "**/node_modules/**",
                "**/dist/**",
                "**/build/**",
                "**/.venv/**",
                "**/__pycache__/**",
                "**/tests/**",
                "**/*.lock",
                "**/package-lock.json",
            ],
        }
        _write_if_allowed(
            root,
            ".jscpd.json",
            json.dumps(jscpd_cfg, ensure_ascii=False, indent=2) + "\n",
            force=force,
            dry_run=dry_run,
            created=created,
            skipped=skipped,
        )

        if det.has_node_ts:
            knip_rel = "frontend/knip.json" if det.frontend_dir == "frontend" else "knip.json"
            knip_cfg = {
                "$schema": "https://unpkg.com/knip@5/schema.json",
                "project": ["src/**/*.{ts,tsx,js,jsx}"],
                "ignore": ["**/*.d.ts", "**/dist/**", "public/**"],
            }
            _write_if_allowed(
                root,
                knip_rel,
                json.dumps(knip_cfg, ensure_ascii=False, indent=2) + "\n",
                force=force,
                dry_run=dry_run,
                created=created,
                skipped=skipped,
            )

    return InitResult(
        repo=str(root),
        detected=det,
        created=created,
        skipped=skipped,
        dry_run=dry_run,
    )
