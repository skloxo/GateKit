"""Bidirectional governance advisor (`gatekit advise`): cleanup, migrate-to-GK, and adopt."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .manifest import ManifestError, load_manifest
from .scaffold import detect_project_stack

_BUILTIN_CMD_MAP: dict[str, str] = {
    "ruff": "ruff",
    "vulture": "vulture",
    "deptry": "deptry",
    "knip": "knip",
    "jscpd": "jscpd",
    "ast-grep": "ast_grep",
    "tbls": "tbls",
    "schemathesis": "schemathesis",
    "mutmut": "mutation",
    "stryker": "mutation",
}

_LEGACY_SCRIPT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(?:check|scan)_?secrets"), "secrets_guard"),
    (re.compile(r"(?i)(?:check|scan)_?(?:bloat|lines|line_count)"), "code_bloat"),
    (re.compile(r"(?i)(?:check|scan)_?i18n"), "i18n_parity"),
    (re.compile(r"(?i)(?:check|scan)_?(?:dup|duplication|clones)"), "jscpd"),
    (re.compile(r"(?i)(?:check|scan)_?(?:unused|dead_code)"), "knip / vulture"),
)

_REUSABLE_CMD_HINTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)openapi|swagger"), "OpenAPI schema/type parity check"),
    (re.compile(r"(?i)alembic|migration"), "DB migration dry-run guard"),
    (re.compile(r"(?i)changelog"), "CHANGELOG quality/format guard"),
    (re.compile(r"(?i)version_?ssot|version_?sync"), "Multi-file version SSOT guard"),
    (re.compile(r"(?i)terminology|glossary|visual_?ssot"), "Terminology/visual invariant guard"),
)

_TEST_BUILD_TOKENS = ("pytest", "vitest", "jest", "tsc", "build", "compileall", "py_compile", "go test", "cargo test")
_HARDCODED_XDIST_RE = re.compile(r"(?:^|\s)-n\s+\d+\b")
_WSL_WRAPPER_RE = re.compile(r"(?i)wsl[_-]?(?:fast|gate|runner|sync)[A-Za-z0-9_.-]*\.(?:py|sh)\b")


@dataclass
class AdviseItem:
    category: str  # "cleanup" | "migrate_to_gk" | "adopt"
    severity: str  # "high" | "medium" | "low"
    target: str
    message: str
    action: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AdviseReport:
    repo: str
    project: str
    stack: str
    items: list[AdviseItem] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        counts = {"cleanup": 0, "migrate_to_gk": 0, "adopt": 0}
        for it in self.items:
            counts[it.category] = counts.get(it.category, 0) + 1
        return {
            "repo": self.repo,
            "project": self.project,
            "stack": self.stack,
            "counts": counts,
            "items": [i.to_dict() for i in self.items],
        }

    def format_text(self) -> str:
        lines = [f"=== GateKit Advise [{self.project}] stack={self.stack} ==="]
        if not self.items:
            lines.append("  All governance boundaries look clean and up to date.")
            return "\n".join(lines)
        sections = (
            ("cleanup", "Cleanup (Already Covered by GateKit)"),
            ("migrate_to_gk", "Migrate to GateKit (Reusable Across Projects)"),
            ("adopt", "Adopt (Recommended Additions for Target Repo)"),
        )
        for cat, title in sections:
            group = [i for i in self.items if i.category == cat]
            if not group:
                continue
            lines.append(f"\n[{title}] ({len(group)})")
            for it in group:
                lines.append(f"  - ({it.severity}) {it.target}: {it.message}")
                lines.append(f"      -> {it.action}")
        return "\n".join(lines)


def _cmd_to_str(cmd: Any) -> str:
    if isinstance(cmd, list):
        return " ".join(str(x) for x in cmd)
    return str(cmd or "")


def analyze_project_governance(
    repo_root: str | Path,
    *,
    manifest_path: str | Path | None = None,
) -> AdviseReport:
    """Inspect a repository and emit cleanup, migrate-to-GK, and adopt recommendations."""
    root = Path(repo_root).resolve()
    det = detect_project_stack(root)
    items: list[AdviseItem] = []

    manifest: dict[str, Any] | None = None
    try:
        if manifest_path is not None or (root / "gate_manifest.json").is_file():
            manifest = load_manifest(root, manifest_path)
    except ManifestError as exc:
        items.append(
            AdviseItem(
                category="adopt",
                severity="high",
                target="gate_manifest.json",
                message=f"Manifest validation failed: {exc}",
                action="Fix gate_manifest.json or regenerate via `gatekit init --repo .`",
            )
        )

    proj_name = manifest["project"]["name"] if manifest else det.name
    stack = manifest["project"]["stack"] if manifest else det.stack

    if manifest is None:
        items.append(
            AdviseItem(
                category="adopt",
                severity="high",
                target="gate_manifest.json",
                message="Repository is not yet onboarded to GateKit.",
                action="Run `gatekit init --repo .` to scaffold declarative quality gates.",
            )
        )
        return AdviseReport(repo=str(root), project=proj_name, stack=stack, items=items)

    gates = manifest.get("gates") or []
    builtins_used = {g.get("builtin") for g in gates if g.get("builtin")}
    gate_ids = {g.get("id") for g in gates}

    # 1. Inspect existing gates for cleanup (redundant cmd / serial depends_on) & migrate_to_gk
    for g in gates:
        if g.get("advisory_ignore"):
            continue
        gid = str(g.get("id", ""))
        cmd_str = _cmd_to_str(g.get("cmd"))
        if cmd_str and not g.get("builtin"):
            low = cmd_str.lower()
            matched_builtin = next((b for tok, b in _BUILTIN_CMD_MAP.items() if re.search(rf"\b{re.escape(tok)}\b", low)), None)
            if matched_builtin:
                items.append(
                    AdviseItem(
                        category="cleanup",
                        severity="medium",
                        target=f"gate:{gid}",
                        message=f"Custom cmd wraps `{matched_builtin}`, which GateKit already provides as a native builtin.",
                        action=f'Replace `cmd` with `"builtin": "{matched_builtin}"` for unified SKIP/strict/telemetry support.',
                    )
                )
            elif not any(t in low for t in _TEST_BUILD_TOKENS):
                for rx, desc in _REUSABLE_CMD_HINTS:
                    if rx.search(cmd_str) or rx.search(gid):
                        items.append(
                            AdviseItem(
                                category="migrate_to_gk",
                                severity="low",
                                target=f"gate:{gid}",
                                message=f"Looks like a cross-project reusable check ({desc}).",
                                action="Consider extracting into a generic GateKit builtin gate to eliminate per-repo glue.",
                            )
                        )
                        break

        # Serial vitest/jest blocked on build
        deps = g.get("depends_on") or []
        if deps and any(t in cmd_str.lower() for t in ("vitest", "jest")):
            build_deps = [d for d in deps if "build" in str(d).lower()]
            if build_deps:
                items.append(
                    AdviseItem(
                        category="cleanup",
                        severity="medium",
                        target=f"gate:{gid}",
                        message=f"Unit test gate unnecessarily waits on `{build_deps}` via `depends_on`.",
                        action="Remove `depends_on` so unit tests run in parallel with frontend build.",
                    )
                )

        # Pytest without xdist OR hardcoded -n with auto_pytest_xdist disabled
        if "pytest" in cmd_str.lower() and not g.get("auto_pytest_xdist"):
            if _HARDCODED_XDIST_RE.search(cmd_str):
                items.append(
                    AdviseItem(
                        category="cleanup",
                        severity="medium",
                        target=f"gate:{gid}",
                        message="Pytest gate hardcodes `-n <N>` with `auto_pytest_xdist` disabled, bypassing platform worker capping & tier budget splitting.",
                        action='Remove hardcoded `-n <N>` and set `"auto_pytest_xdist": true` (optionally `"xdist_max_workers"`).',
                    )
                )
            elif "-n " not in cmd_str and "-nauto" not in cmd_str:
                items.append(
                    AdviseItem(
                        category="adopt",
                        severity="medium",
                        target=f"gate:{gid}",
                        message="Pytest gate runs single-threaded without xdist parallelism.",
                        action='Enable `"auto_pytest_xdist": true` (or pass `-n auto`) to speed up heavy test runs.',
                    )
                )

        # Custom WSL wrapper script instead of native wsl_ext4
        if cmd_str and not g.get("wsl_ext4") and _WSL_WRAPPER_RE.search(cmd_str):
            items.append(
                AdviseItem(
                    category="cleanup",
                    severity="medium",
                    target=f"gate:{gid}",
                    message="Gate invokes a custom WSL wrapper script instead of GateKit's native declarative `wsl_ext4` runner.",
                    action='Configure `"wsl_ext4": {"enabled": true}` on the gate and remove the custom WSL wrapper script.',
                )
            )

        # Builtin upgrade radar: broad ast_grep exclude without ratchet/diff_only; narrow ruff select
        gcfg = g.get("config") if isinstance(g.get("config"), dict) else {}
        if g.get("builtin") == "ast_grep":
            excl = gcfg.get("exclude") or []
            if isinstance(excl, list) and len(excl) >= 3 and not any(gcfg.get(k) for k in ("ratchet", "max_count", "diff_only")):
                items.append(
                    AdviseItem(
                        category="adopt",
                        severity="medium",
                        target=f"gate:{gid}",
                        message=f"`ast_grep` excludes {len(excl)} path(s) wholesale, creating blind spots for new violations.",
                        action='Replace broad `exclude` entries with declarative `ratchet`/`max_count` or `"diff_only": true`.',
                    )
                )
        elif g.get("builtin") == "ruff":
            sel = [str(s).upper() for s in (gcfg.get("select") or [])]
            if sel and not any(s == "B" or s.startswith("B") for s in sel):
                items.append(
                    AdviseItem(
                        category="adopt",
                        severity="low",
                        target=f"gate:{gid}",
                        message="`ruff` gate only checks minimal syntax/undefined rules without Bugbear (`B`) or Security (`S`) rules.",
                        action='Expand `select` with `"B"` (and optionally `"S"`) or enable `"changed_only": true` for zero-debt adoption.',
                    )
                )

    # 2. Scan scripts/ for legacy hand-rolled static check scripts overlapping with builtins
    scripts_dir = root / "scripts"
    if scripts_dir.is_dir():
        for py_file in sorted(scripts_dir.glob("*.py")):
            for rx, gk_builtin in _LEGACY_SCRIPT_PATTERNS:
                if rx.search(py_file.stem):
                    items.append(
                        AdviseItem(
                            category="cleanup",
                            severity="medium",
                            target=f"scripts/{py_file.name}",
                            message=f"Legacy script overlaps with GateKit builtin `{gk_builtin}`.",
                            action=f"Delegate to `{gk_builtin}` in gate_manifest.json and delete redundant script.",
                        )
                    )
                    break

    # 3. Recommend missing high-value GateKit capabilities by stack
    for core_builtin, sev, reason in (
        ("secrets_guard", "high", "Prevents hardcoded tokens and .env leaks."),
        ("code_bloat", "medium", "Enforces per-file line caps with legacy ratchets."),
        ("ast_grep", "medium", "Provides ~30ms AST anti-hand-roll enforcement."),
    ):
        if core_builtin not in builtins_used:
            items.append(
                AdviseItem(
                    category="adopt",
                    severity=sev,
                    target=f"builtin:{core_builtin}",
                    message=f"Core static gate `{core_builtin}` is not enabled. {reason}",
                    action=f'Add `"builtin": "{core_builtin}"` to `gates[]` in gate_manifest.json.',
                )
            )

    if det.has_python and "ruff" not in builtins_used:
        items.append(
            AdviseItem(
                category="adopt",
                severity="medium",
                target="builtin:ruff",
                message="Python project has no `ruff` syntax/undefined-name static gate.",
                action='Add `"builtin": "ruff"` (`select: ["E9", "F63", "F7", "F82"]`) for <50ms bug catching.',
            )
        )

    if det.has_python and "import_guard" not in builtins_used:
        items.append(
            AdviseItem(
                category="adopt",
                severity="low",
                target="builtin:import_guard",
                message="Python project lacks static AST internal-import integrity guard (catches lazy ModuleNotFoundError).",
                action='Add `"builtin": "import_guard"` to catch broken lazy/relative internal imports in <0.4s.',
            )
        )

    if (det.has_node_ts or stack == "fullstack_python_vite") and not manifest.get("shared_registry"):
        items.append(
            AdviseItem(
                category="adopt",
                severity="medium",
                target="shared_registry",
                message="No `shared_registry` declared to guard shared UI/service components.",
                action="Declare canonical shared components & forbid_patterns in `shared_registry[]`.",
            )
        )

    if stack == "fullstack_python_vite" and "api_contract" not in builtins_used and not any("openapi" in str(g).lower() for g in gate_ids):
        items.append(
            AdviseItem(
                category="adopt",
                severity="low",
                target="builtin:api_contract",
                message="Fullstack repo lacks frontend-to-OpenAPI route parity check.",
                action='Add `"builtin": "api_contract"` to catch dead/mismatched API endpoints.',
            )
        )

    gi = root / ".gitignore"
    if gi.is_file() and ".env" not in gi.read_text(encoding="utf-8", errors="ignore"):
        items.append(
            AdviseItem(
                category="adopt",
                severity="high",
                target=".gitignore",
                message=".gitignore does not exclude `.env` files.",
                action="Add `.env` and `.env.*` to `.gitignore`.",
            )
        )

    return AdviseReport(repo=str(root), project=proj_name, stack=stack, items=items)
