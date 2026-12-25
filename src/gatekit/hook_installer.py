"""Symmetric Antigravity plugin/hook installer & uninstaller for `gatekit-guard`."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

PLUGIN_NAME = "gatekit-guard"
PLUGIN_VERSION = "0.2.1"


@dataclass
class HookInstallResult:
    action: str
    plugin_dir: str
    config_updated: bool = False
    dry_run_passed: bool = False
    files: list[str] = field(default_factory=list)
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _default_gemini_config_dir() -> Path:
    return Path.home() / ".gemini" / "config"


def _source_hook_script() -> Path:
    return Path(__file__).resolve().parent / "hooks" / "ast_guard_hook.py"


def _source_hook_checks_script() -> Path:
    return Path(__file__).resolve().parent / "hooks" / "hook_checks.py"


def _build_plugin_json() -> dict[str, Any]:
    return {
        "$schema": "https://antigravity.google/schemas/v1/plugin.json",
        "name": PLUGIN_NAME,
        "displayName": "GateKit AST Guard",
        "version": PLUGIN_VERSION,
        "archetype": "local-offline",
        "description": "Zero-latency Fail-Open PostToolUse + PreInvocation ast-grep anti-hand-roll guard powered by GateKit.",
        "author": {"name": "GateKit"},
        "keywords": ["gatekit", "ast-grep", "guardrails", "quality-gate", "fail-open"],
        "license": "MIT",
    }


def _build_hooks_json(python_exe: Path, script_path: Path) -> dict[str, Any]:
    py = python_exe.resolve().as_posix()
    sc = script_path.resolve().as_posix()
    base_cmd = f"{py} -X utf8 -E -s -S {sc}"
    return {
        f"{PLUGIN_NAME}-post-tool": {
            "PostToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": f"{base_cmd} post-tool",
                            "timeout": 4,
                        }
                    ],
                }
            ]
        },
        f"{PLUGIN_NAME}-pre-invocation": {
            "PreInvocation": [
                {
                    "type": "command",
                    "command": f"{base_cmd} pre-invocation",
                    "timeout": 4,
                }
            ]
        },
    }


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _dry_run_hook_script(python_exe: Path, script_path: Path) -> bool:
    for ev in ("post-tool", "pre-invocation"):
        res = subprocess.run(
            [str(python_exe), "-X", "utf8", "-E", "-s", "-S", str(script_path), ev],
            input="{}\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        if res.returncode != 0 or not res.stdout.strip().startswith("{"):
            return False
    return True


def install_antigravity_hook(
    *,
    gemini_config_dir: str | Path | None = None,
    python_exe: str | Path | None = None,
) -> HookInstallResult:
    """Install `gatekit-guard` plugin + Fail-Open hooks into Antigravity and verify with a dry-run."""
    cfg_dir = Path(gemini_config_dir).resolve() if gemini_config_dir else _default_gemini_config_dir()
    plugin_dir = cfg_dir / "plugins" / PLUGIN_NAME
    scripts_dir = plugin_dir / "scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)

    py = Path(python_exe).resolve() if python_exe else Path(sys.executable).resolve()
    dst_script = scripts_dir / "ast_guard_hook.py"
    dst_checks = scripts_dir / "hook_checks.py"
    shutil.copy2(_source_hook_script(), dst_script)
    shutil.copy2(_source_hook_checks_script(), dst_checks)

    plugin_json_path = plugin_dir / "plugin.json"
    hooks_json_path = plugin_dir / "hooks.json"
    readme_path = plugin_dir / "README.md"
    rules_dir = plugin_dir / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    rules_path = rules_dir / "AGENTS.md"

    _atomic_write_json(plugin_json_path, _build_plugin_json())
    _atomic_write_json(hooks_json_path, _build_hooks_json(py, dst_script))
    readme_path.write_text(
        "# GateKit AST Guard\n\n"
        "Local Fail-Open Antigravity hook running single-file `ast-grep` checks on edited files.\n"
        "Managed via `gatekit hook install` / `gatekit hook uninstall`.\n",
        encoding="utf-8",
    )
    rules_path.write_text(
        "# GateKit Continuous Feedback Contract\n\n"
        "Whenever you run `gatekit` (`verify` / `audit` / `init` / `release-check` / `drift-watch`) "
        "or receive a `gatekit-guard` hook alert:\n"
        "1. Actively observe real-world effectiveness: false positives, missed issues, latency/UX friction, "
        "stack-detection gaps, or reusable gate opportunities.\n"
        "2. When you spot a concrete defect, friction, or optimization idea, first check existing tasks to avoid duplicates, "
        "then proactively file a structured task card into the GateKit backlog (see the `gatekit-ops` skill for project routing).\n"
        "3. Always include 4 traceback fields in the card note: "
        "`【触发场景】` (repo + command + duration), `【实际现象】` (exact output/error), "
        "`【根因判断】` (verified fact vs hypothesis), and `【建议方向】` (minimal fix or enhancement).\n"
        "4. **Mandatory Diff-Check (差集必双建卡)**: Whenever manual checks (`tsc`, `vitest`, `vite build`, `pytest`, etc.) "
        "and `gatekit` disagree (manual fails while `gatekit` passes = missed issue, or `gatekit` fails on valid code = false positive), "
        "perform dual-attribution before finishing: handle the repo-level issue AND file a GateKit backlog card "
        "(strictly in the GateKit project specified by `gatekit-ops`, never in an unrelated ops project).\n"
        "5. **Repo-vs-Engine Boundary Triage (提单边界分流)**: Before filing a GateKit card, verify ownership: "
        "single-repo test commands, domain globs, or ignore paths belong in that repo's own `gate_manifest.json` and backlog; "
        "only cross-project engine bugs, generic `init` stack detection, or reusable builtin gates belong in the GateKit backlog.\n"
        "6. **Post-Task Rating Loop (结案随手评分)**: After completing any task gated by `gatekit verify` or `release-check`, "
        "run `gatekit feedback --project <name> --recall <1-5> --fp <N> --smoothness <1-5> --note \"...\"` (5=best) once before handoff "
        "so recall, false-positive count, and smoothness stay observable in `gatekit stats`.\n",
        encoding="utf-8",
    )

    config_path = cfg_dir / "config.json"
    config_updated = False
    if config_path.is_file():
        try:
            cfg = json.loads(config_path.read_text(encoding="utf-8"))
        except Exception:
            cfg = {}
    else:
        cfg = {}
    if isinstance(cfg, dict):
        plugins = cfg.setdefault("plugins", {})
        if isinstance(plugins, dict):
            plugins[PLUGIN_NAME] = {
                "enabled": True,
                "installedFrom": {
                    "id": f"local/plugin/{PLUGIN_NAME}",
                    "marketplace": "local",
                    "version": PLUGIN_VERSION,
                },
            }
            _atomic_write_json(config_path, cfg)
            config_updated = True

    dry_ok = _dry_run_hook_script(py, dst_script)
    return HookInstallResult(
        action="install",
        plugin_dir=str(plugin_dir),
        config_updated=config_updated,
        dry_run_passed=dry_ok,
        files=["plugin.json", "hooks.json", "scripts/ast_guard_hook.py", "scripts/hook_checks.py", "rules/AGENTS.md", "README.md"],
        message="installed and verified" if dry_ok else "installed but dry-run failed",
    )


def uninstall_antigravity_hook(
    *,
    gemini_config_dir: str | Path | None = None,
) -> HookInstallResult:
    """Symmetrically remove `gatekit-guard` plugin directory and deregister from config.json."""
    cfg_dir = Path(gemini_config_dir).resolve() if gemini_config_dir else _default_gemini_config_dir()
    plugin_dir = cfg_dir / "plugins" / PLUGIN_NAME
    if plugin_dir.exists():
        shutil.rmtree(plugin_dir)

    config_path = cfg_dir / "config.json"
    config_updated = False
    if config_path.is_file():
        try:
            cfg = json.loads(config_path.read_text(encoding="utf-8"))
            if isinstance(cfg, dict) and isinstance(cfg.get("plugins"), dict):
                if PLUGIN_NAME in cfg["plugins"]:
                    cfg["plugins"].pop(PLUGIN_NAME, None)
                    _atomic_write_json(config_path, cfg)
                    config_updated = True
        except Exception:
            pass

    return HookInstallResult(
        action="uninstall",
        plugin_dir=str(plugin_dir),
        config_updated=config_updated,
        dry_run_passed=True,
        message="uninstalled cleanly",
    )
