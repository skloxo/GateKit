"""GateKit built-in universal static gates: Code Bloat, I18N Parity, and Secrets Guard.

Zero project-specific hardcoding: every gate accepts project paths, limits, and
optional ratchets as parameters so any repository can reuse them directly.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable, Iterable

DEFAULT_BLOAT_EXCLUDED = frozenset({
    "init_db.py", "database.py", "types.ts", "openapi.d.ts",
    "index.ts", "package-lock.json", "vite-env.d.ts", "conftest.py",
})

DEFAULT_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("sk_token", re.compile(r"\bsk-(?:ant-|proj-|live-|test-)[A-Za-z0-9_-]{20,}\b")),
    ("gh_token", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b")),
    (
        "hardcoded_secret_assign",
        re.compile(
            r"(?i)\b(?:SECRET_KEY|SMTP_PASSWORD|API_SECRET|PRIVATE_TOKEN|ACCESS_SECRET|DB_PASSWORD)\s*=\s*['\"]([^'\"]{8,})['\"]"
        ),
    ),
    ("credentialed_url", re.compile(r"https?://[^/\s:@\"']+:[^/\s:@\"']{6,}@[^\s/\"']+")),
]
DEFAULT_SECRET_PLACEHOLDERS = ("changeme", "placeholder", "example", "dummy", "your-", "your_", "test-secret", "xxx")


def check_code_bloat(
    root_dir: Path,
    scan_dirs: Iterable[Path],
    *,
    soft_limit: int = 200,
    hard_cap: int = 300,
    ratchet: dict[str, int] | str | Path | None = None,
    excluded_names: Iterable[str] | None = None,
    skip_parts: Iterable[str] = ("i18n", "__pycache__", "node_modules", "dist"),
    extensions: tuple[str, ...] = ("*.py", "*.ts", "*.tsx"),
) -> tuple[bool, str, dict[str, Any]]:
    """Enforce per-file effective line cap + legacy ratchet (inline dict or JSON file)."""
    excl = set(excluded_names) if excluded_names is not None else set(DEFAULT_BLOAT_EXCLUDED)
    skip_set = set(skip_parts)
    if isinstance(ratchet, (str, Path)):
        r_path = Path(ratchet)
        if not r_path.is_absolute():
            r_path = root_dir / r_path
        if not r_path.is_file():
            return False, f"棘轮配置文件缺失: {r_path}", {}
        try:
            loaded = json.loads(r_path.read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                return False, f"棘轮配置文件格式错误 (需为 JSON 对象): {r_path}", {}
            ratchet_map = {str(k): int(v) for k, v in loaded.items()}
        except (OSError, ValueError, TypeError) as exc:
            return False, f"棘轮配置文件解析失败 ({r_path}): {exc}", {}
    else:
        ratchet_map = ratchet or {}
    violations: list[tuple[str, int]] = []
    scanned = 0

    for s_dir in scan_dirs:
        if not s_dir.exists():
            continue
        for ext in extensions:
            for fpath in s_dir.rglob(ext):
                if fpath.name in excl or any(p in skip_set for p in fpath.parts):
                    continue
                scanned += 1
                try:
                    lines = [ln for ln in fpath.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
                except OSError:
                    continue
                if len(lines) > soft_limit:
                    violations.append((fpath.relative_to(root_dir).as_posix(), len(lines)))

    hard_failures: list[str] = []
    for rel, cnt in violations:
        if cnt > hard_cap:
            allowed = ratchet_map.get(rel)
            if allowed is None:
                hard_failures.append(f"{rel}: {cnt} 行 (超过 {hard_cap} 行硬上限)")
            elif cnt > allowed:
                hard_failures.append(f"{rel}: {cnt} 行 (突破存量棘轮上限 {allowed} 行)")

    over_hard = sum(1 for _, c in violations if c > hard_cap)
    metrics: dict[str, Any] = {
        "max_lines": soft_limit,
        "hard_cap": hard_cap,
        "scanned_files": scanned,
        "bloat_count": len(violations),
        "over_300_count": over_hard,
        "hard_failures": len(hard_failures),
        "violations_sample": violations[:5],
        "hard_failure_messages": hard_failures[:10],
    }
    if hard_failures:
        return False, f"发现 {len(hard_failures)} 个文件突破 {hard_cap} 行硬上限/棘轮", metrics
    if violations:
        return True, f"扫描 {scanned} 个源码文件，{len(violations)} 个超 {soft_limit} 行，{over_hard} 个受控于 {hard_cap} 行棘轮", metrics
    return True, f"所有 {scanned} 个源码文件均符合 <{soft_limit} 行高内聚规范", metrics


def _flatten_json_keys(obj: Any, prefix: str = "") -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict):
                keys.update(_flatten_json_keys(v, full))
            else:
                keys.add(full)
    return keys


def check_i18n_parity(
    primary_file: Path,
    secondary_file: Path,
    *,
    ignore_keys: Iterable[str] = ("export", "default", "zh", "en"),
) -> tuple[bool, str, dict[str, Any]]:
    """Check key symmetry between two JSON or JS/TS locale dictionaries."""
    if not primary_file.is_file() or not secondary_file.is_file():
        return False, f"I18N 文件缺失: {primary_file.name} / {secondary_file.name}", {}

    def _extract_keys(fpath: Path) -> set[str]:
        raw = fpath.read_text(encoding="utf-8")
        if fpath.suffix.lower() == ".json":
            data = json.loads(raw)
            return _flatten_json_keys(data)
        content = re.sub(r"//.*", "", raw)
        content = re.sub(r"/\*.*?\*/", "", content, flags=re.DOTALL)
        content = re.sub(r"'(?:\\.|[^'\\])*'", "''", content)
        content = re.sub(r'"(?:\\.|[^"\\])*"', '""', content)
        content = re.sub(r"`(?:\\.|[^`\\])*`", "``", content)
        return set(re.findall(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*:", content))

    try:
        k1, k2 = _extract_keys(primary_file), _extract_keys(secondary_file)
    except json.JSONDecodeError as exc:
        return False, f"I18N JSON 解析失败: {exc}", {}

    ignore_set = set(ignore_keys)
    eff1, eff2 = k1 - ignore_set, k2 - ignore_set
    if not eff1 and not eff2:
        return False, "I18N 文件未提取到任何有效词条 Key", {"i18n_keys": 0}
    diff = eff1.symmetric_difference(eff2)
    if diff:
        return False, f"双语词条不对称，不匹配 Key: {sorted(diff)[:10]}", {"i18n_keys": len(eff1), "diff_count": len(diff)}
    return True, f"双语国际化对称性 100% 校验通过 (总词条 Key 数: {len(eff1)})", {"i18n_keys": len(eff1)}


def check_secrets_guard(
    root_dir: Path,
    scan_roots: Iterable[Path],
    *,
    extra_secret_vars: Iterable[str] = (),
    check_gitignore_env: bool = True,
    deploy_env_check_paths: Iterable[Path] = (),
    skip_dirs: Iterable[str] = ("node_modules", "dist", "__pycache__", ".venv", "tests", ".git"),
    allowed_exts: Iterable[str] = (".py", ".ts", ".tsx", ".js", ".mjs", ".json"),
) -> tuple[bool, str, dict[str, Any]]:
    """Scan source/script files for hardcoded secrets, private keys, and .env leaks."""
    patterns = list(DEFAULT_SECRET_PATTERNS)
    extra_vars = [v.strip() for v in extra_secret_vars if v.strip()]
    if extra_vars:
        joined = "|".join(re.escape(v) for v in extra_vars)
        patterns.append(("hardcoded_secret_assign", re.compile(rf"(?i)\b(?:{joined})\s*=\s*['\"]([^'\"]{{8,}})['\"]")))

    skip_set = set(skip_dirs)
    ext_set = {e.lower() for e in allowed_exts}
    findings: list[str] = []
    scanned = 0

    for base in scan_roots:
        if not base.exists():
            continue
        for fpath in sorted(base.rglob("*")):
            if not fpath.is_file() or fpath.suffix.lower() not in ext_set:
                continue
            if any(p in skip_set for p in fpath.parts):
                continue
            scanned += 1
            rel = fpath.relative_to(root_dir).as_posix()
            for lineno, line in enumerate(fpath.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                if "# nosec" in line or "// nosec" in line:
                    continue
                for rule_name, pat in patterns:
                    m = pat.search(line)
                    if not m:
                        continue
                    if rule_name == "hardcoded_secret_assign":
                        val = m.group(1).lower()
                        if any(ph in val for ph in DEFAULT_SECRET_PLACEHOLDERS):
                            continue
                    if rule_name == "credentialed_url" and ("127.0.0.1" in line or "localhost" in line):
                        continue
                    findings.append(f"{rel}:{lineno} [{rule_name}]")

    if check_gitignore_env:
        gi = root_dir / ".gitignore"
        if gi.is_file() and ".env" not in gi.read_text(encoding="utf-8", errors="ignore"):
            findings.append(".gitignore 未包含 .env 排除规则")

    for ds in deploy_env_check_paths:
        if ds.is_file():
            txt = ds.read_text(encoding="utf-8", errors="ignore")
            if '".env"' not in txt and "'.env'" not in txt:
                findings.append(f"{ds.relative_to(root_dir).as_posix()} 未配置 .env 打包排除")

    if findings:
        return False, f"密钥配置门禁拦截 ({len(findings)} 项风险)", {"scanned_files": scanned, "findings": len(findings), "finding_items": findings[:15]}
    return True, f"密钥配置分层门禁通过 (已扫描 {scanned} 个源码/脚本文件，0 硬编码密钥，.env 隔离完整)", {"scanned_files": scanned, "findings": 0}


DEFAULT_BLOAT_SCAN_DIRS = ("src", "app", "backend/app", "frontend/src")


def resolve_builtin_gate(
    builtin: str,
    config: dict[str, Any] | None = None,
    *,
    strict: bool = False,
) -> Callable[[Any], Any]:
    """Bind a declarative gate_manifest builtin name + config to a scheduler-ready callable."""
    from .audit_gates import run_ast_grep_gate, run_jscpd_gate, run_knip_gate, run_shacl_gate

    cfg = dict(config or {})

    if builtin == "code_bloat":
        def _run_bloat(ctx: Any) -> tuple[bool, str, dict[str, Any]]:
            root = ctx.repo_root
            raw_dirs = cfg.get("scan_dirs")
            if raw_dirs:
                scan_dirs = [root / str(d) for d in raw_dirs]
            else:
                scan_dirs = [root / d for d in DEFAULT_BLOAT_SCAN_DIRS if (root / d).exists()] or [root]
            kwargs: dict[str, Any] = {
                "soft_limit": int(cfg.get("soft_limit", 200)),
                "hard_cap": int(cfg.get("hard_cap", 300)),
                "ratchet": cfg.get("ratchet"),
            }
            if cfg.get("excluded_names") is not None:
                kwargs["excluded_names"] = cfg["excluded_names"]
            if cfg.get("skip_parts") is not None:
                kwargs["skip_parts"] = cfg["skip_parts"]
            if cfg.get("extensions") is not None:
                kwargs["extensions"] = tuple(cfg["extensions"])
            return check_code_bloat(root, scan_dirs, **kwargs)
        return _run_bloat

    if builtin == "i18n_parity":
        def _run_i18n(ctx: Any) -> tuple[bool, str, dict[str, Any]]:
            root = ctx.repo_root
            kwargs: dict[str, Any] = {}
            if cfg.get("ignore_keys") is not None:
                kwargs["ignore_keys"] = cfg["ignore_keys"]
            return check_i18n_parity(root / str(cfg["primary_file"]), root / str(cfg["secondary_file"]), **kwargs)
        return _run_i18n

    if builtin == "secrets_guard":
        def _run_secrets(ctx: Any) -> tuple[bool, str, dict[str, Any]]:
            root = ctx.repo_root
            raw_roots = cfg.get("scan_roots")
            scan_roots = [root / str(d) for d in raw_roots] if raw_roots else [root]
            kwargs: dict[str, Any] = {
                "extra_secret_vars": cfg.get("extra_secret_vars", ()),
                "check_gitignore_env": bool(cfg.get("check_gitignore_env", True)),
                "deploy_env_check_paths": [root / str(p) for p in cfg.get("deploy_env_check_paths", ())],
            }
            if cfg.get("skip_dirs") is not None:
                kwargs["skip_dirs"] = cfg["skip_dirs"]
            if cfg.get("allowed_exts") is not None:
                kwargs["allowed_exts"] = cfg["allowed_exts"]
            return check_secrets_guard(root, scan_roots, **kwargs)
        return _run_secrets

    if builtin == "ast_grep":
        return lambda ctx: run_ast_grep_gate(
            ctx.repo_root, targets=cfg.get("targets"), config_file=cfg.get("config_file"),
            preset=cfg.get("preset"), exclude=cfg.get("exclude"), max_count=cfg.get("max_count"),
            ratchet=cfg.get("ratchet"), diff_only=bool(cfg.get("diff_only", False)),
            base_ref=cfg.get("base_ref"), strict=strict,
        )

    if builtin == "shacl":
        return lambda ctx: run_shacl_gate(
            ctx.repo_root / str(cfg["data_ttl"]),
            ctx.repo_root / str(cfg["shapes_ttl"]),
            strict=strict,
            explicit_shapes=True,
        )

    if builtin == "knip":
        return lambda ctx: run_knip_gate(
            ctx.repo_root,
            cwd=cfg.get("cwd"),
            config_file=cfg.get("config_file"),
            args=cfg.get("args"),
            strict=strict,
        )

    if builtin == "jscpd":
        return lambda ctx: run_jscpd_gate(
            ctx.repo_root,
            config_file=cfg.get("config_file"),
            strict=strict,
        )

    if builtin == "vulture":
        from .audit_gates import run_vulture_gate

        return lambda ctx: run_vulture_gate(
            ctx.repo_root,
            targets=cfg.get("targets"),
            min_confidence=int(cfg.get("min_confidence", 80)),
            ignore_names=cfg.get("ignore_names"),
            strict=strict,
        )

    if builtin == "api_contract":
        from .audit_gates import run_api_contract_gate

        return lambda ctx: run_api_contract_gate(
            ctx.repo_root,
            frontend_dir=str(cfg.get("frontend_dir", "frontend/src")),
            api_prefix=str(cfg.get("api_prefix", "/api")),
            openapi_file=cfg.get("openapi_file"),
            openapi_cmd=cfg.get("openapi_cmd"),
            ignore_paths=cfg.get("ignore_paths"),
            strict_zombie_routes=bool(cfg.get("strict_zombie_routes", False)),
            include_tests=bool(cfg.get("include_tests", False)),
            timeout_s=float(cfg.get("timeout_s", 60.0)),
            strict=strict,
        )

    if builtin == "smoke_roundtrip":
        from .smoke_roundtrip import run_smoke_roundtrip

        return lambda ctx: run_smoke_roundtrip(
            ctx.repo_root,
            smoke_cmd=list(cfg["smoke_cmd"]) if cfg.get("smoke_cmd") else None,
            setup_cmd=list(cfg["setup_cmd"]) if cfg.get("setup_cmd") else None,
            server_cmd=list(cfg["server_cmd"]) if cfg.get("server_cmd") else None,
            health_url=cfg.get("health_url"),
            teardown_cmd=list(cfg["teardown_cmd"]) if cfg.get("teardown_cmd") else None,
            cwd=str(cfg.get("cwd", ".")),
            startup_timeout_s=float(cfg.get("startup_timeout_s", 15.0)),
            timeout_s=float(cfg.get("timeout_s", 60.0)),
            openapi_get_sweep=bool(cfg.get("openapi_get_sweep", False)),
            base_url=cfg.get("base_url"),
            openapi_path=str(cfg.get("openapi_path", "/openapi.json")),
            auth_header_env=cfg.get("auth_header_env"),
            exclude_paths=list(cfg["exclude_paths"]) if cfg.get("exclude_paths") else None,
            max_endpoints=int(cfg.get("max_endpoints", 100)),
            per_request_timeout_s=float(cfg.get("per_request_timeout_s", 5.0)),
            allow_remote=bool(cfg.get("allow_remote", False)),
        )

    if builtin == "ruff":
        from .ruff_gate import run_ruff_gate

        return lambda ctx: run_ruff_gate(
            ctx.repo_root,
            targets=cfg.get("targets"),
            select=cfg.get("select"),
            ignore=cfg.get("ignore"),
            config_file=cfg.get("config_file"),
            max_complexity=int(cfg["max_complexity"]) if cfg.get("max_complexity") is not None else None,
            changed_only=bool(cfg.get("changed_only", False)),
            base_ref=cfg.get("base_ref"),
            strict=strict,
        )

    if builtin == "deptry":
        from .deptry_gate import run_deptry_gate

        return lambda ctx: run_deptry_gate(
            ctx.repo_root,
            targets=cfg.get("targets"),
            ignore=cfg.get("ignore"),
            requirements_files=cfg.get("requirements_files"),
            strict=strict,
        )

    if builtin == "schemathesis":
        from .schemathesis_gate import run_schemathesis_gate

        return lambda ctx: run_schemathesis_gate(
            ctx.repo_root,
            schema=str(cfg["schema"]),
            app=cfg.get("app"),
            checks=str(cfg.get("checks", "all")),
            max_examples=int(cfg.get("max_examples", 20)),
            base_url=cfg.get("base_url"),
            experimental_openapi_31=bool(cfg.get("experimental_openapi_31", True)),
            extra_args=list(cfg["extra_args"]) if cfg.get("extra_args") else None,
            cwd=str(cfg.get("cwd", ".")),
            strict=strict,
            timeout_s=float(cfg.get("timeout_s", 120.0)),
        )

    if builtin == "mutation":
        from .mutation_gate import run_mutation_gate

        return lambda ctx: run_mutation_gate(
            ctx.repo_root,
            engine=str(cfg.get("engine", "mutmut")),
            paths_to_mutate=list(cfg["paths_to_mutate"]) if cfg.get("paths_to_mutate") else None,
            mutant_names=list(cfg["mutant_names"]) if cfg.get("mutant_names") else None,
            max_children=int(cfg["max_children"]) if cfg.get("max_children") is not None else None,
            min_score=float(cfg["min_score"]) if cfg.get("min_score") is not None else None,
            cwd=str(cfg.get("cwd", ".")),
            strict=strict,
            timeout_s=float(cfg.get("timeout_s", 300.0)),
        )

    if builtin == "tbls":
        from .tbls_gate import run_tbls_gate

        return lambda ctx: run_tbls_gate(
            ctx.repo_root,
            dsn=cfg.get("dsn"),
            db_path=cfg.get("db_path"),
            db_cmd=cfg.get("db_cmd"),
            config_file=cfg.get("config_file"),
            er_output=cfg.get("er_output"),
            strict=strict,
        )

    if builtin == "version_ssot":
        from .version_ssot_gate import run_version_ssot_gate

        return lambda ctx: run_version_ssot_gate(
            ctx.repo_root,
            source_file=cfg.get("source_file"),
            source_field=cfg.get("source_field"),
            targets=cfg.get("targets"),
        )

    if builtin == "changelog_guard":
        from .changelog_guard_gate import run_changelog_guard_gate

        return lambda ctx: run_changelog_guard_gate(
            ctx.repo_root,
            changelog_path=str(cfg.get("changelog_path", "CHANGELOG.md")),
            since_version=cfg.get("since_version"),
            require_current_version=bool(cfg.get("require_current_version", False)),
            require_title=bool(cfg.get("require_title", False)),
            title_max_len=int(cfg["title_max_len"]) if cfg.get("title_max_len") is not None else None,
            min_items=int(cfg.get("min_items", 1)),
            max_items=int(cfg["max_items"]) if cfg.get("max_items") is not None else None,
            item_max_len=int(cfg["item_max_len"]) if cfg.get("item_max_len") is not None else None,
            section_max_len=int(cfg["section_max_len"]) if cfg.get("section_max_len") is not None else None,
            plain_language=bool(cfg.get("plain_language", False)),
            forbidden_terms=cfg.get("forbidden_terms"),
            forbid_patterns=cfg.get("forbid_patterns"),
            extra_text_fields=cfg.get("extra_text_fields"),
        )

    if builtin == "shared_registry":
        from .shared_registry import run_shared_registry_builtin

        return lambda ctx: run_shared_registry_builtin(
            ctx.repo_root, rules=cfg.get("rules"), ratchet=cfg.get("ratchet"),
            diff_only=bool(cfg.get("diff_only", False)), base_ref=cfg.get("base_ref"),
        )

    if builtin == "anti_fake_data":
        from .anti_fake_data_gate import run_anti_fake_data_gate

        return lambda ctx: run_anti_fake_data_gate(
            ctx.repo_root,
            scan_dirs=cfg.get("scan_dirs"),
            extra_patterns=cfg.get("extra_patterns"),
            exclude=cfg.get("exclude"),
            check_demo_markers=bool(cfg.get("check_demo_markers", True)),
            check_micro_fonts=bool(cfg.get("check_micro_fonts", False)),
            check_seed_only_models=bool(cfg.get("check_seed_only_models", False)),
            models_dir=cfg.get("models_dir"),
            backend_dir=cfg.get("backend_dir"),
            ignore_models=cfg.get("ignore_models"),
        )

    if builtin == "alembic_dry_run":
        from .alembic_dry_run_gate import run_alembic_dry_run_gate

        return lambda ctx: run_alembic_dry_run_gate(
            ctx.repo_root,
            cwd=str(cfg.get("cwd", ".")),
            alembic_ini=str(cfg.get("alembic_ini", "alembic.ini")),
            source_db=cfg.get("source_db"),
            db_env_var=str(cfg.get("db_env_var", "DATABASE_URL")),
            pre_upgrade_cmd=list(cfg["pre_upgrade_cmd"]) if cfg.get("pre_upgrade_cmd") else None,
            check_downgrade=bool(cfg.get("check_downgrade", False)),
            check_foreign_keys=bool(cfg.get("check_foreign_keys", True)),
            required_tables=list(cfg["required_tables"]) if cfg.get("required_tables") else None,
            timeout_s=float(cfg.get("timeout_s", 120.0)),
            strict=strict,
        )

    if builtin == "import_guard":
        from .import_guard_gate import run_import_guard_gate

        return lambda ctx: run_import_guard_gate(
            ctx.repo_root,
            targets=cfg.get("targets"),
            python_roots=cfg.get("python_roots"),
            internal_packages=cfg.get("internal_packages"),
            exclude=cfg.get("exclude"),
            ignore_modules=cfg.get("ignore_modules"),
        )

    if builtin == "arch_guard":
        from .arch_guard_gate import run_arch_guard_gate

        return lambda ctx: run_arch_guard_gate(
            ctx.repo_root,
            engine=str(cfg.get("engine", "auto")),
            targets=cfg.get("targets"),
            python_roots=cfg.get("python_roots"),
            cwd=str(cfg.get("cwd", ".")),
            config_file=cfg.get("config_file"),
            check_circular=bool(cfg.get("check_circular", True)),
            max_cycles=int(cfg.get("max_cycles", 0)),
            max_fan_out=int(cfg["max_fan_out"]) if cfg.get("max_fan_out") is not None else None,
            ignore_fan_out=cfg.get("ignore_fan_out"),
            forbidden_edges=cfg.get("forbidden_edges"),
            strict=strict,
            timeout_s=float(cfg.get("timeout_s", 60.0)),
        )

    if builtin == "openapi_breaking":
        from .openapi_breaking_gate import run_openapi_breaking_gate

        return lambda ctx: run_openapi_breaking_gate(
            ctx.repo_root, engine=str(cfg.get("engine", "auto")), openapi_file=cfg.get("openapi_file"),
            openapi_cmd=cfg.get("openapi_cmd"), base_file=cfg.get("base_file"), base_cmd=cfg.get("base_cmd"),
            base_ref=cfg.get("base_ref"), ignore_checks=cfg.get("ignore_checks"),
            fail_on=str(cfg.get("fail_on", "ERR")), strict=strict, timeout_s=float(cfg.get("timeout_s", 60.0)),
        )

    if builtin == "orphan_script_guard":
        from .orphan_guard_gate import run_orphan_script_gate

        return lambda ctx: run_orphan_script_gate(
            ctx.repo_root, scan_dirs=cfg.get("scan_dirs"), extensions=cfg.get("extensions"),
            allowlist=cfg.get("allowlist"), one_off_patterns=cfg.get("one_off_patterns"),
            one_off_max_age_days=int(cfg.get("one_off_max_age_days", 14)),
            max_count=int(cfg["max_count"]) if cfg.get("max_count") is not None else None,
            ratchet=cfg.get("ratchet"),
        )

    if builtin == "orphan_table_guard":
        from .orphan_guard_gate import run_orphan_table_gate

        return lambda ctx: run_orphan_table_gate(
            ctx.repo_root, db_path=str(cfg["db_path"]), code_dirs=cfg.get("code_dirs"),
            allowlist=cfg.get("allowlist"), strict=strict,
        )

    raise ValueError(f"Unknown builtin gate: {builtin!r}")
