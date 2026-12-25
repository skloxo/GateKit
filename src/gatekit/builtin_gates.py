"""GateKit built-in gate dispatcher and core static gate re-exports."""
from __future__ import annotations

from typing import Any, Callable

from .core_static_gates import (
    DEFAULT_BLOAT_EXCLUDED as DEFAULT_BLOAT_EXCLUDED,
    DEFAULT_SECRET_PATTERNS as DEFAULT_SECRET_PATTERNS,
    DEFAULT_SECRET_PLACEHOLDERS as DEFAULT_SECRET_PLACEHOLDERS,
    check_code_bloat as check_code_bloat,
    check_i18n_parity as check_i18n_parity,
    check_secrets_guard as check_secrets_guard,
)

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

    from .external_adapters import resolve_external_builtin

    ext_runner = resolve_external_builtin(builtin, cfg, strict=strict)
    if ext_runner is not None:
        return ext_runner

    raise ValueError(f"Unknown builtin gate: {builtin!r}")
