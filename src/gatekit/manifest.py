"""Manifest loading, validation, and version SSOT helpers (zero external deps)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

DEFAULT_MANIFEST_NAME = "gate_manifest.json"
SUPPORTED_STACKS = frozenset(
    {"fullstack_python_vite", "pure_python", "node_ts_vite", "go_docker", "custom"}
)
SUPPORTED_TIERS = frozenset({"static", "heavy", "e2e", "perf"})
SUPPORTED_BUILTINS = frozenset(
    {
        "code_bloat", "i18n_parity", "secrets_guard", "ast_grep", "shacl",
        "knip", "jscpd", "vulture", "api_contract", "tbls", "smoke_roundtrip",
        "ruff", "deptry", "schemathesis", "mutation", "version_ssot", "changelog_guard", "shared_registry",
        "anti_fake_data", "alembic_dry_run", "import_guard", "arch_guard", "openapi_breaking",
        "orphan_script_guard", "orphan_table_guard",
        "oxlint", "osv_scanner", "gitleaks", "lychee", "actionlint",
    }
)
BUILTIN_REQUIRED_CONFIG: dict[str, tuple[str, ...]] = {
    "i18n_parity": ("primary_file", "secondary_file"),
    "shacl": ("data_ttl", "shapes_ttl"),
    "schemathesis": ("schema",),
    "orphan_table_guard": ("db_path",),
}


class ManifestError(ValueError):
    """Raised when a gate_manifest.json is missing or violates schema constraints."""


def normalize_version(version: str | None) -> str:
    """Normalize version string by stripping whitespace and all leading 'v'/'V' prefixes."""
    if not version:
        return ""
    return str(version).strip().lstrip("vV")


def format_tag(version: str, tag_prefix: str = "v") -> str:
    """Build a canonical git tag without double-prefixing (prevents vv0.2.57)."""
    semver = normalize_version(version)
    if not semver:
        return ""
    return f"{tag_prefix}{semver}"


def extract_nested_field(data: dict[str, Any], field_path: str) -> Any:
    """Extract a value using a dotted key path (e.g. 'version' or 'data.version')."""
    cur: Any = data
    for part in field_path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _normalize_freshness_rules(raw_rules: Any) -> list[dict[str, Any]]:
    if not raw_rules:
        return []
    if isinstance(raw_rules, dict):
        raw_rules = [raw_rules]
    if not isinstance(raw_rules, list):
        raise ManifestError("artifact_freshness must be a list of rule objects")

    normalized: list[dict[str, Any]] = []
    for idx, rule in enumerate(raw_rules):
        if not isinstance(rule, dict):
            raise ManifestError(f"artifact_freshness[{idx}] must be an object")
        sources = rule.get("sources") or rule.get("source")
        artifacts = rule.get("artifacts") or rule.get("targets") or rule.get("target")
        if isinstance(sources, str):
            sources = [sources]
        if isinstance(artifacts, str):
            artifacts = [artifacts]
        if not isinstance(sources, list) or not sources:
            raise ManifestError(f"artifact_freshness[{idx}].sources must be a non-empty list")
        if not isinstance(artifacts, list) or not artifacts:
            raise ManifestError(f"artifact_freshness[{idx}].artifacts must be a non-empty list")
        normalized.append(
            {
                "name": str(rule.get("name") or f"freshness_{idx}"),
                "sources": [str(s) for s in sources],
                "artifacts": [str(a) for a in artifacts],
            }
        )
    return normalized


def validate_manifest(data: dict[str, Any]) -> dict[str, Any]:
    """Validate and return a normalized manifest dict with defaults filled in."""
    if not isinstance(data, dict):
        raise ManifestError("Manifest root must be a JSON object")

    schema_version = data.get("schema_version")
    if schema_version != 1:
        raise ManifestError(f"Unsupported schema_version: {schema_version!r} (expected 1)")

    project_raw = data.get("project")
    if not isinstance(project_raw, dict) or not str(project_raw.get("name", "")).strip():
        raise ManifestError("project.name is required")

    stack = str(project_raw.get("stack", "custom"))
    if stack not in SUPPORTED_STACKS:
        raise ManifestError(f"Unsupported project.stack: {stack!r}")

    project = {
        "name": str(project_raw["name"]).strip(),
        "stack": stack,
        "version_file": str(project_raw.get("version_file", "version.json")),
        "version_field": str(project_raw.get("version_field", "version")),
        "tag_prefix": str(project_raw.get("tag_prefix", "v")),
        "summary_path": str(project_raw.get("summary_path", "reports/summary.json")),
    }

    domains_raw = data.get("domains")
    if not isinstance(domains_raw, dict):
        raise ManifestError("domains must be an object mapping domain names to glob arrays")
    domains: dict[str, list[str]] = {}
    for d_name, patterns in domains_raw.items():
        if not isinstance(patterns, list) or not all(isinstance(p, str) for p in patterns):
            raise ManifestError(f"domains.{d_name} must be a list of glob strings")
        domains[str(d_name)] = [p for p in patterns if p.strip()]

    full_triggers_raw = data.get("full_triggers", [])
    if not isinstance(full_triggers_raw, list) or not all(
        isinstance(p, str) for p in full_triggers_raw
    ):
        raise ManifestError("full_triggers must be a list of glob strings")
    full_triggers = [p for p in full_triggers_raw if p.strip()]

    gates_raw = data.get("gates", [])
    if not isinstance(gates_raw, list):
        raise ManifestError("gates must be a list")
    gates: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, g in enumerate(gates_raw):
        if not isinstance(g, dict):
            raise ManifestError(f"gates[{idx}] must be an object")
        gid = str(g.get("id", "")).strip()
        if not gid:
            raise ManifestError(f"gates[{idx}].id is required")
        if gid in seen_ids:
            raise ManifestError(f"Duplicate gate id: {gid!r}")
        seen_ids.add(gid)

        cmd = g.get("cmd")
        builtin = g.get("builtin")
        if cmd is not None and builtin is not None:
            raise ManifestError(f"gates[{idx}] cannot specify both 'cmd' and 'builtin'")
        if cmd is None and builtin is None:
            raise ManifestError(f"gates[{idx}] must specify either 'cmd' or 'builtin'")

        config: dict[str, Any] = {}
        if cmd is not None:
            if not isinstance(cmd, list) or not cmd or not all(isinstance(c, str) for c in cmd):
                raise ManifestError(f"gates[{idx}].cmd must be a non-empty list of strings")
            default_tier = "heavy"
        else:
            if not isinstance(builtin, str) or builtin not in SUPPORTED_BUILTINS:
                raise ManifestError(f"gates[{idx}].builtin invalid: {builtin!r}")
            config_raw = g.get("config", {})
            if config_raw is None:
                config_raw = {}
            if not isinstance(config_raw, dict):
                raise ManifestError(f"gates[{idx}].config must be an object")
            for req_key in BUILTIN_REQUIRED_CONFIG.get(builtin, ()):
                val = config_raw.get(req_key)
                if not isinstance(val, str) or not val.strip():
                    raise ManifestError(f"gates[{idx}].config.{req_key} must be a non-empty string")
            if builtin == "smoke_roundtrip":
                scmd = config_raw.get("smoke_cmd")
                sweep = bool(config_raw.get("openapi_get_sweep", False))
                has_scmd = isinstance(scmd, list) and bool(scmd) and all(isinstance(x, str) and x for x in scmd)
                if not has_scmd and not sweep:
                    raise ManifestError(f"gates[{idx}].config.smoke_cmd must be a non-empty list of strings")
                if sweep and not (config_raw.get("base_url") or config_raw.get("health_url")):
                    raise ManifestError(f"gates[{idx}].config.openapi_get_sweep requires base_url or health_url")
            config = dict(config_raw)
            default_tier = "static"

        tier = str(g.get("tier", default_tier))
        if tier not in SUPPORTED_TIERS:
            raise ManifestError(f"gates[{idx}].tier invalid: {tier!r}")

        g_domains = g.get("domains", ["*"])
        if not isinstance(g_domains, list) or not all(isinstance(d, str) for d in g_domains):
            raise ManifestError(f"gates[{idx}].domains must be a list of strings")

        locks = g.get("locks", [])
        if not isinstance(locks, list) or not all(isinstance(l, str) for l in locks):
            raise ManifestError(f"gates[{idx}].locks must be a list of strings")

        depends_on = g.get("depends_on", [])
        if not isinstance(depends_on, list) or not all(isinstance(d, str) for d in depends_on):
            raise ManifestError(f"gates[{idx}].depends_on must be a list of strings")

        env = g.get("env", {})
        if not isinstance(env, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in env.items()
        ):
            raise ManifestError(f"gates[{idx}].env must be a string->string object")

        raw_xw = g.get("xdist_workers")
        xdist_workers: int | str | None = None
        if raw_xw is not None:
            if raw_xw == "auto":
                xdist_workers = "auto"
            elif not isinstance(raw_xw, bool) and isinstance(raw_xw, int) and raw_xw >= 1:
                xdist_workers = raw_xw
            else:
                raise ManifestError(f"gate {gid!r}: xdist_workers must be a positive integer or 'auto'")
        raw_xcap = g.get("xdist_max_workers")
        xdist_max_workers: int | None = None
        if raw_xcap is not None:
            if isinstance(raw_xcap, bool) or not isinstance(raw_xcap, int) or raw_xcap < 1:
                raise ManifestError(f"gate {gid!r}: xdist_max_workers must be a positive integer")
            xdist_max_workers = raw_xcap
        gates.append(
            {
                "id": gid,
                "name": str(g.get("name") or gid),
                "tier": tier,
                "domains": list(g_domains),
                "cwd": str(g.get("cwd", ".")),
                "cmd": list(cmd) if cmd is not None else None,
                "builtin": builtin,
                "config": config,
                "env": dict(env),
                "locks": list(locks),
                "depends_on": list(depends_on),
                "isolated_pytest_cache": bool(g.get("isolated_pytest_cache", False)),
                "isolated_hypothesis": bool(g.get("isolated_hypothesis", False)),
                "auto_pytest_xdist": bool(g.get("auto_pytest_xdist", False)),
                "xdist_workers": xdist_workers,
                "xdist_max_workers": xdist_max_workers,
                "wsl_ext4": dict(g["wsl_ext4"]) if isinstance(g.get("wsl_ext4"), dict) else None,
                "timeout_s": float(g.get("timeout_s", 600.0)),
                "optional": bool(g.get("optional", tier in ("e2e", "perf") or builtin == "mutation")),
                "advisory_ignore": bool(g.get("advisory_ignore", False)),
                "advisory_ignore_reason": str(g.get("advisory_ignore_reason") or "").strip(),
            }
        )

    release_raw = data.get("release", {})
    if release_raw is None:
        release_raw = {}
    if not isinstance(release_raw, dict):
        raise ManifestError("release must be an object")

    top_freshness = _normalize_freshness_rules(data.get("artifact_freshness"))
    rel_freshness = _normalize_freshness_rules(release_raw.get("artifact_freshness"))
    merged_freshness = top_freshness + rel_freshness

    release = {
        "health_url": release_raw.get("health_url"),
        "version_field": str(release_raw.get("version_field", "version")),
        "health_timeout_s": float(release_raw.get("health_timeout_s", 5.0)),
        "require_clean_tree": bool(release_raw.get("require_clean_tree", True)),
        "require_qa_stamp": bool(release_raw.get("require_qa_stamp", True)),
        "require_qa_stamp_max_age_s": int(release_raw.get("require_qa_stamp_max_age_s", 1800)),
        "docs_only_deploy_allowlist_domain": str(
            release_raw.get("docs_only_deploy_allowlist_domain", "docs_only")
        ),
        "artifact_freshness": merged_freshness,
    }

    return {
        "schema_version": 1,
        "project": project,
        "domains": domains,
        "full_triggers": full_triggers,
        "gates": gates,
        "artifact_freshness": merged_freshness,
        "release": release,
        "shared_registry": _normalize_shared_registry(data.get("shared_registry")),
    }


_DEFAULT_FORBID_ARRAY_SUFFIXES = ("_OPTIONS", "_SUB_EVENTS", "_ENUM", "_CATEGORIES")


def _normalize_shared_registry(raw: Any) -> list[dict[str, Any]]:
    import re

    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ManifestError("shared_registry must be a list")
    items: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw):
        if not isinstance(entry, dict):
            raise ManifestError(f"shared_registry[{idx}] must be an object")
        canon = entry.get("canonical_file")
        if canon is not None and (not isinstance(canon, str) or not canon.strip()):
            raise ManifestError(f"shared_registry[{idx}].canonical_file must be a non-empty string")
        comp = entry.get("component") or canon
        if not isinstance(comp, str) or not comp.strip():
            raise ManifestError(f"shared_registry[{idx}].component must be a non-empty string")
        patterns = list(entry.get("forbid_patterns") or [])
        fca = entry.get("forbid_const_arrays")
        if fca:
            suffixes = list(_DEFAULT_FORBID_ARRAY_SUFFIXES) if fca is True else list(fca)
            if not suffixes or not all(isinstance(s, str) and s.strip() for s in suffixes):
                raise ManifestError(f"shared_registry[{idx}].forbid_const_arrays must be true or a non-empty list of suffixes")
            joined = "|".join(re.escape(s.strip()) for s in suffixes)
            patterns.append(rf"\bconst\s+[A-Z][A-Z0-9_]*(?:{joined})\s*(?::[^=]+)?=\s*\[")
        if not patterns or not all(isinstance(p, str) and p for p in patterns):
            raise ManifestError(f"shared_registry[{idx}].forbid_patterns must be a non-empty list of regex strings")
        for p in patterns:
            try:
                re.compile(p)
            except re.error as exc:
                raise ManifestError(f"shared_registry[{idx}].forbid_patterns invalid regex {p!r}: {exc}") from exc
        paths = entry.get("paths", ["**/*"])
        exclude = list(entry.get("exclude", []))
        if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
            raise ManifestError(f"shared_registry[{idx}].paths must be a list of strings")
        if not isinstance(exclude, list) or not all(isinstance(e, str) for e in exclude):
            raise ManifestError(f"shared_registry[{idx}].exclude must be a list of strings")
        if isinstance(canon, str) and canon.strip():
            canon_norm = canon.strip().replace("\\", "/")
            if canon_norm not in [e.replace("\\", "/") for e in exclude]:
                exclude.append(canon_norm)
        raw_max = entry.get("max_count")
        max_count: int | None = None
        if raw_max is not None:
            if isinstance(raw_max, bool) or not isinstance(raw_max, int) or raw_max < 0:
                raise ManifestError(f"shared_registry[{idx}].max_count must be a non-negative integer")
            max_count = raw_max
        items.append({
            "id": str(entry.get("id") or Path(comp.strip()).stem),
            "component": comp.strip().replace("\\", "/"),
            "forbid_patterns": patterns,
            "paths": list(paths),
            "exclude": [e.replace("\\", "/") for e in exclude],
            "message": str(entry.get("message") or f"Reuse shared component {comp.strip()}"),
            "skip_comments": bool(entry.get("skip_comments", False)),
            "ignore_case": bool(entry.get("ignore_case", False)),
            "max_count": max_count,
            "diff_only": bool(entry.get("diff_only", False)),
        })
    return items


def load_manifest(
    repo_root: str | Path,
    manifest_path: str | Path | None = None,
) -> dict[str, Any]:
    """Load and validate gate_manifest.json from a repository."""
    root = Path(repo_root).resolve()
    path = Path(manifest_path) if manifest_path is not None else (root / DEFAULT_MANIFEST_NAME)
    if not path.is_absolute():
        path = root / path
    if not path.exists():
        raise ManifestError(f"Manifest not found: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ManifestError(f"Invalid JSON in {path}: {exc}") from exc
    return validate_manifest(raw)


def parse_version_text(
    text: str,
    suffix: str,
    version_field: str = "version",
) -> str | None:
    """Parse and normalize a version string from JSON, TOML, or plain text content."""
    cleaned = text.strip()
    if not cleaned:
        return None
    suf = suffix.lower()
    if suf == ".json":
        try:
            data = json.loads(cleaned)
            if isinstance(data, dict):
                val = extract_nested_field(data, version_field)
                return normalize_version(str(val)) if val is not None else None
        except json.JSONDecodeError:
            return None
        return None
    if suf == ".toml":
        try:
            import tomllib  # Python 3.11+

            data = tomllib.loads(cleaned)
            val = extract_nested_field(data, version_field)
            if val is None and "project" in data and isinstance(data["project"], dict):
                val = data["project"].get("version")
            return normalize_version(str(val)) if val is not None else None
        except Exception:
            m = re.search(r'^\s*version\s*=\s*["\']([^"\']+)["\']', cleaned, re.MULTILINE)
            return normalize_version(m.group(1)) if m else None
    return normalize_version(cleaned.splitlines()[0].strip())


def read_local_version(
    repo_root: str | Path,
    version_file: str = "version.json",
    version_field: str = "version",
) -> str | None:
    """Read and normalize the local project version from JSON, TOML, or plain text."""
    root = Path(repo_root).resolve()
    vpath = root / version_file
    if not vpath.exists():
        return None
    text = vpath.read_text(encoding="utf-8").strip()
    if not text:
        return None

    parsed = parse_version_text(text, vpath.suffix, version_field=version_field)
    if parsed is not None:
        return parsed

    if vpath.suffix.lower() == ".toml":
        is_dynamic = False
        try:
            import tomllib  # Python 3.11+

            data = tomllib.loads(text)
            if "project" in data and isinstance(data["project"], dict):
                dyn = data["project"].get("dynamic") or []
                is_dynamic = isinstance(dyn, list) and "version" in dyn
        except Exception:
            is_dynamic = bool(re.search(r"dynamic\s*=\s*\[[^\]]*['\"]version['\"]", text))
        if is_dynamic:
            pkg = root / "package.json"
            if pkg.is_file():
                try:
                    pkg_ver = json.loads(pkg.read_text(encoding="utf-8")).get("version")
                    if pkg_ver:
                        return normalize_version(str(pkg_ver))
                except Exception:
                    pass
            from .diff_classifier import discover_latest_tag

            tag = discover_latest_tag(root)
            if tag:
                return normalize_version(tag)
    return None
