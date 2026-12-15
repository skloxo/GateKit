"""Core zero-dependency static gates: Code Bloat, I18N Parity, and Secrets Guard."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable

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
