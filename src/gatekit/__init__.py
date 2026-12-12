"""GateKit: Universal Cross-Project Smart Gate & Release Guard Engine (zero external deps)."""

from .audit_gates import (
    AuditGateResult,
    run_ast_grep_gate,
    run_jscpd_gate,
    run_knip_gate,
    run_project_audits,
    run_shacl_gate,
)
from .builtin_gates import (
    check_code_bloat,
    check_i18n_parity,
    check_secrets_guard,
    resolve_builtin_gate,
)
from .diff_classifier import (
    ChangesetResult,
    ClassificationResult,
    classify_files,
    classify_repo,
    collect_changeset,
    discover_latest_tag,
    find_git_executable,
    match_any_glob,
    match_glob,
    normalize_rel_path,
    select_gates_for_classification,
)
from .doctor import (
    DoctorCheck,
    DoctorReport,
    run_doctor,
)
from .hook_installer import (
    HookInstallResult,
    install_antigravity_hook,
    uninstall_antigravity_hook,
)
from .manifest import (
    DEFAULT_MANIFEST_NAME,
    ManifestError,
    format_tag,
    load_manifest,
    normalize_version,
    read_local_version,
    validate_manifest,
)
from .release_guard import (
    DriftReport,
    ProjectDriftEntry,
    ReleaseCheckResult,
    check_artifact_freshness,
    drift_watch,
    fetch_live_version,
    get_dirty_files,
    verify_release_readiness,
)
from .scaffold import (
    DetectedProject,
    InitResult,
    build_manifest_template,
    detect_project_stack,
    scaffold_project,
)
from .scheduler import (
    GateResult,
    GateRunContext,
    GateSpec,
    ScheduleResult,
    recommended_pytest_workers,
    run_gates_parallel,
)
from .stamp import (
    DEFAULT_SUMMARY_PATH,
    StampVerificationResult,
    compute_tree_fingerprint,
    read_qa_stamp,
    stamp_covers_requirement,
    verify_qa_stamp,
    write_qa_stamp,
)

def _resolve_version() -> str:
    """Resolve GateKit version from pyproject.toml (editable/source) or package metadata."""
    import re
    from pathlib import Path

    pyproject = Path(__file__).resolve().parents[2] / "pyproject.toml"
    if pyproject.is_file():
        try:
            text = pyproject.read_text(encoding="utf-8")
            try:
                import tomllib  # Python 3.11+

                ver = tomllib.loads(text).get("project", {}).get("version")
                if ver:
                    return str(ver)
            except ImportError:
                m = re.search(r'^\s*version\s*=\s*["\']([^"\']+)["\']', text, re.MULTILINE)
                if m:
                    return m.group(1)
        except Exception:
            pass
    try:
        from importlib.metadata import version

        return version("gatekit")
    except Exception:
        return "0.0.0"


__version__ = _resolve_version()


def get_version_info() -> str:
    """Return GateKit semantic version + git short SHA (when running from editable repo)."""
    import subprocess
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[2]
    if (repo_root / ".git").exists():
        try:
            res = subprocess.run(
                [find_git_executable(), "-c", "safe.directory=*", "-C", str(repo_root), "rev-parse", "--short", "HEAD"],
                capture_output=True,
                text=True,
                timeout=2,
            )
            sha = res.stdout.strip()
            if res.returncode == 0 and sha:
                return f"{__version__} ({sha})"
        except Exception:
            pass
    return __version__

__all__ = [
    "__version__",
    "get_version_info",
    "DEFAULT_MANIFEST_NAME",
    "DEFAULT_SUMMARY_PATH",
    "ManifestError",
    "ChangesetResult",
    "ClassificationResult",
    "GateSpec",
    "GateRunContext",
    "GateResult",
    "ScheduleResult",
    "StampVerificationResult",
    "ReleaseCheckResult",
    "ProjectDriftEntry",
    "DriftReport",
    "AuditGateResult",
    "run_ast_grep_gate",
    "run_shacl_gate",
    "run_knip_gate",
    "run_jscpd_gate",
    "run_project_audits",
    "check_code_bloat",
    "check_i18n_parity",
    "check_secrets_guard",
    "resolve_builtin_gate",
    "load_manifest",
    "validate_manifest",
    "read_local_version",
    "normalize_version",
    "format_tag",
    "normalize_rel_path",
    "match_glob",
    "match_any_glob",
    "discover_latest_tag",
    "find_git_executable",
    "collect_changeset",
    "classify_files",
    "classify_repo",
    "select_gates_for_classification",
    "recommended_pytest_workers",
    "run_gates_parallel",
    "compute_tree_fingerprint",
    "write_qa_stamp",
    "read_qa_stamp",
    "verify_qa_stamp",
    "stamp_covers_requirement",
    "fetch_live_version",
    "get_dirty_files",
    "check_artifact_freshness",
    "verify_release_readiness",
    "drift_watch",
    "DetectedProject",
    "InitResult",
    "detect_project_stack",
    "build_manifest_template",
    "scaffold_project",
    "HookInstallResult",
    "install_antigravity_hook",
    "uninstall_antigravity_hook",
    "DoctorCheck",
    "DoctorReport",
    "run_doctor",
]
