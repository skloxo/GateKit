"""Working-tree fingerprint and atomic QA stamp management inside reports/summary.json (C5)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .diff_classifier import find_git_executable, normalize_rel_path
from .manifest import normalize_version

DEFAULT_SUMMARY_PATH = "reports/summary.json"


def _run_git_bytes(repo_root: Path, args: list[str], timeout_s: float = 20.0) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [find_git_executable(), "-c", "core.quotepath=false", *args],
        cwd=str(repo_root),
        capture_output=True,
        timeout=timeout_s,
    )


def _should_ignore_path(rel_path: str, ignore_norm: set[str]) -> bool:
    norm = normalize_rel_path(rel_path)
    if norm in ignore_norm:
        return True
    for ign in ignore_norm:
        if norm.startswith(f"{ign}.tmp."):
            return True
    return False


def compute_tree_fingerprint(
    repo_root: str | Path,
    *,
    ignore_paths: tuple[str, ...] = (DEFAULT_SUMMARY_PATH,),
) -> str:
    """Compute sha256(HEAD commit + sorted git status --porcelain + diff & untracked content hash).

    Excludes the QA stamp summary file itself so writing reports/summary.json does not
    perturb the fingerprint in repositories that do not gitignore reports/.
    """
    root = Path(repo_root).resolve()
    ignore_norm = {normalize_rel_path(p) for p in ignore_paths if p}

    inside = _run_git_bytes(root, ["rev-parse", "--is-inside-work-tree"])
    if inside.returncode != 0 or inside.stdout.strip().lower() != b"true":
        err = inside.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Not a git repository: {root} ({err})")

    head_res = _run_git_bytes(root, ["rev-parse", "HEAD"])
    has_head = head_res.returncode == 0
    head_sha = head_res.stdout.decode("utf-8", errors="replace").strip() if has_head else "NO_HEAD"

    status_res = _run_git_bytes(root, ["status", "--porcelain", "-uall"])
    if status_res.returncode != 0:
        err = status_res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git status --porcelain failed: {err}")

    raw_lines = status_res.stdout.decode("utf-8", errors="replace").splitlines()
    filtered_porcelain: list[str] = []
    untracked_files: list[str] = []

    for line in raw_lines:
        if len(line) < 4:
            continue
        code = line[:2]
        path_part = line[3:]
        # Handle renames: "R  old -> new"
        if " -> " in path_part:
            path_check = path_part.split(" -> ", 1)[1]
        else:
            path_check = path_part
        if _should_ignore_path(path_check, ignore_norm):
            continue
        norm_line = f"{code} {normalize_rel_path(path_part)}"
        filtered_porcelain.append(norm_line)
        if code == "??":
            untracked_files.append(normalize_rel_path(path_check))

    filtered_porcelain.sort()
    untracked_files.sort()

    diff_hasher = hashlib.sha256()
    if has_head:
        diff_res = _run_git_bytes(root, ["diff", "HEAD"])
        if diff_res.returncode != 0:
            err = diff_res.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"git diff HEAD failed: {err}")
        diff_hasher.update(b"DIFF_HEAD\n")
        diff_hasher.update(diff_res.stdout)
    else:
        for label, cmd in ((b"DIFF_CACHED\n", ["diff", "--cached"]), (b"DIFF_WT\n", ["diff"])):
            dr = _run_git_bytes(root, cmd)
            diff_hasher.update(label)
            diff_hasher.update(dr.stdout)

    # Include untracked file contents so editing an untracked file invalidates the fingerprint
    for u_rel in untracked_files:
        u_path = root / u_rel
        diff_hasher.update(f"\nUNTRACKED:{u_rel}\n".encode("utf-8"))
        if u_path.is_file():
            try:
                diff_hasher.update(u_path.read_bytes())
            except OSError:
                diff_hasher.update(b"<UNREADABLE>")

    diff_digest = diff_hasher.hexdigest()

    final_hasher = hashlib.sha256()
    final_hasher.update(f"HEAD:{head_sha}\n".encode("utf-8"))
    final_hasher.update("PORCELAIN:\n".encode("utf-8"))
    for line in filtered_porcelain:
        final_hasher.update(f"{line}\n".encode("utf-8"))
    final_hasher.update(f"DIFF_SHA256:{diff_digest}\n".encode("utf-8"))
    return final_hasher.hexdigest()


def _atomic_write_json(target: Path, payload: dict[str, Any]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f"{target.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    content = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        last_err: OSError | None = None
        for delay in (0.01, 0.025, 0.05):
            try:
                os.replace(tmp, target)
                return
            except PermissionError as exc:
                last_err = exc
                time.sleep(delay)
        if last_err is not None:
            raise last_err
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def write_qa_stamp(
    repo_root: str | Path,
    *,
    mode: str,
    domains: list[str],
    all_passed: bool,
    version: str = "",
    summary_path: str = DEFAULT_SUMMARY_PATH,
    extra: dict[str, Any] | None = None,
    generated_ts: float | None = None,
) -> dict[str, Any]:
    """Compute tree fingerprint and atomically merge qa_stamp into reports/summary.json."""
    root = Path(repo_root).resolve()
    target = Path(summary_path)
    if not target.is_absolute():
        target = root / target

    rel_summary = normalize_rel_path(str(summary_path))
    fingerprint = compute_tree_fingerprint(root, ignore_paths=(rel_summary, DEFAULT_SUMMARY_PATH))
    now_ts = float(generated_ts if generated_ts is not None else time.time())
    iso_utc = datetime.fromtimestamp(now_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    stamp: dict[str, Any] = {
        "tree_fingerprint": fingerprint,
        "mode": str(mode),
        "domains": sorted({str(d) for d in domains}),
        "all_passed": bool(all_passed),
        "generated_ts": round(now_ts, 3),
        "generated_at": iso_utc,
        "version": normalize_version(version),
    }

    existing: dict[str, Any] = {}
    if target.exists():
        try:
            loaded = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = loaded
        except (OSError, json.JSONDecodeError):
            existing = {}

    if extra:
        for k, v in extra.items():
            if k != "qa_stamp":
                existing[k] = v
    existing["qa_stamp"] = stamp
    _atomic_write_json(target, existing)
    return stamp


def read_qa_stamp(
    repo_root: str | Path,
    *,
    summary_path: str = DEFAULT_SUMMARY_PATH,
) -> dict[str, Any] | None:
    """Read qa_stamp dict from reports/summary.json, or return None if missing/invalid."""
    root = Path(repo_root).resolve()
    target = Path(summary_path)
    if not target.is_absolute():
        target = root / target
    if not target.exists():
        return None
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    stamp = data.get("qa_stamp")
    return stamp if isinstance(stamp, dict) else None


def stamp_covers_requirement(
    stamp_mode: str,
    stamp_domains: list[str],
    required_mode: str | None,
    required_domains: list[str] | None,
) -> bool:
    """Check whether a QA stamp's (mode, domains) covers the required changeset (mode, domains)."""
    if required_mode is None and not required_domains:
        return True
    if stamp_mode == "full":
        return True
    if required_mode == "full":
        return False

    req_doms = set(required_domains or [])
    if not req_doms and required_mode:
        req_doms = {required_mode}
    stamp_doms = set(stamp_domains or [])
    if stamp_mode and stamp_mode not in ("scoped", "full"):
        stamp_doms.add(stamp_mode)

    if required_mode != "docs_only" and stamp_mode == "docs_only":
        return False
    return req_doms.issubset(stamp_doms)


@dataclass
class StampVerificationResult:
    """Outcome of verifying reports/summary.json qa_stamp against current working tree."""

    ok: bool
    errors: list[str] = field(default_factory=list)
    stamp: dict[str, Any] | None = None
    current_fingerprint: str | None = None
    age_s: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "errors": list(self.errors),
            "stamp": self.stamp,
            "current_fingerprint": self.current_fingerprint,
            "age_s": self.age_s,
        }


def verify_qa_stamp(
    repo_root: str | Path,
    *,
    max_age_s: float = 1800.0,
    required_mode: str | None = None,
    required_domains: list[str] | None = None,
    expected_version: str | None = None,
    summary_path: str = DEFAULT_SUMMARY_PATH,
    now_ts: float | None = None,
) -> StampVerificationResult:
    """Verify QA stamp exists, passed, is fresh, matches current tree fingerprint, and covers mode."""
    root = Path(repo_root).resolve()
    errors: list[str] = []

    stamp = read_qa_stamp(root, summary_path=summary_path)
    if stamp is None:
        return StampVerificationResult(
            ok=False,
            errors=[f"QA stamp missing or unreadable in {summary_path}"],
        )

    if stamp.get("all_passed") is not True:
        errors.append("QA stamp all_passed is not True")

    gen_ts = stamp.get("generated_ts")
    age_s: float | None = None
    now = float(now_ts if now_ts is not None else time.time())
    if not isinstance(gen_ts, (int, float)):
        errors.append("QA stamp missing valid numeric generated_ts")
    else:
        age_s = round(now - float(gen_ts), 3)
        if age_s < -60.0:
            errors.append(f"QA stamp generated_ts is in the future ({age_s:.1f}s)")
        elif age_s > max_age_s:
            errors.append(f"QA stamp expired: age {age_s:.1f}s exceeds max_age_s={max_age_s}s")

    rel_summary = normalize_rel_path(str(summary_path))
    current_fp: str | None = None
    try:
        current_fp = compute_tree_fingerprint(root, ignore_paths=(rel_summary, DEFAULT_SUMMARY_PATH))
    except Exception as exc:
        errors.append(f"Failed to compute current tree fingerprint: {exc}")

    stamp_fp = stamp.get("tree_fingerprint")
    if current_fp is not None and stamp_fp != current_fp:
        errors.append(
            f"QA stamp tree_fingerprint mismatch: stamp={str(stamp_fp)[:12]} current={current_fp[:12]}"
        )

    stamp_mode = str(stamp.get("mode", ""))
    stamp_domains = list(stamp.get("domains") or [])
    if not stamp_covers_requirement(stamp_mode, stamp_domains, required_mode, required_domains):
        errors.append(
            f"QA stamp mode/domains ({stamp_mode}, {stamp_domains}) does not cover "
            f"required ({required_mode}, {required_domains})"
        )

    if expected_version is not None:
        exp_norm = normalize_version(expected_version)
        stamp_ver = normalize_version(str(stamp.get("version", "")))
        if exp_norm and stamp_ver != exp_norm:
            errors.append(f"QA stamp version mismatch: stamp={stamp_ver!r} expected={exp_norm!r}")

    return StampVerificationResult(
        ok=len(errors) == 0,
        errors=errors,
        stamp=stamp,
        current_fingerprint=current_fp,
        age_s=age_s,
    )
