"""Automated guard ensuring GateKit source stays 100% generic and free of private/project coupling."""

from __future__ import annotations

import re
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "gatekit"

FORBIDDEN_PATTERNS = (
    (re.compile(r"(?i)c:\\\\?users\\\\"), "Windows user home path"),
    (re.compile(r"/Users/[A-Za-z0-9_.-]+"), "macOS user home path"),
    (re.compile(r"/home/[A-Za-z0-9_.-]+"), "Linux user home path"),
    (re.compile(r"(?i)tide\.red"), "private domain"),
    (re.compile(r"(?i)openviking"), "specific business project name"),
)


def test_gatekit_source_has_no_private_paths_or_project_coupling():
    violations: list[str] = []
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        text = py_file.read_text(encoding="utf-8")
        for ln_no, line in enumerate(text.splitlines(), 1):
            for rx, label in FORBIDDEN_PATTERNS:
                if rx.search(line):
                    violations.append(f"{py_file.relative_to(SRC_ROOT)}:{ln_no} ({label})")
    assert not violations, f"Engine purity violations found: {violations}"
