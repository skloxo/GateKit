"""Unit tests for GateKit declarative `changelog_guard` builtin gate."""

from __future__ import annotations

import json
from pathlib import Path

from gatekit.changelog_guard_gate import run_changelog_guard_gate
from gatekit.scheduler import run_gates_parallel


def test_changelog_guard_passes_valid_sections_and_respects_since_version(tmp_path: Path):
    (tmp_path / "CHANGELOG.md").write_text(
        "# Changelog\n\n"
        "## [0.2.1] - 2026-12-15 (体验优化)\n"
        "- **首页提速**：列表加载更快更稳定。\n"
        "- 修复导出表格偶发错位问题。\n\n"
        "## [0.1.0] - 2026-11-01\n"
        "- legacy `snake_case_id` item allowed before since_version.\n",
        encoding="utf-8",
    )
    (tmp_path / "version.json").write_text(
        json.dumps({"version": "0.2.1", "description": "首页提速与导出修复"}, ensure_ascii=False),
        encoding="utf-8",
    )

    ok, summary, meta = run_changelog_guard_gate(
        tmp_path,
        since_version="0.2.0",
        require_title=True,
        title_max_len=28,
        min_items=1,
        max_items=3,
        item_max_len=55,
        section_max_len=140,
        plain_language=True,
        forbidden_terms=["FastAPI", "SQLite"],
        extra_text_fields=[{"path": "version.json", "field": "description", "max_len": 28, "required": True}],
    )
    assert ok is True
    assert meta["checked_versions"] == 1
    assert meta["violations_count"] == 0
    assert "1 version(s)" in summary


def test_changelog_guard_flags_code_leaks_jargon_and_length(tmp_path: Path):
    (tmp_path / "CHANGELOG.md").write_text(
        "# Changelog\n\n"
        "## [0.2.0] - 2026-12-15\n"
        "- 修复 `app.py` 中 user_profile 与 FastAPI 接口 `/api/v1/items` 问题。\n"
        "- 新增 [详情](https://example.com) 链接。\n"
        "- 第三条说明。\n"
        "- 第四条超出上限。\n",
        encoding="utf-8",
    )
    (tmp_path / "version.json").write_text(json.dumps({"version": "0.2.0", "description": ""}), encoding="utf-8")

    ok, _summary, meta = run_changelog_guard_gate(
        tmp_path,
        require_title=True,
        min_items=1,
        max_items=3,
        item_max_len=20,
        plain_language=True,
        forbidden_terms=["FastAPI"],
        extra_text_fields=[{"path": "version.json", "field": "description", "required": True}],
    )
    assert ok is False
    joined = "\n".join(meta["details"])
    assert "missing section title" in joined
    assert "item count 4" in joined
    assert "[backtick]" in joined
    assert "[source_filename]" in joined
    assert "[snake_case_id]" in joined
    assert "[forbidden_term]" in joined
    assert "[markdown_link]" in joined
    assert "missing required field 'description'" in joined


def test_changelog_guard_require_current_version_and_scheduler_integration(tmp_path: Path):
    (tmp_path / "version.json").write_text(json.dumps({"version": "1.2.3"}), encoding="utf-8")
    (tmp_path / "gate_manifest.json").write_text(
        json.dumps({"project": {"name": "demo", "version_file": "version.json", "version_field": "version"}}),
        encoding="utf-8",
    )
    (tmp_path / "CHANGELOG.md").write_text("## [1.2.2] - 2026-12-14 (旧版)\n- 修复问题。\n", encoding="utf-8")

    sched = run_gates_parallel(
        [
            {
                "id": "changelog",
                "name": "Changelog Guard",
                "tier": "static",
                "domains": ["*"],
                "builtin": "changelog_guard",
                "config": {"require_current_version": True},
            }
        ],
        tmp_path,
    )
    assert sched.all_passed is False
    assert "missing section for current version v1.2.3" in "\n".join(sched.results[0].details.get("details", []))
