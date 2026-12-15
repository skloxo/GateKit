"""Tests for declarative ratchet (max_count / ratchet file) and diff_only in shared_registry & ast_grep."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from gatekit.diff_classifier import ChangesetResult
from gatekit.manifest import ManifestError, _normalize_shared_registry
from gatekit.ratchet_utils import evaluate_ast_grep_items
from gatekit.shared_registry import run_shared_registry_builtin


def test_shared_registry_inline_max_count_freeze_tighten_and_breach(tmp_path: Path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.tsx").write_text("<button>1</button>\n<button>2</button>\n", encoding="utf-8")

    rule = {
        "id": "no-raw-button",
        "component": "src/ui/Button.tsx",
        "paths": ["src/**/*.tsx"],
        "forbid_patterns": ["<button>"],
        "message": "use Button",
        "max_count": 2,
    }
    res_eq = run_shared_registry_builtin(tmp_path, rules=[rule])
    assert res_eq.passed is True
    assert "ratchet_ok" in res_eq.summary

    rule_loose = {**rule, "max_count": 3}
    res_tighten = run_shared_registry_builtin(tmp_path, rules=[rule_loose])
    assert res_tighten.passed is True
    assert "tighten: no-raw-button: 2<3" in res_tighten.summary

    rule_strict = {**rule, "max_count": 1}
    res_fail = run_shared_registry_builtin(tmp_path, rules=[rule_strict])
    assert res_fail.passed is False
    assert res_fail.errors == 1
    assert any("[ratchet] no-raw-button: 2 > max_count=1" in d for d in res_fail.details)


def test_shared_registry_ratchet_file_and_diff_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    src = tmp_path / "src"
    src.mkdir()
    (src / "legacy.tsx").write_text("const a: any = 1;\nconst b: any = 2;\n", encoding="utf-8")
    (src / "new_file.tsx").write_text("const ok: number = 1;\n", encoding="utf-8")
    r_file = tmp_path / "ratchet.json"
    r_file.write_text(json.dumps({"ts-any": 2}), encoding="utf-8")

    rule = {
        "id": "ts-any",
        "component": "typed",
        "paths": ["src/**/*.tsx"],
        "forbid_patterns": [r":\s*any\b"],
        "message": "avoid any",
    }
    res_file = run_shared_registry_builtin(tmp_path, rules=[rule], ratchet="ratchet.json")
    assert res_file.passed is True

    monkeypatch.setattr(
        "gatekit.diff_classifier.collect_changeset",
        lambda root, base_ref=None: ChangesetResult(files=["src/new_file.tsx"]),
    )
    res_diff = run_shared_registry_builtin(tmp_path, rules=[rule], diff_only=True)
    assert res_diff.passed is True
    assert res_diff.summary == "clean"


def test_ast_grep_ratchet_and_diff_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    items = [
        {"ruleId": "ts-any", "severity": "error", "file": "src/legacy.ts", "range": {"start": {"line": 0}}, "message": "no any"},
        {"ruleId": "ts-any", "severity": "error", "file": "src/legacy.ts", "range": {"start": {"line": 1}}, "message": "no any"},
        {"ruleId": "raw-btn", "severity": "error", "file": "src/new.tsx", "range": {"start": {"line": 2}}, "message": "no btn"},
    ]

    # Per-rule ratchet file: ts-any<=2 ok, raw-btn<=0 fails
    r_file = tmp_path / "ast_ratchet.json"
    r_file.write_text(json.dumps({"ts-any": 3, "raw-btn": 0}), encoding="utf-8")
    passed, err_cnt, _, summary, details = evaluate_ast_grep_items(tmp_path, items, ratchet="ast_ratchet.json")
    assert passed is False
    assert err_cnt == 1
    assert "ratchet_breaches=1" in summary
    assert any("raw-btn" in d for d in details)

    # Global max_count ceiling with tighten hint
    passed2, err_cnt2, _, summary2, _ = evaluate_ast_grep_items(tmp_path, items, max_count=5)
    assert passed2 is True and err_cnt2 == 0
    assert "tighten: 3<5" in summary2

    # diff_only filters out legacy.ts and only checks src/new.tsx
    monkeypatch.setattr(
        "gatekit.diff_classifier.collect_changeset",
        lambda root, base_ref=None: ChangesetResult(files=["src/new.tsx"]),
    )
    passed3, err_cnt3, _, _, details3 = evaluate_ast_grep_items(tmp_path, items, diff_only=True)
    assert passed3 is False and err_cnt3 == 1
    assert len(details3) == 1 and "raw-btn" in details3[0]


def test_manifest_validates_shared_registry_max_count():
    ok = _normalize_shared_registry([
        {"component": "ui/Btn.tsx", "forbid_patterns": ["<button>"], "max_count": 10, "diff_only": True}
    ])
    assert ok[0]["max_count"] == 10 and ok[0]["diff_only"] is True

    with pytest.raises(ManifestError):
        _normalize_shared_registry([
            {"component": "ui/Btn.tsx", "forbid_patterns": ["<button>"], "max_count": -1}
        ])
