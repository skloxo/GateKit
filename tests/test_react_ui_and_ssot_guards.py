"""Tests for built-in react_ui ast-grep preset and shared_registry canonical/dictionary guards."""

from __future__ import annotations

from pathlib import Path

from gatekit.audit_gates import find_tool_binary, run_ast_grep_gate
from gatekit.shared_registry import run_shared_registry_builtin


def test_react_ui_ast_grep_preset_live_precision(tmp_path: Path):
    if find_tool_binary("ast-grep", "ast-grep", "AST_GREP_BIN") is None:
        return
    src = tmp_path / "frontend" / "src"
    src.mkdir(parents=True)

    # Bad TSX: raw enum interpolation + mixed CN/EN parenthetical copy
    (src / "BadPanel.tsx").write_text(
        "\n".join([
            "export function BadPanel({ d, order }: any) {",
            "  return (",
            "    <div>",
            "      <span>{d.status}</span>",
            "      <span>{order.order_type}</span>",
            "      <img src=\"/a.png\" alt=\"raw\" />",
            "      <img src=\"/b.png\"></img>",
            "      <label>整改后现场照片 (After Photo)</label>",
            '      <input placeholder="工单状态 (Order Status)" />',
            "    </div>",
            "  );",
            "}",
        ]) + "\n",
        encoding="utf-8",
    )

    # Clean TSX: prop passing, mapped helper, allowed tech units (Mbps/Excel)
    (src / "GoodPanel.tsx").write_text(
        "\n".join([
            "const formatStatus = (s: string) => s;",
            "export function GoodPanel({ d }: any) {",
            "  // 内部注释 (Internal Comment)",
            "  return (",
            "    <div>",
            "      <Badge status={d.status} />",
            "      <UnifiedImage src=\"/ok.webp\" alt=\"ok\" />",
            "      <span>{formatStatus(d.status)}</span>",
            "      <span>带宽上限 (Mbps)</span>",
            "      <span>导出报表 (Excel)</span>",
            "    </div>",
            "  );",
            "}",
        ]) + "\n",
        encoding="utf-8",
    )

    res = run_ast_grep_gate(tmp_path, targets=["frontend/src"], preset="react_ui")
    assert res.passed is False
    assert res.gate == "ast_grep:react_ui"
    joined = "\n".join(res.details)
    assert "no-raw-enum-in-jsx" in joined
    assert "no-mixed-cn-en-parens" in joined
    assert "no-raw-img" in joined
    assert "BadPanel.tsx" in joined
    assert "GoodPanel.tsx" not in joined


def test_shared_registry_forbid_const_arrays_and_canonical_file(tmp_path: Path):
    comp = tmp_path / "frontend" / "src" / "components"
    pages = tmp_path / "frontend" / "src" / "pages"
    comp.mkdir(parents=True)
    pages.mkdir(parents=True)

    # Canonical drawer itself MUST be auto-exempted
    (comp / "OrderDetailDrawer.tsx").write_text(
        "export const OrderDetailDrawer = () => <Drawer open />;\n",
        encoding="utf-8",
    )
    # Duplicate drawer + hardcoded dictionary array in page -> MUST be caught
    (pages / "MobileHistoryTab.tsx").write_text(
        "\n".join([
            "const SANITATION_SUB_EVENTS: string[] = ['a', 'b'];",
            "export const MobileHistoryTab = () => <Drawer open />;",
        ]) + "\n",
        encoding="utf-8",
    )

    rules = [
        {
            "id": "no_hardcoded_dicts",
            "component": "GET /api/v1/options",
            "forbid_const_arrays": ["_OPTIONS", "_SUB_EVENTS"],
            "paths": ["frontend/src/**/*.tsx"],
        },
        {
            "id": "canonical_order_drawer",
            "canonical_file": "frontend/src/components/OrderDetailDrawer.tsx",
            "forbid_patterns": [r"<Drawer\b"],
            "paths": ["frontend/src/**/*.tsx"],
        },
    ]

    res = run_shared_registry_builtin(tmp_path, rules=rules)
    assert res.passed is False
    assert res.errors == 2
    joined = "\n".join(res.details)
    assert "[no_hardcoded_dicts] frontend/src/pages/MobileHistoryTab.tsx:1" in joined
    assert "[canonical_order_drawer] frontend/src/pages/MobileHistoryTab.tsx:2" in joined
    assert "OrderDetailDrawer.tsx:1" not in joined
