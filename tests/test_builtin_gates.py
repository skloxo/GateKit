from pathlib import Path

from gatekit.builtin_gates import check_code_bloat, check_i18n_parity, check_secrets_guard


def test_code_bloat_ratchet(tmp_path: Path):
    src = tmp_path / "app"
    src.mkdir()
    (src / "small.py").write_text("x = 1\n" * 10, encoding="utf-8")
    (src / "big.py").write_text("x = 1\n" * 310, encoding="utf-8")

    ok, _, meta = check_code_bloat(tmp_path, [src], soft_limit=200, hard_cap=300)
    assert not ok
    assert meta["hard_failures"] == 1

    ok2, _, meta2 = check_code_bloat(tmp_path, [src], soft_limit=200, hard_cap=300, ratchet={"app/big.py": 310})
    assert ok2
    assert meta2["hard_failures"] == 0


def test_i18n_parity(tmp_path: Path):
    zh = tmp_path / "zh.ts"
    en = tmp_path / "en.ts"
    zh.write_text("export const zh = { title: '标题', ok: '确认' };\n", encoding="utf-8")
    en.write_text("export const en = { title: 'Title', ok: 'OK' };\n", encoding="utf-8")
    ok, _, meta = check_i18n_parity(zh, en)
    assert ok and meta["i18n_keys"] == 2

    en.write_text("export const en = { title: 'Title' };\n", encoding="utf-8")
    ok2, _, meta2 = check_i18n_parity(zh, en)
    assert not ok2 and meta2["diff_count"] == 1


def test_secrets_guard(tmp_path: Path):
    src = tmp_path / "src"
    src.mkdir()
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (src / "ok.py").write_text('API_SECRET = "changeme_placeholder"\n', encoding="utf-8")
    ok, _, _ = check_secrets_guard(tmp_path, [src])
    assert ok

    (src / "bad.py").write_text('TOKEN = "ghp_1234567890abcdefghij123456"\n', encoding="utf-8")
    ok2, _, meta2 = check_secrets_guard(tmp_path, [src])
    assert not ok2 and meta2["findings"] == 1
