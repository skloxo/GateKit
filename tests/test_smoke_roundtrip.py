"""Unit tests for the declarative smoke_roundtrip persistence gate."""

from __future__ import annotations

import socket
import sys
from pathlib import Path

import pytest

from gatekit.cli import main as cli_main
from gatekit.manifest import ManifestError, validate_manifest
from gatekit.smoke_roundtrip import run_smoke_roundtrip


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_manifest_validates_smoke_roundtrip():
    m = validate_manifest({
        "schema_version": 1,
        "project": {"name": "demo"},
        "domains": {"backend": ["src/**"]},
        "gates": [{
            "id": "smoke",
            "builtin": "smoke_roundtrip",
            "tier": "e2e",
            "config": {"smoke_cmd": [sys.executable, "-c", "print('ok')"]},
        }],
    })
    assert m["gates"][0]["optional"] is True

    with pytest.raises(ManifestError, match="smoke_cmd"):
        validate_manifest({
            "schema_version": 1,
            "project": {"name": "demo"},
            "domains": {"backend": ["src/**"]},
            "gates": [{"id": "smoke", "builtin": "smoke_roundtrip", "config": {}}],
        })


def test_smoke_roundtrip_server_health_and_teardown(tmp_path: Path):
    port = _free_port()
    marker = tmp_path / "teardown.txt"
    srv_script = tmp_path / "srv.py"
    srv_script.write_text(
        "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
        "class H(BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        self.send_response(200); self.end_headers(); self.wfile.write(b'ok')\n"
        "    def log_message(self, *a): pass\n"
        f"HTTPServer(('127.0.0.1', {port}), H).serve_forever()\n",
        encoding="utf-8",
    )

    res = run_smoke_roundtrip(
        tmp_path,
        server_cmd=[sys.executable, str(srv_script)],
        health_url=f"http://127.0.0.1:{port}/health",
        smoke_cmd=[sys.executable, "-c", f"import urllib.request; assert urllib.request.urlopen('http://127.0.0.1:{port}/health').read() == b'ok'"],
        teardown_cmd=[sys.executable, "-c", f"open({str(marker)!r}, 'w').write('done')"],
        startup_timeout_s=5.0,
    )
    assert res.passed is True
    assert marker.read_text(encoding="utf-8") == "done"


def test_smoke_roundtrip_runs_under_include_optional(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "smk"\nversion = "0.1.0"\n', encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "gate_manifest.json").write_text(
        '{"schema_version": 1, "project": {"name": "smk"}, "domains": {"backend": ["src/**"]}, '
        '"gates": [{"id": "smoke", "builtin": "smoke_roundtrip", "tier": "e2e", '
        '"config": {"smoke_cmd": ["' + sys.executable.replace("\\", "\\\\") + '", "-c", "print(123)"]}}]}',
        encoding="utf-8",
    )
    assert cli_main(["verify", "--repo", str(tmp_path), "--full", "--include-optional"]) == 0
