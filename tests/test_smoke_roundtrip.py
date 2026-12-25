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
        startup_timeout_s=15.0,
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


def test_smoke_roundtrip_openapi_get_sweep_catches_500_and_skips_params(tmp_path: Path):
    port = _free_port()
    srv_script = tmp_path / "openapi_srv.py"
    srv_script.write_text(
        "import json\n"
        "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
        "SPEC = {\n"
        "  'paths': {\n"
        "    '/api/ok': {'get': {}},\n"
        "    '/api/auth': {'get': {}},\n"
        "    '/api/boom': {'get': {}},\n"
        "    '/api/items/{id}': {'get': {}},\n"
        "    '/api/search': {'get': {'parameters': [{'name': 'q', 'in': 'query', 'required': True}]}},\n"
        "  }\n"
        "}\n"
        "class H(BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        if self.path == '/openapi.json':\n"
        "            body = json.dumps(SPEC).encode(); self.send_response(200); self.end_headers(); self.wfile.write(body)\n"
        "        elif self.path in ('/health', '/api/ok'):\n"
        "            self.send_response(200); self.end_headers(); self.wfile.write(b'ok')\n"
        "        elif self.path == '/api/auth':\n"
        "            self.send_response(401); self.end_headers()\n"
        "        elif self.path == '/api/boom':\n"
        "            self.send_response(500); self.end_headers(); self.wfile.write(b'ModuleNotFoundError')\n"
        "        else:\n"
        "            self.send_response(404); self.end_headers()\n"
        "    def log_message(self, *a): pass\n"
        f"HTTPServer(('127.0.0.1', {port}), H).serve_forever()\n",
        encoding="utf-8",
    )

    # 1. Sweep catches /api/boom 500 while accepting 200 (/api/ok) & 401 (/api/auth) and skipping /api/items/{id} & /api/search
    res_fail = run_smoke_roundtrip(
        tmp_path,
        server_cmd=[sys.executable, str(srv_script)],
        health_url=f"http://127.0.0.1:{port}/health",
        openapi_get_sweep=True,
        startup_timeout_s=15.0,
    )
    assert res_fail.passed is False
    assert "checked=3, failures=1" in res_fail.summary
    assert any("[sweep_500] GET /api/boom -> HTTP 500" in d for d in res_fail.details)

    # 2. Excluding /api/boom passes
    res_ok = run_smoke_roundtrip(
        tmp_path,
        server_cmd=[sys.executable, str(srv_script)],
        health_url=f"http://127.0.0.1:{port}/health",
        openapi_get_sweep=True,
        exclude_paths=["/api/boom"],
        startup_timeout_s=15.0,
    )
    assert res_ok.passed is True
    assert "checked=2, failures=0" in res_ok.summary

    # 3. Remote host hard-lock refuses non-local URL by default
    res_remote = run_smoke_roundtrip(
        tmp_path,
        openapi_get_sweep=True,
        base_url="https://example.com",
    )
    assert res_remote.passed is False
    assert "refused non-local host" in res_remote.summary
