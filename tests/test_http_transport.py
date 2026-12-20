#!/usr/bin/env python3
"""
Tests for the Streamable HTTP transport (/mcp).

The wiring tests run against the real FastAPI app object. The end-to-end test is
marked ``network``: it needs a reachable msfrpcd on 127.0.0.1:55553 and MSF_PASSWORD
in the environment, so it only runs with ``pytest --run-network`` (and skips otherwise).
"""

import json
import os
import socket
import subprocess
import sys
import time
from unittest.mock import Mock, patch

import pytest

import MetasploitMCP
from MetasploitMCP import _transport_security_settings

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _mounted_mcp_routes():
    """Return {path: set(methods)} for the router mounted at '/' on the FastAPI app."""
    from starlette.routing import Mount

    for route in MetasploitMCP.app.routes:
        if isinstance(route, Mount) and route.path in ("", "/"):  # Starlette stores Mount("/").path as ""
            return {r.path: set(r.methods) for r in route.app.routes}
    raise AssertionError("No Mount('/') router found on the app")


class TestHttpTransportWiring:
    def test_mcp_route_is_wired_next_to_the_sse_routes(self):
        routes = _mounted_mcp_routes()

        assert {"GET", "POST", "DELETE"} <= routes["/mcp"]  # Starlette adds HEAD for GET
        assert "GET" in routes["/sse"]
        assert routes["/messages/"] == {"POST"}

    def test_app_has_a_lifespan_that_runs_the_session_manager(self):
        from starlette.testclient import TestClient

        with patch.object(MetasploitMCP, "_streamable_manager", None), \
             patch.object(MetasploitMCP.mcp, "_mcp_server", Mock(), create=True):
            with TestClient(MetasploitMCP.app):
                manager = MetasploitMCP._streamable_manager

        assert manager is not None
        assert manager.stateless is True, "tool server runs stateless: no session bookkeeping"
        assert manager.json_response is False, "SSE-framed responses (most client-compatible)"
        assert manager.security_settings is None, "unset MCP_ALLOWED_HOSTS -> protection disabled"


class TestTransportSecuritySettings:
    def test_unset_disables_protection(self):
        with patch.dict(os.environ, {}, clear=True):
            assert _transport_security_settings() is None

    def test_star_disables_protection(self):
        with patch.dict(os.environ, {"MCP_ALLOWED_HOSTS": " * "}):
            assert _transport_security_settings() is None

    def test_list_enables_protection_for_hosts_and_origins(self):
        with patch.dict(os.environ, {"MCP_ALLOWED_HOSTS": "127.0.0.1:*, localhost:*,[::1]:*"}):
            settings = _transport_security_settings()

        assert settings.enable_dns_rebinding_protection is True
        assert settings.allowed_hosts == ["127.0.0.1:*", "localhost:*", "[::1]:*"]
        assert settings.allowed_origins == settings.allowed_hosts


def _msfrpcd_reachable() -> bool:
    try:
        with socket.create_connection(("127.0.0.1", 55553), timeout=1):
            return True
    except OSError:
        return False


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


_CLIENT_SCRIPT = r"""
import asyncio, json, sys
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

async def main(url):
    async with streamablehttp_client(url) as (read, write, _):
        async with ClientSession(read, write) as session:
            init = await session.initialize()
            tools = [t.name for t in (await session.list_tools()).tools]
            result = await session.call_tool("list_auxiliary_modules", {"search_term": "scanner/http/http_header"})
            print(json.dumps({"server": init.serverInfo.name, "tools": tools, "call": result.content[0].text}))

asyncio.run(main(sys.argv[1]))
"""


@pytest.mark.network
@pytest.mark.slow
def test_streamable_http_end_to_end():
    """Real server process + real MCP client over /mcp, plus the Host-header check."""
    if not _msfrpcd_reachable() or not os.environ.get("MSF_PASSWORD"):
        pytest.skip("needs msfrpcd on 127.0.0.1:55553 and MSF_PASSWORD in the environment")

    port = _free_port()
    server = subprocess.Popen(
        [sys.executable, "MetasploitMCP.py", "--transport", "http", "--host", "127.0.0.1", "--port", str(port)],
        cwd=PROJECT_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        deadline = time.time() + 60
        while time.time() < deadline:
            if server.poll() is not None:
                raise AssertionError("server exited early:\n" + server.stdout.read())
            if _port_open(port):
                break
            time.sleep(0.5)
        else:
            raise AssertionError("server did not start listening on /mcp within 60s")

        client = subprocess.run(
            [sys.executable, "-c", _CLIENT_SCRIPT, f"http://127.0.0.1:{port}/mcp"],
            capture_output=True, text=True, timeout=60, check=True,
        )
        payload = json.loads(client.stdout.strip().splitlines()[-1])

        assert payload["server"] == "Metasploit Tools Enhanced (Streamlined)"
        assert {"list_exploits", "run_exploit", "list_auxiliary_modules", "list_post_modules"} <= set(payload["tools"])
        assert "scanner/http/http_header" in payload["call"]

        # Loopback bind -> DNS-rebinding protection is on: a foreign Host header is rejected.
        import httpx

        with httpx.Client(timeout=10) as http:
            response = http.post(
                f"http://127.0.0.1:{port}/mcp",
                headers={"Host": "evil.example", "Content-Type": "application/json",
                         "Accept": "application/json, text/event-stream"},
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
                      "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "test", "version": "0"}}},
            )
        assert response.status_code in (403, 421)
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()


def _port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False
