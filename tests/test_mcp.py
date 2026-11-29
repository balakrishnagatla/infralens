"""MCP protocol round-trips: in-memory, real stdio subprocess, and HTTP with bearer auth."""

import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

import anyio
import httpx2 as httpx  # the HTTP client the MCP SDK itself uses
import pytest
from mcp.client.client import Client
from mcp.client.stdio import StdioServerParameters

from infralens import mcp_server

EXPECTED_TOOLS = {"scan", "find_cost_savings", "find_incidents", "what_changed", "search_logs", "list_findings",
                  "acknowledge_finding", "suppress_finding", "savings_report", "list_providers"}


def _payload(result):
    if getattr(result, "structured_content", None):
        return result.structured_content
    return json.loads(result.content[0].text)


@pytest.fixture(autouse=True)
def fresh_engine(monkeypatch):
    monkeypatch.setattr(mcp_server, "_engine", None)


def test_in_memory_tools_and_scan():
    async def go():
        async with Client(mcp_server.mcp) as c:
            tools = {t.name: t for t in (await c.list_tools()).tools}
            assert EXPECTED_TOOLS <= set(tools)
            assert tools["scan"].annotations.read_only_hint is True
            data = _payload(await c.call_tool("scan", {}))
            assert data["summary"]["reliability_alerts"] == 3
            assert data["summary"]["monthly_savings_usd"] > 500
            savings = _payload(await c.call_tool("find_cost_savings", {"min_monthly_usd": 100}))
            assert all(f["est_monthly_cost_usd"] >= 100 for f in savings["findings"])
            fid = savings["findings"][0]["id"]
            bad = _payload(await c.call_tool("suppress_finding", {"finding_id": fid, "reason": " "}))
            assert "error" in bad
            ok = _payload(await c.call_tool("acknowledge_finding", {"finding_id": fid, "note": "on it"}))
            assert ok["acknowledged"] is True
            logs = _payload(await c.call_tool("search_logs", {"query": "pool"}))
            assert logs["count"] >= 1
            prompts = {p.name for p in (await c.list_prompts()).prompts}
            assert {"morning_check", "investigate"} <= prompts

    anyio.run(go)
    audit = Path(os.environ["INFRALENS_AUDIT_LOG"]).read_text()
    assert '"tool": "scan"' in audit and '"tool": "acknowledge_finding"' in audit


def test_stdio_subprocess_like_claude_desktop():
    params = StdioServerParameters(command=sys.executable, args=["-m", "infralens.cli", "serve"],
                                   env={**os.environ})

    async def go():
        async with Client(params) as c:
            names = {t.name for t in (await c.list_tools()).tools}
            assert EXPECTED_TOOLS <= names
            data = _payload(await c.call_tool("find_incidents", {}))
            assert data["incidents"][0]["severity"] == "critical"

    anyio.run(go)


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_http_requires_bearer_token(monkeypatch):
    import uvicorn

    monkeypatch.setenv("INFRALENS_API_TOKEN", "s3cret-token")
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(mcp_server.http_app(), host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(50):
        if server.started:
            break
        time.sleep(0.1)
    try:
        base = f"http://127.0.0.1:{port}"
        assert httpx.get(f"{base}/healthz").json()["ok"] is True
        assert httpx.post(f"{base}/mcp", json={}).status_code == 401
        assert httpx.post(f"{base}/mcp", json={}, headers={"Authorization": "Bearer wrong"}).status_code == 401

        from mcp.client.streamable_http import streamable_http_client

        async def go():
            async with httpx.AsyncClient(headers={"Authorization": "Bearer s3cret-token"}) as hc:
                async with Client(streamable_http_client(f"{base}/mcp", http_client=hc)) as c:
                    names = {t.name for t in (await c.list_tools()).tools}
                    assert "scan" in names
                    data = _payload(await c.call_tool("savings_report", {}))
                    assert "realised_monthly_savings_usd" in data

        anyio.run(go)
    finally:
        server.should_exit = True
        t.join(timeout=5)


def test_http_refuses_to_start_without_token(monkeypatch):
    monkeypatch.delenv("INFRALENS_API_TOKEN", raising=False)
    monkeypatch.delenv("INFRALENS_ALLOW_NO_AUTH", raising=False)
    with pytest.raises(SystemExit):
        mcp_server.http_app()
