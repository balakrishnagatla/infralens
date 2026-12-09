"""End to end: real `infralens serve` processes (stdio and HTTP) driven by the MCP SDK clients."""

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import anyio
import httpx2 as httpx
import jsonschema
import pytest
from mcp.client.client import Client
from mcp.client.stdio import StdioServerParameters
from mcp.client.streamable_http import streamable_http_client

from infralens import __version__

ROOT = Path(__file__).resolve().parent.parent
CONTEXT_POLICY = ROOT / "demo" / "infralens.context.yaml"
TIMEOUT = 90


def _env(tmp_path, **extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith("INFRALENS_")}
    env.update(INFRALENS_PROVIDERS="mock", INFRALENS_DB=str(tmp_path / "e2e.db"),
               INFRALENS_AUDIT_LOG=str(tmp_path / "e2e-audit.jsonl"),
               INFRALENS_POLICY=str(CONTEXT_POLICY), **extra)
    return env


def _data(result):
    assert not result.is_error, result
    if getattr(result, "structured_content", None):
        return result.structured_content
    return json.loads(result.content[0].text)


def _validated(result, tool):
    """The call returned structuredContent that validates against the tool's advertised outputSchema, and the
    text content carries the same JSON."""
    assert tool.output_schema, f"{tool.name} advertises no outputSchema"
    assert result.structured_content is not None, f"{tool.name} returned no structuredContent"
    jsonschema.Draft202012Validator(tool.output_schema).validate(result.structured_content)
    if result.content and not result.is_error:
        assert json.loads(result.content[0].text) == result.structured_content, f"{tool.name}: text != structured"
    return result.structured_content


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_stdio_every_tool(tmp_path):
    params = StdioServerParameters(command=sys.executable, args=["-m", "infralens.cli", "serve"],
                                   env=_env(tmp_path), cwd=str(ROOT))

    async def go():
        with anyio.fail_after(TIMEOUT):
            async with Client(params) as c:
                assert c.server_info.name == "infralens"
                assert c.server_info.version == __version__

                tools = (await c.list_tools()).tools
                assert len(tools) == 17
                for t in tools:
                    assert len(t.description) >= 120 and t.title and t.annotations is not None
                    assert "ctx" not in t.input_schema.get("properties", {})
                    for pname, schema in t.input_schema.get("properties", {}).items():
                        assert schema.get("description"), f"{t.name}.{pname}"

                by_name = {t.name: t for t in tools}
                assert all(t.output_schema and t.output_schema.get("type") == "object" for t in tools)
                called: set[str] = set()

                async def call(name, args=None):
                    result = await c.call_tool(name, args or {})
                    assert not result.is_error, result
                    called.add(name)
                    return _validated(result, by_name[name])

                scan = await call("scan")
                assert scan["summary"]["discoveries"] > 0
                assert scan["summary"]["monthly_savings_usd"] > 0
                # the mock reports two accounts: every finding names its account and its friendly name
                seen = {(f["account"], f["account_name"]) for f in scan["savings"] + scan["incidents"]}
                assert seen == {("acme-prod", "Acme Production"), ("acme-data", "Acme Data Platform")}
                assert all(o["account"] in ("acme-prod", "acme-data") for o in scan["ownership"])

                savings = await call("find_cost_savings", {"min_monthly_usd": 1})
                assert savings["findings"] and all(f["est_monthly_cost_usd"] >= 1 for f in savings["findings"])
                assert savings["monthly_savings_usd"] > 0

                assert (await call("find_incidents"))["incidents"]
                assert (await call("what_changed", {"hours": 24}))["count"] > 0
                assert (await call("search_logs", {"query": "*", "minutes": 120}))["count"] > 0

                findings = (await call("list_findings"))["findings"]
                assert findings
                assert {f["status"] for f in findings} <= {"new", "open"}
                assert (await call("list_findings", {"category": "savings"}))["count"] > 0

                fid = savings["findings"][0]["id"]
                assert (await call("acknowledge_finding", {"finding_id": fid, "note": "e2e"}))["acknowledged"]
                acked = (await call("list_findings", {"status": "acknowledged"}))["findings"]
                assert [f["id"] for f in acked] == [fid]
                assert (await call("suppress_finding", {"finding_id": fid, "reason": "e2e"}))["suppressed"]
                sup = (await call("list_findings", {"status": "suppressed"}))["findings"]
                assert [f["id"] for f in sup] == [fid]

                report = await call("savings_report")
                assert any(k.endswith("monthly_savings_usd") for k in report)
                assert "mock" in (await call("list_providers"))["enabled"]

                exit_r = await call("exit_report")
                score = next(v for k, v in exit_r.items() if "score" in k)
                assert 0 <= score <= 100

                costs = await call("cloud_costs", {"days": 30})
                assert costs["group_by"] == "service" and costs["services"] and costs["total"] > 0
                assert costs["currency"] == "USD" and costs["period"]["days"] == 30
                assert costs["source"] == "AWS Cost Explorer (mock data)"
                assert costs["as_of"] and costs["stale"] is False and "mock" in costs["message"].lower()
                by_acct = await call("cloud_costs", {"days": 30, "group_by": "account"})
                assert by_acct["group_by"] == "account"
                assert [(a["account"], a["account_name"]) for a in by_acct["by_account"]] == [
                    ("acme-prod", "Acme Production"), ("acme-data", "Acme Data Platform")]
                assert round(sum(a["usd"] for a in by_acct["by_account"]), 2) == by_acct["total"] == costs["total"]
                assert abs(sum(a["share_percent"] for a in by_acct["by_account"]) - 100) < 0.2
                week = await call("cloud_costs", {"days": 7})
                assert 0 < week["total"] < costs["total"]
                billed = [f for f in (await call("find_cost_savings"))["findings"] if f["cost_basis"] == "billed"]
                assert billed and all(f["billed_monthly_usd"] > 0 for f in billed)

                refused = await call("propose_fix", {"finding_id": findings[0]["id"]})
                assert "error" in refused and "off" in refused["error"].lower()
                assert (await call("list_fixes"))["count"] == 0

                ctx = await call("service_context", {"service": "payment-api"})
                assert "owner" in json.dumps(ctx).lower() and "payment-api" in json.dumps(ctx)
                services = await call("list_services")
                assert services["count"] > 0
                assert any(s.get("service") == "payment-api" or s.get("name") == "payment-api"
                           for s in services["services"])
                owner = await call("who_owns", {"resource_id": findings[0]["resource_id"]})
                assert owner

                # Invalid arguments come back as an error result, not a crash.
                try:
                    bad = await c.call_tool("what_changed", {"hours": 0})
                    assert bad.is_error
                except Exception as exc:  # noqa: BLE001 - SDK may raise instead
                    assert "hours" in str(exc) or "validation" in str(exc).lower()
                assert (await call("savings_report"))  # server still alive afterwards
                assert called == set(by_name), f"tools never called: {set(by_name) - called}"

    anyio.run(go)
    audit = (tmp_path / "e2e-audit.jsonl").read_text()
    assert '"tool": "scan"' in audit and '"tool": "suppress_finding"' in audit


def test_http_scan(tmp_path):
    port = _free_port()
    env = _env(tmp_path, INFRALENS_API_TOKEN="e2e-token")
    proc = subprocess.Popen([sys.executable, "-m", "infralens.cli", "serve", "--http", "--host", "127.0.0.1",
                             "--port", str(port)], env=env, cwd=str(ROOT),
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    try:
        deadline = time.time() + 30
        while time.time() < deadline:
            if proc.poll() is not None:
                pytest.fail(f"server exited early with {proc.returncode}")
            try:
                if httpx.get(f"{base}/healthz", timeout=2).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.3)
        else:
            pytest.fail("server did not become healthy")

        async def go():
            with anyio.fail_after(TIMEOUT):
                async with httpx.AsyncClient(headers={"Authorization": "Bearer e2e-token"}) as hc:
                    async with Client(streamable_http_client(f"{base}/mcp", http_client=hc)) as c:
                        assert c.server_info.name == "infralens"
                        tools = (await c.list_tools()).tools
                        assert len(tools) == 17 and all(t.output_schema for t in tools)
                        by_name = {t.name: t for t in tools}
                        for name, args in [("scan", {}), ("find_cost_savings", {}), ("list_findings", {}),
                                           ("list_providers", {}), ("who_owns", {"resource_id": "nope"})]:
                            data = _validated(await c.call_tool(name, args), by_name[name])
                        data = _validated(await c.call_tool("scan", {}), by_name["scan"])
                        assert data["summary"]["discoveries"] > 0

        anyio.run(go)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
