"""Tool definitions an agent can use correctly: every tool and parameter is documented."""

import anyio
import pytest

from infralens import mcp_server

TOOLS = ["scan", "find_cost_savings", "find_incidents", "what_changed", "search_logs", "list_findings",
         "acknowledge_finding", "suppress_finding", "savings_report", "list_providers", "exit_report",
         "propose_fix", "list_fixes", "service_context", "list_services", "who_owns", "cloud_costs"]
STATE_TOOLS = {"acknowledge_finding", "suppress_finding", "propose_fix"}


@pytest.fixture(scope="module")
def tools():
    async def go():
        return {t.name: t for t in await mcp_server.mcp.list_tools()}

    return anyio.run(go)


def test_all_tools_present(tools):
    assert sorted(tools) == sorted(TOOLS)


@pytest.mark.parametrize("name", TOOLS)
def test_tool_is_documented(tools, name):
    t = tools[name]
    assert len(t.description or "") >= 120
    assert len(t.description) < 600
    assert "waste" not in t.description.lower()
    assert t.title
    assert t.annotations is not None
    props = t.input_schema.get("properties", {})
    assert "ctx" not in props
    for pname, schema in props.items():
        assert (schema.get("description") or "").strip(), f"{name}.{pname} has no description"


@pytest.mark.parametrize("name", TOOLS)
def test_annotations(tools, name):
    a = tools[name].annotations
    assert a.destructive_hint is False
    if name in STATE_TOOLS:
        assert a.read_only_hint is False
    else:
        assert a.read_only_hint is True and a.idempotent_hint is True


def test_constraints(tools):
    p = lambda tool, arg: tools[tool].input_schema["properties"][arg]  # noqa: E731
    assert (p("what_changed", "hours")["minimum"], p("what_changed", "hours")["maximum"]) == (1, 720)
    assert (p("search_logs", "minutes")["minimum"], p("search_logs", "minutes")["maximum"]) == (1, 1440)
    assert p("find_cost_savings", "min_monthly_usd")["minimum"] == 0
    assert p("suppress_finding", "reason")["minLength"] == 1


def test_choice_sets(tools):
    def enum(schema):
        return set(schema.get("enum") or next(s["enum"] for s in schema["anyOf"] if "enum" in s))

    props = tools["list_findings"].input_schema["properties"]
    assert enum(props["status"]) == {"new", "open", "acknowledged", "suppressed", "resolved"}
    assert enum(props["category"]) == {"savings", "incident", "ownership"}
    assert "executed" in enum(tools["list_fixes"].input_schema["properties"]["status"])
