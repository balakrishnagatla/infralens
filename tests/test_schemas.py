"""Output schemas: every example validates, the models cover the real Finding, and docs/TOOLS.md is current."""

import importlib.util
import json
from pathlib import Path

import anyio
import jsonschema
import pytest

from infralens import mcp_server
from infralens.models import Finding
from infralens.schemas import FindingView

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def tools():
    async def go():
        return {t.name: t for t in await mcp_server.mcp.list_tools()}

    return anyio.run(go)


def test_every_tool_has_a_documented_output_schema(tools):
    assert len(tools) == 17
    for name, t in tools.items():
        schema = t.output_schema
        assert schema and schema["type"] == "object", name
        assert schema.get("description"), f"{name}: output model needs a docstring"
        assert schema.get("examples"), f"{name}: output model needs an example"
        assert all(p.get("description") for p in schema["properties"].values()), f"{name}: undocumented field"


def test_examples_validate_against_their_schema(tools):
    for t in tools.values():
        validator = jsonschema.Draft202012Validator(t.output_schema)
        for example in t.output_schema["examples"]:
            validator.validate(example)


def test_examples_survive_the_real_serializer(tools):
    """An example is the JSON a tool could return: running it through the SDK's model must not change it."""
    for name, t in tools.items():
        meta = mcp_server.mcp._tool_manager._tools[name].fn_metadata
        for example in t.output_schema["examples"]:
            result = meta.convert_result(example)
            assert result.structured_content == json.loads(json.dumps(example)), name


def test_refusals_validate_and_stay_minimal(tools):
    meta = mcp_server.mcp._tool_manager._tools["scan"].fn_metadata
    out = meta.convert_result({"error": "scan isn't allowed"}).structured_content
    assert out == {"error": "scan isn't allowed"}
    jsonschema.validate(out, tools["scan"].output_schema)


def test_finding_view_mirrors_finding():
    """A field added to models.Finding must be added to the schema (tags are deliberately not exposed)."""
    expected = set(Finding.model_fields) - {"tags"} | {"id"}
    assert expected <= set(FindingView.model_fields)


def test_tools_doc_is_up_to_date():
    spec = importlib.util.spec_from_file_location("gen_tools_doc", ROOT / "scripts" / "gen_tools_doc.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert (ROOT / "docs" / "TOOLS.md").read_text() == mod.render(), \
        "docs/TOOLS.md is stale: run `python scripts/gen_tools_doc.py`"
