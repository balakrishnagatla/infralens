"""Watch mode: AI summary through any LiteLLM model (mocked here), report always ships."""

import sys
import types

from infralens import agent
from infralens.engine import Engine
from infralens.policy import Policy
from infralens.store import Store


def _fake_litellm(monkeypatch, reply=None, boom=False):
    calls = {}

    def completion(model, messages, **kw):
        calls["model"], calls["messages"] = model, messages
        if boom:
            raise RuntimeError("provider down")
        return types.SimpleNamespace(choices=[types.SimpleNamespace(message=types.SimpleNamespace(content=reply))])

    monkeypatch.setitem(sys.modules, "litellm", types.SimpleNamespace(completion=completion))
    return calls


def test_daily_with_any_model(monkeypatch, tmp_path):
    calls = _fake_litellm(monkeypatch, reply="Roll back payment-api :149. $533/mo idle.")
    out = tmp_path / "r.md"
    md = agent.run_daily(Engine(Policy(providers=["mock"]), store=Store()), model="ollama/llama3.1", out=str(out))
    assert calls["model"] == "ollama/llama3.1"
    assert "password=" not in calls["messages"][1]["content"], "secrets never reach the LLM"
    assert "## AI summary" in md and "Roll back" in out.read_text()


def test_daily_survives_llm_failure(monkeypatch):
    _fake_litellm(monkeypatch, boom=True)
    md = agent.run_daily(Engine(Policy(providers=["mock"]), store=Store()), model="openai/gpt-4o-mini")
    assert "AI summary" not in md and "Cost savings" in md
