"""v0.7 agent identity: per-agent policy rules and OAuth / OIDC sign-in."""

import json
import socket
import threading
import time
from types import SimpleNamespace

import anyio
import httpx2 as httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from mcp.client.client import Client

from infralens import keys, mcp_server, oauth
from infralens.audit import query, verify


def _payload(result):
    if getattr(result, "structured_content", None):
        return result.structured_content
    return json.loads(result.content[0].text)


@pytest.fixture(autouse=True)
def _clean(monkeypatch, tmp_path):
    monkeypatch.setenv("INFRALENS_KEYS_FILE", str(tmp_path / "keys.json"))
    for v in ("INFRALENS_KEYS", "INFRALENS_API_TOKEN", "INFRALENS_ACTOR", "INFRALENS_OAUTH_ISSUER",
              "INFRALENS_OAUTH_AUDIENCE", "INFRALENS_OAUTH_READ_SCOPE", "INFRALENS_OAUTH_STATE_SCOPE"):
        monkeypatch.delenv(v, raising=False)
    oauth._cache.clear()
    monkeypatch.setattr(mcp_server, "_engine", None)


def _with_rules(monkeypatch, rules, tmp_path_factory=None):
    import tempfile

    import yaml

    f = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    yaml.safe_dump({"agents": rules}, f)
    f.close()
    monkeypatch.setenv("INFRALENS_POLICY", f.name)
    monkeypatch.setattr(mcp_server, "_engine", None)


def _call(tool, args):
    async def go():
        async with Client(mcp_server.mcp) as c:
            return _payload(await c.call_tool(tool, args))

    return anyio.run(go)


# --- agent rules ------------------------------------------------------------------------------------
def test_no_rule_means_no_change(monkeypatch):
    _with_rules(monkeypatch, [{"match": "someone-else", "deny_tools": ["scan"]}])
    assert "savings" in _call("scan", {})


def test_denied_tool_is_refused_and_logged(monkeypatch):
    monkeypatch.setenv("INFRALENS_ACTOR", "claude-desktop")
    _with_rules(monkeypatch, [{"match": "claude-*", "deny_tools": ["search_logs"]}])
    out = _call("search_logs", {"query": "error"})
    assert "isn't allowed" in out["error"]
    rec = query(denied=True)[-1]
    assert rec["actor"] == "claude-desktop" and rec["rule"] == "claude-*" and rec["tool"] == "search_logs"


def test_allow_list(monkeypatch):
    monkeypatch.setenv("INFRALENS_ACTOR", "reporter")
    _with_rules(monkeypatch, [{"match": "reporter", "allow_tools": ["savings_report"]}])
    assert "error" not in _call("savings_report", {})
    assert "error" in _call("find_incidents", {})


def test_never_see_or_touch_prod(monkeypatch):
    monkeypatch.setenv("INFRALENS_ACTOR", "local")
    _with_rules(monkeypatch, [{"match": "*", "deny_envs": ["prod"]}])
    out = _call("scan", {})
    assert out["hidden_by_agent_policy"] == 5
    assert all(f.get("env") != "prod" for f in out["incidents"] + out["savings"])
    assert out["summary"]["reliability_alerts"] == 0 and out["summary"]["savings_opportunities"] == 3
    from infralens.store import Store

    rows = Store().list()
    prod_id = next(f["id"] for f in rows if f.get("env") == "prod")
    refused = _call("acknowledge_finding", {"finding_id": prod_id})
    assert "outside what this agent" in refused["error"]
    dev_id = next(f["id"] for f in rows if f.get("env") == "dev")
    assert _call("acknowledge_finding", {"finding_id": dev_id})["acknowledged"] is True


def test_only_some_environments_and_read_cap(monkeypatch):
    monkeypatch.setenv("INFRALENS_ACTOR", "intern-bot")
    _with_rules(monkeypatch, [{"match": "intern-*", "envs": ["dev", "staging"], "max_scope": "read"}])
    out = _call("find_cost_savings", {})
    assert {f.get("env") for f in out["findings"]} <= {"dev", "staging"}
    fid = out["findings"][0]["id"]
    assert "read scope" in _call("acknowledge_finding", {"finding_id": fid})["error"]


def test_provider_limits(monkeypatch):
    monkeypatch.setenv("INFRALENS_ACTOR", "mock-only")
    _with_rules(monkeypatch, [{"match": "mock-only", "providers": ["mock"]}])
    assert "may only use: mock" in _call("scan", {"providers": ["aws"]})["error"]
    assert "savings" in _call("scan", {"providers": ["mock", "aws"]})


def test_rules_load_from_yaml(tmp_path):
    from infralens.policy import load_policy

    p = tmp_path / "infralens.yaml"
    p.write_text("agents:\n  - match: 'oauth:ci-*'\n    max_scope: read\n    deny_envs: [prod]\n")
    rule = load_policy(p).agent_rule("oauth:ci-bot")
    assert rule.max_scope == "read" and rule.deny_envs == ["prod"]


# --- OAuth ------------------------------------------------------------------------------------------
ISS, AUD = "https://login.example.com", "https://infralens.example.com/mcp"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def token(key=KEY, **over):
    now = int(time.time())
    claims = {"iss": ISS, "aud": AUD, "sub": "u-123", "email": "bala@example.com", "azp": "claude-agent",
              "scope": "openid infralens:read", "iat": now, "exp": now + 600, **over}
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "k1"})


@pytest.fixture
def idp(monkeypatch):
    monkeypatch.setenv("INFRALENS_OAUTH_ISSUER", ISS)
    monkeypatch.setenv("INFRALENS_OAUTH_AUDIENCE", AUD)
    monkeypatch.setattr(oauth, "_jwk_client",
                        lambda: SimpleNamespace(get_signing_key_from_jwt=lambda t: SimpleNamespace(
                            key=KEY.public_key())))


def test_valid_tokens(idp):
    ident = oauth.verify(token())
    assert ident == keys.Identity("oauth:claude-agent", "read", on_behalf_of="bala@example.com")
    assert oauth.verify(token(scope="infralens:state")).scope == "state"
    assert oauth.verify(token(azp=None)).name == "oauth:bala@example.com"
    assert keys.resolve(token()).name == "oauth:claude-agent"


@pytest.mark.parametrize("bad", [
    {"aud": "https://other.example.com/mcp"},
    {"iss": "https://evil.example.com"},
    {"exp": int(time.time()) - 3600},
    {"scope": "openid profile"},
    {"sub": None},
])
def test_invalid_tokens(idp, bad):
    assert oauth.verify(token(**bad)) is None


def test_wrong_key_and_alg_confusion(idp):
    assert oauth.verify(token(key=OTHER)) is None
    hs = jwt.encode({"iss": ISS, "aud": AUD, "sub": "x", "exp": int(time.time()) + 60, "scope": "infralens:read"},
                    "secret-that-is-long-enough-for-hs256-1234", algorithm="HS256")
    assert oauth.verify(hs) is None


def test_named_keys_still_work_with_oauth_on(idp):
    k = keys.create_key("ci", "read")
    assert keys.resolve(k) == keys.Identity("ci", "read")


def test_discovery_requires_https(monkeypatch):
    monkeypatch.setenv("INFRALENS_OAUTH_ISSUER", "http://login.example.com")
    monkeypatch.setenv("INFRALENS_OAUTH_AUDIENCE", AUD)
    with pytest.raises(ValueError):
        oauth._fetch_json("http://login.example.com/.well-known/openid-configuration")
    monkeypatch.setattr(oauth, "_fetch_json", lambda url: {"jwks_uri": "http://login.example.com/jwks"})
    with pytest.raises(ValueError):
        oauth._jwk_client()
    oauth._cache.clear()
    monkeypatch.setattr(oauth, "_fetch_json", lambda url: {"jwks_uri": "https://login.example.com/jwks"})
    assert oauth._jwk_client() is not None


def _serve():
    import uvicorn

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    server = uvicorn.Server(uvicorn.Config(mcp_server.http_app(), host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(50):
        if server.started:
            break
        time.sleep(0.1)
    return server, t, f"http://127.0.0.1:{port}"


def test_http_with_oauth(idp):
    server, t, base = _serve()
    try:
        meta = httpx.get(f"{base}/.well-known/oauth-protected-resource/mcp").json()
        assert meta["resource"] == AUD and meta["authorization_servers"] == [ISS]
        r = httpx.post(f"{base}/mcp", json={})
        assert r.status_code == 401
        assert 'resource_metadata="https://infralens.example.com/.well-known/oauth-protected-resource/mcp"' \
            in r.headers["www-authenticate"]

        async def go():
            headers = {"Authorization": f"Bearer {token()}", "X-Infralens-On-Behalf-Of": "spoofed@example.com"}
            async with httpx.AsyncClient(headers=headers) as hc:
                from mcp.client.streamable_http import streamable_http_client

                async with Client(streamable_http_client(f"{base}/mcp", http_client=hc)) as c:
                    await c.call_tool("find_incidents", {})

        anyio.run(go)
    finally:
        server.should_exit = True
        t.join(timeout=5)
    rec = query(tool="find_incidents")[-1]
    assert rec["actor"] == "oauth:claude-agent" and rec["scope"] == "read"
    assert rec["on_behalf_of"] == "bala@example.com" and rec["on_behalf_of_verified"] is True
    assert verify()["ok"]
