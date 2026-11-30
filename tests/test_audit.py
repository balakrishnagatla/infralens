"""v0.3 agent-aware audit log: named keys, scopes, who-did-what records and the hash chain."""

import json
import os
import socket
import threading
import time
from pathlib import Path

import anyio
import httpx2 as httpx
import pytest
from mcp.client.client import Client

from infralens import keys, mcp_server
from infralens.audit import query, verify
from infralens.cli import main
from infralens.safety import write_audit


def _payload(result):
    if getattr(result, "structured_content", None):
        return result.structured_content
    return json.loads(result.content[0].text)


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture(autouse=True)
def _isolated_keys(tmp_path, monkeypatch):
    monkeypatch.setenv("INFRALENS_KEYS_FILE", str(tmp_path / "keys.json"))
    monkeypatch.delenv("INFRALENS_KEYS", raising=False)
    monkeypatch.delenv("INFRALENS_API_TOKEN", raising=False)
    monkeypatch.delenv("INFRALENS_ACTOR", raising=False)
    monkeypatch.setattr(mcp_server, "_engine", None)


def _log() -> Path:
    return Path(os.environ["INFRALENS_AUDIT_LOG"])


def _lines() -> list[str]:
    return _log().read_text().splitlines()


# --- hash chain -------------------------------------------------------------------------------------
def test_chain_verifies_and_links_records():
    for i in range(3):
        write_audit({"tool": f"t{i}", "ok": True})
    recs = [json.loads(x) for x in _lines()]
    assert recs[0]["prev"] == "0" * 64
    assert recs[1]["prev"] == recs[0]["hash"] and recs[2]["prev"] == recs[1]["hash"]
    r = verify()
    assert r["ok"] and r["checked"] == 3 and r["last_hash"] == recs[2]["hash"]


def test_verify_catches_an_edited_record():
    for i in range(3):
        write_audit({"tool": f"t{i}", "ok": True})
    lines = _lines()
    lines[1] = lines[1].replace('"ok": true', '"ok": false')
    _log().write_text("\n".join(lines) + "\n")
    r = verify()
    assert not r["ok"] and r["line"] == 2 and "edited" in r["problem"]


def test_verify_catches_a_deleted_record():
    for i in range(3):
        write_audit({"tool": f"t{i}", "ok": True})
    lines = _lines()
    _log().write_text(lines[0] + "\n" + lines[2] + "\n")
    r = verify()
    assert not r["ok"] and r["line"] == 2 and "missing" in r["problem"]


def test_verify_catches_removed_first_records():
    for i in range(2):
        write_audit({"tool": f"t{i}", "ok": True})
    _log().write_text(_lines()[1] + "\n")
    r = verify()
    assert not r["ok"] and r["line"] == 1


def test_records_from_before_v03_are_counted_not_failed():
    _log().write_text('{"ts": "2026-11-01T00:00:00", "tool": "scan", "ok": true}\n')
    write_audit({"tool": "scan", "ok": True})
    r = verify()
    assert r["ok"] and r["unchained"] == 1 and r["checked"] == 1


def test_secrets_are_masked_before_hashing():
    write_audit({"tool": "search_logs", "args": {"query": "password=hunter2"}, "ok": True})
    assert "hunter2" not in _log().read_text()
    assert verify()["ok"]


def test_concurrent_writers_keep_the_chain_intact():
    def burst():
        for _ in range(25):
            write_audit({"tool": "scan", "ok": True})

    threads = [threading.Thread(target=burst) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    r = verify()
    assert r["ok"] and r["checked"] == 100


# --- named keys -------------------------------------------------------------------------------------
def test_keys_create_resolve_revoke(tmp_path):
    token = keys.create_key("claude-desktop", "read")
    assert token.startswith("ilk_")
    assert token not in (tmp_path / "keys.json").read_text()  # only the hash is stored
    assert oct((tmp_path / "keys.json").stat().st_mode & 0o777) == "0o600"
    assert keys.resolve(token) == keys.Identity("claude-desktop", "read")
    assert keys.resolve("ilk_wrong") is None
    with pytest.raises(ValueError):
        keys.create_key("claude-desktop")
    with pytest.raises(ValueError):
        keys.create_key("Bad Name!")
    assert keys.revoke_key("claude-desktop") and keys.resolve(token) is None


def test_shared_token_is_the_default_key(monkeypatch):
    monkeypatch.setenv("INFRALENS_API_TOKEN", "s3cret")
    assert keys.resolve("s3cret") == keys.Identity("default", "state")
    assert keys.auth_configured()


def test_keys_from_environment(monkeypatch):
    token = "ilk_from-env"
    monkeypatch.setenv("INFRALENS_KEYS", json.dumps([{"name": "ci", "scope": "read",
                                                       "sha256": keys._hash(token)}]))
    assert keys.resolve(token) == keys.Identity("ci", "read")
    with pytest.raises(SystemExit):
        keys.create_key("another")


# --- who did what -----------------------------------------------------------------------------------
def test_local_calls_record_the_client():
    async def go():
        async with Client(mcp_server.mcp) as c:
            await c.call_tool("find_incidents", {})

    anyio.run(go)
    rec = query(tool="find_incidents")[-1]
    assert rec["actor"] == "local" and rec["transport"] == "local"
    assert rec["client"]["name"]  # the MCP client's own name
    assert "ctx" not in rec["args"]


def _serve():
    import uvicorn

    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(mcp_server.http_app(), host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(50):
        if server.started:
            break
        time.sleep(0.1)
    return server, t, f"http://127.0.0.1:{port}"


def test_two_agents_are_told_apart_and_scopes_enforced():
    reader = keys.create_key("claude-desktop", "read")
    writer = keys.create_key("sre-team", "state")
    server, t, base = _serve()
    try:
        from mcp.client.streamable_http import streamable_http_client

        async def call(token, tool, args, extra=None):
            headers = {"Authorization": f"Bearer {token}", **(extra or {})}
            async with httpx.AsyncClient(headers=headers) as hc:
                async with Client(streamable_http_client(f"{base}/mcp", http_client=hc)) as c:
                    return _payload(await c.call_tool(tool, args))

        async def go():
            await call(reader, "scan", {})  # a scan records findings so they can be acknowledged
            found = await call(reader, "find_cost_savings", {})
            fid = found["findings"][0]["id"]
            denied = await call(reader, "acknowledge_finding", {"finding_id": fid})
            assert "read scope" in denied["error"]
            ok = await call(writer, "acknowledge_finding", {"finding_id": fid, "note": "on it"},
                            {"X-Infralens-On-Behalf-Of": "bala@example.com"})
            assert ok["acknowledged"] is True

        anyio.run(go)
        assert httpx.post(f"{base}/mcp", json={}, headers={"Authorization": "Bearer ilk_nope"}).status_code == 401
    finally:
        server.should_exit = True
        t.join(timeout=5)

    reads = query(actor="claude-desktop")
    assert {r["tool"] for r in reads} == {"scan", "find_cost_savings", "acknowledge_finding"}
    assert all(r["transport"] == "http" and r["scope"] == "read" for r in reads)
    refused = query(denied=True)
    assert len(refused) == 1 and refused[0]["actor"] == "claude-desktop"
    done = query(actor="sre-team", tool="acknowledge_finding")
    assert done[0]["ok"] and done[0]["on_behalf_of"] == "bala@example.com"
    assert verify()["ok"]


def test_http_refuses_to_start_with_no_keys(monkeypatch):
    monkeypatch.delenv("INFRALENS_ALLOW_NO_AUTH", raising=False)
    with pytest.raises(SystemExit):
        mcp_server.http_app()
    keys.create_key("ci")
    assert mcp_server.http_app() is not None


# --- CLI --------------------------------------------------------------------------------------------
def test_cli_keys_and_audit(capsys):
    assert main(["keys", "create", "cursor", "--scope", "state"]) == 0
    assert "ilk_" in capsys.readouterr().out
    assert main(["keys", "list"]) == 0
    assert "cursor" in capsys.readouterr().out
    write_audit({"tool": "scan", "actor": "cursor", "ok": True})
    assert main(["audit", "--actor", "cursor"]) == 0
    assert "1 record" in capsys.readouterr().out
    assert main(["audit", "verify"]) == 0
    assert "chain intact" in capsys.readouterr().out
    _log().write_text(_log().read_text().replace('"scan"', '"savings_report"'))
    assert main(["audit", "verify"]) == 1
    assert "TAMPERED at line 1" in capsys.readouterr().out
    assert main(["keys", "revoke", "cursor"]) == 0
