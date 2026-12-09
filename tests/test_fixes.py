"""v0.5 approved fixes: propose, approve or reject, re-checks before acting, Slack signing, MCP and CLI."""

import hashlib
import hmac
import json
import os
import time
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlencode

import anyio
import boto3
import pytest
from moto import mock_aws

from infralens import fixes as fx
from infralens import mcp_server
from infralens.audit import query
from infralens.cli import main
from infralens.fixes import FixError, Fixes, aws_executor, handle_slack_action, verify_slack


@pytest.fixture
def aws():
    with mock_aws():
        yield boto3.client("ec2", region_name="us-east-1")


@pytest.fixture
def store():
    return Fixes(os.environ["INFRALENS_DB"])


def finding(check, rid, fid=None, cost=3.65):
    return {"id": fid or f"f-{rid}", "cloud": "aws", "account": "123456789012", "region": "us-east-1",
            "check": check, "resource_id": rid, "est_monthly_cost_usd": cost, "status": "open"}


def run_fix(ec2):
    return aws_executor(boto3.Session(region_name="us-east-1"))


# --- proposals --------------------------------------------------------------------------------------
def test_propose_is_idempotent_and_catalogued(store):
    a = store.propose(finding("unassociated_ip", "eipalloc-1"), "claude-desktop")
    assert a["status"] == "pending" and a["action"] == "release_ip" and a["proposed_by"] == "claude-desktop"
    assert store.propose(finding("unassociated_ip", "eipalloc-1"), "other")["id"] == a["id"]
    with pytest.raises(FixError, match="No approved fix"):
        store.propose(finding("old_snapshot", "snap-1"), "x")
    with pytest.raises(FixError, match="No approved fix"):
        store.propose({**finding("unassociated_ip", "x"), "cloud": "azure"}, "x")
    with pytest.raises(FixError, match="resolved"):
        store.propose({**finding("unassociated_ip", "y"), "status": "resolved"}, "x")


def test_expired_proposals_cannot_be_approved(store):
    fix = store.propose(finding("unassociated_ip", "eipalloc-2"), "a")
    past = (fx.utcnow() - timedelta(minutes=1)).isoformat()
    store.db.execute("UPDATE fixes SET expires=? WHERE id=?", (past, fix["id"]))
    store.db.commit()
    with pytest.raises(FixError, match="expired"):
        store.decide(fix["id"], True, "bob", "cli", executor=lambda f: {})


def test_reject_and_no_second_decision(store):
    fix = store.propose(finding("unassociated_ip", "eipalloc-3"), "a")
    out = store.decide(fix["id"], False, "bob", "cli", executor=lambda f: pytest.fail("must not run"))
    assert out["status"] == "rejected" and out["decided_by"] == "bob"
    with pytest.raises(FixError, match="rejected"):
        store.decide(fix["id"], True, "carol", "cli", executor=lambda f: {})


def test_executor_failure_is_recorded(store):
    fix = store.propose(finding("unassociated_ip", "eipalloc-4"), "a")

    def boom(f):
        raise RuntimeError("AccessDenied")

    out = store.decide(fix["id"], True, "bob", "cli", executor=boom)
    assert out["status"] == "failed" and "AccessDenied" in out["result"]["error"]
    rec = query(tool="fix_decision")[-1]
    assert rec["actor"] == "bob" and rec["decision"] == "failed" and not rec["ok"]


def test_no_credentials_means_no_execution(store, monkeypatch):
    monkeypatch.delenv("INFRALENS_FIX_ROLE_ARN", raising=False)
    monkeypatch.delenv("INFRALENS_FIX_PROFILE", raising=False)
    fix = store.propose(finding("unassociated_ip", "eipalloc-5"), "a")
    out = store.decide(fix["id"], True, "bob", "cli")
    assert out["status"] == "failed" and "No remediation credentials" in out["result"]["error"]


# --- the executor against a mocked AWS account ------------------------------------------------------
def test_release_ip(aws, store):
    alloc = aws.allocate_address(Domain="vpc")["AllocationId"]
    fix = store.propose(finding("unassociated_ip", alloc), "a")
    out = store.decide(fix["id"], True, "bob", "cli", executor=run_fix(aws))
    assert out["status"] == "executed" and out["result"]["released"] == alloc
    assert aws.describe_addresses()["Addresses"] == []


def test_snapshot_then_delete_volume(aws, store):
    vol = aws.create_volume(AvailabilityZone="us-east-1a", Size=20)["VolumeId"]
    fix = store.propose(finding("unattached_volume", vol), "a")
    out = store.decide(fix["id"], True, "bob", "cli", executor=run_fix(aws))
    assert out["status"] == "executed" and out["result"]["deleted"] == vol
    snap = aws.describe_snapshots(SnapshotIds=[out["result"]["snapshot"]])["Snapshots"][0]
    assert snap["VolumeId"] == vol
    assert not [v for v in aws.describe_volumes()["Volumes"] if v["VolumeId"] == vol]


def test_stop_instance(aws, store):
    iid = aws.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1)["Instances"][0]["InstanceId"]
    fix = store.propose(finding("idle_instance", iid), "a")
    out = store.decide(fix["id"], True, "bob", "cli", executor=run_fix(aws))
    assert out["status"] == "executed"
    state = aws.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]["State"]["Name"]
    assert state in ("stopping", "stopped")


def test_rechecks_before_acting(aws, store):
    # The volume got attached after the finding was made: don't delete it.
    vol = aws.create_volume(AvailabilityZone="us-east-1a", Size=8)["VolumeId"]
    iid = aws.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1,
                            Placement={"AvailabilityZone": "us-east-1a"})["Instances"][0]["InstanceId"]
    fix = store.propose(finding("unattached_volume", vol), "a")
    aws.attach_volume(VolumeId=vol, InstanceId=iid, Device="/dev/sdf")
    out = store.decide(fix["id"], True, "bob", "cli", executor=run_fix(aws))
    assert out["status"] == "failed" and "not deleting" in out["result"]["error"]
    # A protected IP is never released.
    alloc = aws.allocate_address(Domain="vpc")["AllocationId"]
    aws.create_tags(Resources=[alloc], Tags=[{"Key": "infralens-protect", "Value": "true"}])
    fix2 = store.propose(finding("unassociated_ip", alloc), "a")
    out2 = store.decide(fix2["id"], True, "bob", "cli", executor=run_fix(aws))
    assert out2["status"] == "failed" and "protect" in out2["result"]["error"]
    assert len(aws.describe_addresses()["Addresses"]) == 1


def test_fix_for_another_account_is_never_applied_here(aws, store):
    """Multi-account scans find things in other accounts; the remediation role only acts in its own account."""
    alloc = aws.allocate_address(Domain="vpc")["AllocationId"]
    f = finding("unassociated_ip", alloc)
    f["account"] = "999999999999"
    fix = store.propose(f, "a")
    out = store.decide(fix["id"], True, "bob", "cli", executor=run_fix(aws))
    assert out["status"] == "failed" and "999999999999" in out["result"]["error"]
    assert len(aws.describe_addresses()["Addresses"]) == 1


# --- Slack ------------------------------------------------------------------------------------------
def _sign(body: bytes, secret="s3cret", ts=None):
    ts = str(int(ts or time.time()))
    sig = "v0=" + hmac.new(secret.encode(), f"v0:{ts}:".encode() + body, hashlib.sha256).hexdigest()
    return {"x-slack-request-timestamp": ts, "x-slack-signature": sig}


def test_slack_signature():
    body = b"payload=%7B%7D"
    assert verify_slack(_sign(body), body, "s3cret")
    assert not verify_slack(_sign(body), body + b"x", "s3cret")
    assert not verify_slack(_sign(body, ts=time.time() - 600), body, "s3cret")
    assert not verify_slack(_sign(body), body, "")


def test_slack_only_listed_approvers_decide(store, monkeypatch):
    monkeypatch.setenv("INFRALENS_FIX_APPROVERS", "U123")
    fix = store.propose(finding("unassociated_ip", "eipalloc-9"), "agent")

    def click(user, action="infralens_approve"):
        return {"user": {"id": user, "username": user.lower()},
                "actions": [{"action_id": action, "value": fix["id"]}]}

    assert "not on the approver list" in handle_slack_action(click("U999"), store, executor=lambda f: {})
    assert store.get(fix["id"])["status"] == "pending"
    msg = handle_slack_action(click("U123"), store, executor=lambda f: {"released": f["resource_id"]})
    assert msg.startswith("Done") and store.get(fix["id"])["decided_by"] == "slack:u123"
    assert "not pending" in handle_slack_action(click("U123"), store, executor=lambda f: {})
    assert query(denied=True)[0]["actor"] == "slack:u999"


def test_slack_message_has_buttons(store):
    msg = fx.slack_message(store.propose(finding("idle_instance", "i-1", cost=60.74), "claude"))
    ids = [e["action_id"] for e in msg["blocks"][1]["elements"]]
    assert ids == ["infralens_approve", "infralens_reject"] and "$60.74/month" in msg["text"]
    with pytest.raises(FixError):
        fx._post("https://evil.example.com/hook", {})


def test_slack_endpoint_needs_signature_not_bearer(monkeypatch):
    from starlette.testclient import TestClient

    monkeypatch.setenv("INFRALENS_API_TOKEN", "tok")
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "s3cret")
    monkeypatch.setenv("INFRALENS_FIX_APPROVERS", "U1")
    monkeypatch.setattr(mcp_server, "_engine", None)
    client = TestClient(mcp_server.http_app())
    body = urlencode({"payload": json.dumps({"user": {"id": "U2"}, "actions": [{"action_id": "infralens_approve",
                                                                               "value": "fix-x"}]})}).encode()
    assert client.post("/slack/actions", content=body).status_code == 401
    r = client.post("/slack/actions", content=body,
                    headers={**_sign(body), "content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 200 and "not on the approver list" in r.json()["text"]
    assert client.post("/mcp", json={}).status_code == 401  # everything else still needs a key


# --- MCP and CLI ------------------------------------------------------------------------------------
def _payload(result):
    if getattr(result, "structured_content", None):
        return result.structured_content
    return json.loads(result.content[0].text)


def test_mcp_propose_needs_the_switch(monkeypatch):
    from mcp.client.client import Client

    monkeypatch.setattr(mcp_server, "_engine", None)
    monkeypatch.delenv("INFRALENS_FIXES", raising=False)

    async def go():
        async with Client(mcp_server.mcp) as c:
            await c.call_tool("scan", {})
            savings = _payload(await c.call_tool("find_cost_savings", {}))["findings"]
            fid = savings[0]["id"]
            off = _payload(await c.call_tool("propose_fix", {"finding_id": fid}))
            assert "off" in off["error"]
            monkeypatch.setenv("INFRALENS_FIXES", "1")
            mock = _payload(await c.call_tool("propose_fix", {"finding_id": fid}))
            assert "No approved fix" in mock["error"]  # demo data is cloud "mock", not AWS
            listed = _payload(await c.call_tool("list_fixes", {}))
            assert listed["count"] == 0

    anyio.run(go)


def test_cli_approve_and_list(store, capsys, monkeypatch):
    fix = store.propose(finding("unassociated_ip", "eipalloc-cli"), "agent")
    monkeypatch.setattr(fx, "aws_executor", lambda session=None: (lambda f: {"released": f["resource_id"]}))
    assert main(["fixes", "list"]) == 0
    assert fix["id"] in capsys.readouterr().out
    monkeypatch.setattr("builtins.input", lambda _: "n")
    assert main(["fixes", "approve", fix["id"]]) == 1
    assert store.get(fix["id"])["status"] == "pending"
    monkeypatch.setenv("INFRALENS_ACTOR", "bala")
    assert main(["fixes", "approve", fix["id"], "--yes"]) == 0
    out = store.get(fix["id"])
    assert out["status"] == "executed" and out["decided_by"] == "cli:bala"
    assert main(["fixes", "reject", "fix-nope"]) == 1
    assert Path(os.environ["INFRALENS_AUDIT_LOG"]).exists()
