"""Read-only proof: what infralens actually calls, and what CloudTrail says its roles did."""

import json
from datetime import datetime, timedelta, timezone

from test_aws import R, aws, make_engine, seed  # noqa: F401  (`aws` is the moto fixture from test_aws)

from infralens.cli import _prove_readonly
from infralens.readonly_proof import (
    cloudtrail_writes,
    is_read_operation,
    principal_matches,
    record_calls,
    writes_in,
)


def test_read_operation_names():
    for op in ("DescribeVolumes", "ListBuckets", "GetMetricStatistics", "LookupEvents", "FilterLogEvents",
               "BatchGetItem", "SearchResources"):
        assert is_read_operation(op), op
    for op in ("DeleteVolume", "StopInstances", "ReleaseAddress", "CreateTags", "PutObject", "UpdateFunctionCode",
               "TerminateInstances", "AttachRolePolicy"):
        assert not is_read_operation(op), op


def test_multi_account_exceptions_are_explicit_and_narrow():
    """AssumeRole and GetCallerIdentity change nothing in an account, so they pass; only for the right service."""
    assert is_read_operation("AssumeRole", "sts") and is_read_operation("GetCallerIdentity", "sts")
    assert is_read_operation("ListAccounts", "organizations")
    assert is_read_operation("DescribeOrganization", "organizations")
    assert not is_read_operation("AssumeRole")                        # not by name alone
    assert not is_read_operation("AssumeRole", "iam") and not is_read_operation("AssumeRoleWithSAML", "sts")
    for op in ("CreateAccount", "InviteAccountToOrganization", "RemoveAccountFromOrganization", "CloseAccount",
               "AttachPolicy", "DeleteOrganization"):
        assert not is_read_operation(op, "organizations"), op
    assert writes_in([("sts", "AssumeRole"), ("organizations", "ListAccounts"), ("organizations", "CreateAccount"),
                      ("ec2", "DeleteVolume")]) == ["ec2:DeleteVolume", "organizations:CreateAccount"]


def test_every_aws_call_in_a_full_scan_is_a_read(aws):  # noqa: F811
    """The CI gate: a new check that calls a write API fails here, whatever its tool description says."""
    seed(aws)  # seeding writes; record only what infralens does afterwards
    calls = record_calls(aws)
    e, prov = make_engine(aws)
    e.scan()
    prov.recent_changes(datetime.now(timezone.utc) - timedelta(hours=1))
    prov.search_logs("redis", minutes=60)
    e.exit_report()
    assert len(calls) > 20, "the recorder should see the scan's API calls"
    assert writes_in(calls) == [], f"infralens made write calls: {writes_in(calls)}"


def test_cost_explorer_calls_are_reads_and_recorded(aws, monkeypatch):  # noqa: F811
    """With Cost Explorer on, the scan's ce:Get* calls are recorded and count as reads."""
    monkeypatch.setenv("INFRALENS_COST_EXPLORER", "1")
    seed(aws)
    calls = record_calls(aws)
    e, _ = make_engine(aws)
    e.scan()
    ce_ops = {op for svc, op in calls if svc == "ce"}
    assert "GetCostAndUsage" in ce_ops and "GetCostAndUsageWithResources" in ce_ops
    for op in ("GetCostAndUsage", "GetCostAndUsageWithResources", "GetDimensionValues"):
        assert is_read_operation(op)
    assert writes_in(calls) == []


def test_recorder_catches_a_write(aws):  # noqa: F811
    calls = record_calls(aws)
    ec2 = aws.client("ec2", region_name=R)
    vol = ec2.create_volume(Size=1, AvailabilityZone=f"{R}a")
    ec2.delete_volume(VolumeId=vol["VolumeId"])
    assert writes_in(calls) == ["ec2:CreateVolume", "ec2:DeleteVolume"]


# ---------------------------------------------------------------- live check against CloudTrail (faked)
ACCT = "123456789012"


def _event(name, role, source="ec2.amazonaws.com", resource="", path=""):
    detail = {"eventSource": source, "eventName": name, "userIdentity": {
        "type": "AssumedRole", "arn": f"arn:aws:sts::{ACCT}:assumed-role/{role}/session",
        "sessionContext": {"sessionIssuer": {"arn": f"arn:aws:iam::{ACCT}:role/{path}{role}"}}}}
    return {"EventName": name, "EventTime": datetime(2026, 12, 7, 9, tzinfo=timezone.utc), "EventSource": source,
            "Resources": [{"ResourceName": resource}] if resource else [], "CloudTrailEvent": json.dumps(detail)}


class FakeCloudTrail:
    def __init__(self, events, fail=False):
        self.events, self.fail, self.kwargs = events, fail, None

    def get_paginator(self, _name):
        return self

    def paginate(self, **kwargs):
        if self.fail:
            raise RuntimeError("AccessDenied: cloudtrail:LookupEvents")
        self.kwargs = kwargs
        return [{"Events": self.events}]


class FakeSession:
    def __init__(self, ct):
        self.ct = ct

    def client(self, service, **_kw):
        assert service == "cloudtrail"
        return self.ct


def test_cloudtrail_writes_only_counts_infralens_roles():
    ct = FakeCloudTrail([
        _event("StopInstances", "infralens-server-2026120700001", resource="i-0abc"),
        _event("StopInstances", "infralens-remediation", resource="i-0def"),   # approved fix role: expected
        _event("RunInstances", "platform-admin"),                               # a person, not infralens
    ])
    now = datetime.now(timezone.utc)
    found, errors = cloudtrail_writes(FakeSession(ct), ["us-east-1"], ["role/infralens-server-"],
                                      now - timedelta(hours=24), now)
    assert errors == []
    assert [f["event"] for f in found] == ["ec2.amazonaws.com:StopInstances"]
    assert found[0]["resources"] == ["i-0abc"]
    assert ct.kwargs["LookupAttributes"] == [{"AttributeKey": "ReadOnly", "AttributeValue": "false"}]


def test_role_paths_match():
    arn = f"arn:aws:iam::{ACCT}:role/managed/AccountFullAccessRole"
    assert principal_matches("role/AccountFullAccessRole", arn)      # found on a real account: path in between
    assert principal_matches("AccountFullAccessRole", arn)
    assert principal_matches("role/infralens-server-", f"arn:aws:iam::{ACCT}:role/infralens-server-20261207")
    assert not principal_matches("role/infralens-server-", f"arn:aws:iam::{ACCT}:role/platform-admin")
    assert not principal_matches("role/infralens-server-", f"arn:aws:iam::{ACCT}:role/infralens-agent-x")


def test_cloudshell_housekeeping_skipped_but_counted():
    """From the first live run: CloudShell's own session writes are not infrastructure changes."""
    ct = FakeCloudTrail([
        _event("CreateSession", "AccountFullAccessRole", source="cloudshell.amazonaws.com", path="managed/"),
        _event("PutCredentials", "AccountFullAccessRole", source="cloudshell.amazonaws.com", path="managed/"),
        _event("DeleteVolume", "AccountFullAccessRole", resource="vol-9", path="managed/"),
    ])
    now = datetime.now(timezone.utc)
    skipped: dict = {}
    found, _ = cloudtrail_writes(FakeSession(ct), ["us-east-2"], ["role/AccountFullAccessRole"],
                                 now - timedelta(hours=1), now, skipped=skipped)
    assert [f["event"] for f in found] == ["ec2.amazonaws.com:DeleteVolume"]
    assert skipped == {"housekeeping": 2}
    found, _ = cloudtrail_writes(FakeSession(ct), ["us-east-2"], ["role/AccountFullAccessRole"],
                                 now - timedelta(hours=1), now, include_housekeeping=True)
    assert len(found) == 3


class Args:
    def __init__(self, **kw):
        self.principal, self.hours, self.json, self.policy = None, 24.0, False, None
        self.include_housekeeping = False
        self.__dict__.update(kw)


def test_prove_readonly_exit_codes(capsys, monkeypatch):
    monkeypatch.delenv("INFRALENS_READONLY_PRINCIPALS", raising=False)
    monkeypatch.setenv("INFRALENS_REGIONS", "us-east-1")
    clean = FakeSession(FakeCloudTrail([_event("RunInstances", "platform-admin")]))
    assert _prove_readonly(Args(), session=clean) == 0
    assert "PASS" in capsys.readouterr().out

    dirty = FakeSession(FakeCloudTrail([_event("DeleteVolume", "infralens-agent-x", resource="vol-1")]))
    assert _prove_readonly(Args(), session=dirty) == 1
    assert "FAIL: 1 write event" in capsys.readouterr().out

    broken = FakeSession(FakeCloudTrail([], fail=True))
    assert _prove_readonly(Args(json=True), session=broken) == 2
    assert "AccessDenied" in json.loads(capsys.readouterr().out)["errors"][0]
