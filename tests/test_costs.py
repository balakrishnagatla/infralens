"""Billed costs from Cost Explorer: stubbed API responses, cache TTL, finding basis, tool output."""

import json
from datetime import datetime, timedelta, timezone

import anyio
import boto3
import pytest
from botocore.stub import Stubber

from infralens import costs, mcp_server
from infralens.cli import main
from infralens.engine import Engine
from infralens.models import Category, Finding
from infralens.policy import Policy
from infralens.providers.aws import AWSProvider
from infralens.providers.mock import MockProvider
from infralens.store import Store

NOW = datetime(2026, 12, 8, 12, tzinfo=timezone.utc)


def ce_client():
    return boto3.client("ce", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="y")


def day(date, **svc):
    return {"TimePeriod": {"Start": date, "End": date}, "Total": {}, "Estimated": False,
            "Groups": [{"Keys": [k.replace("_", " ")], "Metrics": {"UnblendedCost": {"Amount": str(v), "Unit": "USD"}}}
                       for k, v in svc.items()]}


class FakeSession:
    """boto3 session whose `ce` client is stubbed; counts how often a client was asked for."""

    def __init__(self, stubber_setup):
        self.client_obj = ce_client()
        self.stubber = Stubber(self.client_obj)
        stubber_setup(self.stubber)
        self.stubber.activate()
        self.calls = 0

    def client(self, name, **_kw):
        assert name == "ce"
        self.calls += 1
        return self.client_obj


def svc_response(token=None, rows=None):
    resp = {"ResultsByTime": rows or [day("2026-12-07", Amazon_Simple_Storage_Service=10.0, AWS_Lambda=2.5)],
            "DimensionValueAttributes": []}
    if token:
        resp["NextPageToken"] = token
    return resp


def test_service_costs_paginate_and_group():
    sess = FakeSession(lambda s: (
        s.add_response("get_cost_and_usage", svc_response("tok", [day("2026-12-06", AWS_Lambda=1.0)])),
        s.add_response("get_cost_and_usage", svc_response())))
    out = costs.fetch_service_costs(sess.client_obj, NOW)
    sess.stubber.assert_no_pending_responses()
    assert out["currency"] == "USD" and out["start"] == "2026-11-09"
    assert {(r["date"], r["service"]): r["usd"] for r in out["daily"]} == {
        ("2026-12-06", "AWS Lambda"): 1.0, ("2026-12-07", "Amazon Simple Storage Service"): 10.0,
        ("2026-12-07", "AWS Lambda"): 2.5}


def test_service_request_shape():
    sess = FakeSession(lambda s: s.add_response("get_cost_and_usage", svc_response(), {
        "TimePeriod": {"Start": "2026-11-09", "End": "2026-12-09"}, "Granularity": "DAILY",
        "Metrics": ["UnblendedCost"], "GroupBy": [{"Type": "DIMENSION", "Key": "SERVICE"}]}))
    costs.fetch_service_costs(sess.client_obj, NOW)
    sess.stubber.assert_no_pending_responses()


def test_resource_costs_scaled_to_30_days():
    resp = {"ResultsByTime": [
        {"TimePeriod": {"Start": "2026-12-06", "End": "2026-12-07"}, "Total": {}, "Estimated": False, "Groups": [
            {"Keys": ["vol-1"], "Metrics": {"UnblendedCost": {"Amount": "1.0", "Unit": "USD"}}},
            {"Keys": ["NoResourceId"], "Metrics": {"UnblendedCost": {"Amount": "9.0", "Unit": "USD"}}}]},
        {"TimePeriod": {"Start": "2026-12-07", "End": "2026-12-08"}, "Total": {}, "Estimated": False, "Groups": [
            {"Keys": ["vol-1"], "Metrics": {"UnblendedCost": {"Amount": "1.4", "Unit": "USD"}}}]}],
        "DimensionValueAttributes": []}
    sess = FakeSession(lambda s: s.add_response("get_cost_and_usage_with_resources", resp))
    out = costs.fetch_resource_costs(sess.client_obj, NOW, ["EC2 - Other"])
    assert out["resource_monthly_usd"] == {"vol-1": round(2.4 * 30 / 14, 2)}


@pytest.mark.parametrize("code", ["DataUnavailableException", "ValidationException"])
def test_resource_level_unavailable_falls_back_with_a_note(code):
    def setup(s):
        s.add_response("get_cost_and_usage", svc_response())
        s.add_client_error("get_cost_and_usage_with_resources", code, "resource-level data not enabled")

    sess = FakeSession(setup)
    svc, res, notes, rnotes = costs.fetch(sess, NOW, ["EC2 - Other"], True, True)
    assert svc and svc["daily"] and res is None and notes == []
    assert "not enabled" in rnotes[0] and "service-level" in rnotes[0]


def test_service_failure_is_a_note_not_an_exception():
    sess = FakeSession(lambda s: s.add_client_error("get_cost_and_usage", "AccessDeniedException", "no ce"))
    svc, res, notes, _ = costs.fetch(sess, NOW, [], True, False)
    assert svc is None and "AccessDeniedException" in notes[0]


# --------------------------------------------------------------------------- cache TTL
def make_provider(monkeypatch, setup, enabled=True, now=NOW):
    if enabled:
        monkeypatch.setenv("INFRALENS_COST_EXPLORER", "1")
    else:
        monkeypatch.delenv("INFRALENS_COST_EXPLORER", raising=False)
    sess = FakeSession(setup)
    prov = AWSProvider(Policy(providers=["aws"]), session=sess, now=now)
    prov._account = "123456789012"
    return prov, sess


def test_cache_ttl_and_refresh(monkeypatch):
    def setup(s):
        for _ in range(2):  # first fetch, then the forced refresh
            s.add_response("get_cost_and_usage", svc_response())

    prov, sess = make_provider(monkeypatch, setup)
    store = Store(":memory:")
    first = prov.billed_costs(store)[0]
    assert sess.calls == 1 and first["fetched_at"] == NOW.isoformat()

    prov.now = NOW + timedelta(hours=23)  # inside 24h: no API call
    again = prov.billed_costs(store)[0]
    assert sess.calls == 1 and again["fetched_at"] == first["fetched_at"]

    forced = prov.billed_costs(store, refresh=True)[0]
    assert sess.calls == 2 and forced["fetched_at"] == prov.now.isoformat()
    sess.stubber.assert_no_pending_responses()


def test_cache_expires_after_24h(monkeypatch):
    prov, sess = make_provider(monkeypatch, lambda s: [s.add_response("get_cost_and_usage", svc_response())
                                                       for _ in range(2)])
    store = Store(":memory:")
    prov.billed_costs(store)
    prov.now = NOW + timedelta(hours=25)
    prov.billed_costs(store)
    assert sess.calls == 2


def test_failed_fetch_is_cached_too(monkeypatch):
    prov, sess = make_provider(
        monkeypatch, lambda s: s.add_client_error("get_cost_and_usage", "ThrottlingException", "slow"))
    store = Store(":memory:")
    rec = prov.billed_costs(store)[0]
    assert rec["daily"] == [] and "ThrottlingException" in rec["notes"][0]
    prov.billed_costs(store)
    assert sess.calls == 1  # no retry (and no extra $0.01) within 24h


def test_disabled_makes_zero_calls(monkeypatch):
    prov, sess = make_provider(monkeypatch, lambda s: None, enabled=False)
    store = Store(":memory:")
    assert prov.billed_costs(store) == [] and prov.billed_costs(store, refresh=True) == []
    assert sess.calls == 0
    report = Engine(prov.policy, store=store, providers={"aws": prov}).cost_report()
    assert sess.calls == 0 and report["total"] is None and "INFRALENS_COST_EXPLORER=1" in report["message"]


def test_policy_flag_enables(monkeypatch):
    monkeypatch.delenv("INFRALENS_COST_EXPLORER", raising=False)
    assert not costs.enabled(Policy()) and costs.enabled(Policy(costs={"cost_explorer": True}))


def test_read_path_never_fetches(monkeypatch):
    prov, sess = make_provider(monkeypatch, lambda s: None)
    eng = Engine(prov.policy, store=Store(":memory:"), providers={"aws": prov})
    r = eng.cost_report(fetch=False)  # what the MCP tool does
    assert sess.calls == 0 and r["total"] is None and "nothing has been fetched" in r["message"]
    assert r["enabled"] is True


def test_resource_level_fetch_in_scan_path(monkeypatch):
    resp = {"ResultsByTime": [{"TimePeriod": {"Start": "2026-12-07", "End": "2026-12-08"}, "Total": {},
                               "Estimated": False, "Groups": [
        {"Keys": ["vol-0abc"], "Metrics": {"UnblendedCost": {"Amount": "2.8", "Unit": "USD"}}}]}],
        "DimensionValueAttributes": []}

    def setup(s):
        s.add_response("get_cost_and_usage", svc_response())
        s.add_response("get_cost_and_usage_with_resources", resp)

    prov, sess = make_provider(monkeypatch, setup)
    eng = Engine(prov.policy, store=Store(":memory:"), providers={"aws": prov})
    f = Finding(cloud="aws", category=Category.SAVINGS, check="unattached_volume", resource_type="ebs_volume",
                resource_id="vol-0abc", title="t", est_monthly_cost_usd=16.0)
    other = Finding(cloud="aws", category=Category.SAVINGS, check="unassociated_ip", resource_type="elastic_ip",
                    resource_id="eipalloc-1", title="t", est_monthly_cost_usd=3.65)
    eng._apply_billed(prov, [f, other])
    assert (f.cost_basis, f.billed_monthly_usd, f.est_monthly_cost_usd) == ("billed", 6.0, 16.0)
    assert (other.cost_basis, other.billed_monthly_usd) == ("list-price estimate", None)
    eng._apply_billed(prov, [f])
    assert sess.calls == 1  # cached the second time


def test_cost_basis_mapping_matches_arn_ids():
    f = Finding(cloud="aws", category=Category.SAVINGS, check="idle_database", resource_type="rds_instance",
                resource_id="orders", title="t")
    assert costs.apply_billed([f], {"arn:aws:rds:us-east-1:123456789012:db:orders": 120.5}) == 1
    assert f.billed_monthly_usd == 120.5 and f.cost_basis == "billed"
    assert Finding(cloud="aws", category=Category.SAVINGS, check="c", resource_type="r", resource_id="x",
                   title="t").cost_basis == "list-price estimate"


# --------------------------------------------------------------------------- mock, report, tool, CLI
def test_mock_billed_findings_and_savings_report():
    eng = Engine(Policy(providers=["mock"]), store=Store(":memory:"))
    r = eng.scan()
    billed = [f for f in r.savings if f.cost_basis == "billed"]
    assert billed and all(f.billed_monthly_usd and f.est_monthly_cost_usd for f in billed)
    basis = eng.store.savings()["open_monthly_savings_by_basis"]
    assert basis["billed"]["findings"] == len(billed) and basis["list-price estimate"]["findings"] >= 1


def test_cost_report_from_mock_has_provenance():
    rep = Engine(Policy(providers=["mock"]), store=Store(":memory:")).cost_report(days=7)
    assert rep["source"] == "AWS Cost Explorer (mock data)" and rep["currency"] == "USD"
    assert rep["stale"] is False and rep["as_of"] and rep["period"]["days"] == 7
    assert rep["total"] == pytest.approx(sum(s["usd"] for s in rep["services"]), abs=0.05)
    assert rep["services"][0]["service"] == "Amazon Elastic Compute Cloud - Compute"
    assert "mock data" in rep["message"]


def test_stale_flag_after_48h():
    prov = MockProvider(Policy(), now=NOW - timedelta(hours=60))
    rep = costs.report(prov.billed_costs(), [], [], 30, NOW)
    assert rep["stale"] is True and "older than 48 hours" in rep["message"]


def test_cloud_costs_tool(monkeypatch, tmp_path):
    monkeypatch.setattr(mcp_server, "_engine", Engine(Policy(providers=["mock"]), store=Store(":memory:")))

    async def go():
        return await mcp_server.mcp.call_tool("cloud_costs", {"days": 30})

    res = anyio.run(go)
    data = getattr(res, "structured_content", None) or json.loads(res.content[0].text)
    assert data["group_by"] == "service" and data["services"] and data["total"] > 0
    assert data["source"].startswith("AWS Cost Explorer") and data["as_of"] and data["stale"] is False


def test_cli_costs_json(monkeypatch, capsys):
    monkeypatch.setenv("INFRALENS_DB", ":memory:")
    assert main(["-p", "mock", "costs", "--days", "7", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["period"]["days"] == 7 and out["api_requests_made"] == 0


def test_cli_costs_text_disabled(monkeypatch, capsys):
    monkeypatch.setenv("INFRALENS_DB", ":memory:")
    monkeypatch.delenv("INFRALENS_COST_EXPLORER", raising=False)
    monkeypatch.setattr("infralens.providers.aws.AWSProvider.__init__",
                        lambda self, policy, **kw: setattr(self, "policy", policy) or None)
    assert main(["-p", "aws", "costs"]) == 0
    assert "Cost Explorer is off" in capsys.readouterr().out
