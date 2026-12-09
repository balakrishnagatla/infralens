"""v0.11: per-agent account rules, billed costs per account (Cost Explorer), and the mock's two accounts."""

import json
import os
from datetime import datetime, timedelta, timezone

import anyio
import boto3
import pytest
from botocore.stub import Stubber
from mcp.client.client import Client

from infralens import costs, mcp_server, oauth
from infralens.engine import Engine
from infralens.policy import AgentRule, Policy, load_policy
from infralens.providers.aws import AWSProvider
from infralens.store import Store

NOW = datetime(2026, 12, 8, 12, tzinfo=timezone.utc)
PROD, DATA = "acme-prod", "acme-data"


# ------------------------------------------------------------------------------------ agent rules
@pytest.fixture(autouse=True)
def _clean(monkeypatch, tmp_path):
    monkeypatch.setenv("INFRALENS_KEYS_FILE", str(tmp_path / "keys.json"))
    monkeypatch.setenv("INFRALENS_DB", str(tmp_path / "state.db"))
    monkeypatch.setenv("INFRALENS_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    for k in [k for k in os.environ if k.startswith("INFRALENS_") and k not in
              ("INFRALENS_KEYS_FILE", "INFRALENS_DB", "INFRALENS_AUDIT_LOG")]:
        monkeypatch.delenv(k)
    oauth._cache.clear()
    monkeypatch.setenv("INFRALENS_PROVIDERS", "mock")
    monkeypatch.setattr(mcp_server, "_engine", None)


def _rules(monkeypatch, tmp_path, rules):
    import yaml

    f = tmp_path / "rules.yaml"
    f.write_text(yaml.safe_dump({"agents": rules}))
    monkeypatch.setenv("INFRALENS_POLICY", str(f))
    monkeypatch.setattr(mcp_server, "_engine", None)


def _call(tool, args=None):
    async def go():
        async with Client(mcp_server.mcp) as c:
            r = await c.call_tool(tool, args or {})
            return r.structured_content if getattr(r, "structured_content", None) else json.loads(r.content[0].text)

    return anyio.run(go)


def test_rule_model_account_semantics():
    r = AgentRule(match="*", accounts=["111111111111"], deny_accounts=["222222222222"])
    assert r.allows_finding({"account": "111111111111"})
    assert not r.allows_finding({"account": "333333333333"}) and not r.allows_finding({"account": "222222222222"})
    assert not r.allows_finding({}), "an allow-list hides items that name no account"
    assert AgentRule(match="*", deny_accounts=["x"]).allows_finding({})
    assert AgentRule(match="*").allows_finding({"account": "anything"})
    assert AgentRule(match="*", accounts=[111111111111]).allows_account("111111111111")   # yaml may parse ids as ints
    assert AgentRule(match="*", deny_accounts=[64790853912]).deny_accounts == ["064790853912"]


def test_rules_load_from_yaml(tmp_path):
    p = tmp_path / "infralens.yaml"
    p.write_text("agents:\n  - match: 'oauth:ci-*'\n    accounts: ['111111111111']\n"
                 "    deny_accounts: ['222222222222']\n")
    rule = load_policy(p).agent_rule("oauth:ci-bot")
    assert rule.accounts == ["111111111111"] and rule.deny_accounts == ["222222222222"]


def test_mock_findings_carry_account_and_name(monkeypatch):
    out = _call("scan")
    by = {(f["account"], f["account_name"]) for f in out["savings"] + out["incidents"]}
    assert by == {(PROD, "Acme Production"), (DATA, "Acme Data Platform")}


def test_accounts_allow_list_hides_other_accounts_and_recomputes(monkeypatch, tmp_path):
    full = _call("scan")
    _rules(monkeypatch, tmp_path, [{"match": "*", "accounts": [PROD]}])
    out = _call("scan")
    hidden_expected = sum(1 for f in full["savings"] + full["incidents"] if f["account"] == DATA)
    assert hidden_expected >= 2
    assert out["hidden_by_agent_policy"] == hidden_expected + sum(
        1 for o in full["ownership"] if o["account"] == DATA)
    assert {f["account"] for f in out["savings"] + out["incidents"]} == {PROD}
    assert out["summary"]["savings_opportunities"] == len(out["savings"])
    assert out["summary"]["monthly_savings_usd"] == round(
        sum(f["est_monthly_cost_usd"] for f in out["savings"]), 2)
    assert out["summary"]["monthly_savings_usd"] < full["summary"]["monthly_savings_usd"]
    assert out["summary"]["ownership_gaps"] == len(out["ownership"])
    assert all(o["account"] == PROD for o in out["ownership"])


def test_deny_accounts_everywhere(monkeypatch, tmp_path):
    _rules(monkeypatch, tmp_path, [{"match": "*", "deny_accounts": [DATA]}])
    sav = _call("find_cost_savings")
    assert {f["account"] for f in sav["findings"]} == {PROD}
    assert sav["monthly_savings_usd"] == round(sum(f["est_monthly_cost_usd"] for f in sav["findings"]), 2)
    _call("scan")                                                   # fills the store
    listed = _call("list_findings")["findings"]
    assert listed and {f["account"] for f in listed} == {PROD}
    # a finding id from the denied account is refused, by id
    from infralens.store import Store as S

    data_id = next(f["id"] for f in S().list() if f["account"] == DATA)
    assert "outside what this agent" in _call("acknowledge_finding", {"finding_id": data_id})["error"]


def test_deny_accounts_hides_changes_and_billed_costs(monkeypatch, tmp_path):
    _rules(monkeypatch, tmp_path, [{"match": "*", "deny_accounts": [PROD]}])
    ch = _call("what_changed", {"hours": 24})
    assert ch["changes"] == [] and ch["count"] == 0 and ch["hidden_by_agent_policy"] > 0
    c = _call("cloud_costs", {"group_by": "account"})
    assert c["group_by"] == "account" and [a["account"] for a in c["by_account"]] == [DATA]
    assert c["total"] == c["by_account"][0]["usd"]


def test_no_account_rule_means_no_change(monkeypatch, tmp_path):
    _rules(monkeypatch, tmp_path, [{"match": "someone-else", "accounts": [PROD]}])
    out = _call("scan")
    assert "hidden_by_agent_policy" not in out
    assert {f["account"] for f in out["savings"]} == {PROD, DATA}


# --------------------------------------------------------------------------- Cost Explorer, per account
M, A, B = "123456789012", "111111111111", "222222222222"


def _row(date, service, account, amount):
    return date, service, account, amount


def group(service, account, amount):
    return {"Keys": [service, account], "Metrics": {"UnblendedCost": {"Amount": str(amount), "Unit": "USD"}}}


def by_account_response(token=None):
    resp = {"ResultsByTime": [{"TimePeriod": {"Start": "2026-12-07", "End": "2026-12-08"}, "Total": {},
                              "Estimated": False, "Groups": [
        group("Amazon Elastic Compute Cloud - Compute", A, 70.0), group("AWS Lambda", A, 5.0),
        group("Amazon Simple Storage Service", B, 25.0), group("Amazon Elastic Compute Cloud - Compute", M, 10.0)]}],
        "DimensionValueAttributes": []}
    if token:
        resp["NextPageToken"] = token
    return resp


class MultiSession:
    """A session with stubbed `ce` and `organizations` clients; counts client requests per service."""

    def __init__(self, ce_setup, org_listing=True):
        kw = dict(region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="y")
        self.ce, self.org = boto3.client("ce", **kw), boto3.client("organizations", **kw)
        self.ce_stub, self.org_stub = Stubber(self.ce), Stubber(self.org)
        ce_setup(self.ce_stub)
        for _ in range(3):
            self.org_stub.add_response("list_accounts", {"Accounts": [
                {"Id": M, "Name": "management", "Status": "ACTIVE"},
                {"Id": A, "Name": "prod-workloads", "Status": "ACTIVE"},
                {"Id": B, "Name": "data-lake", "Status": "ACTIVE"},
                {"Id": "333333333333", "Name": "closed-one", "Status": "SUSPENDED"}]})
        self.ce_stub.activate()
        self.org_stub.activate()
        self.requested: list[str] = []

    def client(self, name, **_kw):
        self.requested.append(name)
        return {"ce": self.ce, "organizations": self.org}[name]


def multi_provider(monkeypatch, ce_setup, now=NOW):
    monkeypatch.setenv("INFRALENS_COST_EXPLORER", "1")
    monkeypatch.setenv("INFRALENS_AWS_ACCOUNTS", "organization")
    sess = MultiSession(ce_setup)
    prov = AWSProvider(Policy(providers=["aws"]), session=sess, now=now)
    prov._account = M
    return prov, sess


def test_multi_account_costs_one_fetch_grouped_by_service_and_account(monkeypatch):
    def setup(s):
        s.add_response("get_cost_and_usage", by_account_response("tok"), {
            "TimePeriod": {"Start": "2026-11-09", "End": "2026-12-09"}, "Granularity": "DAILY",
            "Metrics": ["UnblendedCost"],
            "GroupBy": [{"Type": "DIMENSION", "Key": "SERVICE"}, {"Type": "DIMENSION", "Key": "LINKED_ACCOUNT"}]})
        s.add_response("get_cost_and_usage", by_account_response(), {
            "TimePeriod": {"Start": "2026-11-09", "End": "2026-12-09"}, "Granularity": "DAILY",
            "Metrics": ["UnblendedCost"], "NextPageToken": "tok",
            "GroupBy": [{"Type": "DIMENSION", "Key": "SERVICE"}, {"Type": "DIMENSION", "Key": "LINKED_ACCOUNT"}]})

    prov, sess = multi_provider(monkeypatch, setup)
    store = Store(":memory:")
    before = costs.REQUESTS
    recs = prov.billed_costs(store, refresh=False)
    sess.ce_stub.assert_no_pending_responses()
    assert costs.REQUESTS - before == 2, "one paginated fetch = 2 requests, however many accounts"
    assert sess.requested.count("ce") == 1
    assert {r["account"]: r["account_name"] for r in recs} == {
        A: "prod-workloads", B: "data-lake", M: "management"}
    assert {(r["account"], r["fetched_at"]) for r in recs} == {(a, NOW.isoformat()) for a in (A, B, M)}
    rpt = costs.report(recs, [], [], 30, NOW, group_by="account")
    assert rpt["group_by"] == "account"
    assert [(a["account"], a["account_name"], a["usd"]) for a in rpt["by_account"]] == [
        (A, "prod-workloads", 150.0), (B, "data-lake", 50.0), (M, "management", 20.0)]
    assert rpt["total"] == 220.0 and rpt["by_account"][0]["share_percent"] == round(100 * 150 / 220, 1)


def test_multi_account_cache_semantics_match_single_account(monkeypatch):
    def setup(s):
        for _ in range(2):                      # the first fetch, then the forced refresh
            s.add_response("get_cost_and_usage", by_account_response())

    prov, sess = multi_provider(monkeypatch, setup)
    store = Store(":memory:")
    first = prov.billed_costs(store)
    assert sess.requested.count("ce") == 1

    prov.now = NOW + timedelta(hours=23)        # inside 24 h: no API call, same fetched_at
    again = prov.billed_costs(store)
    assert sess.requested.count("ce") == 1 and again[0]["fetched_at"] == first[0]["fetched_at"]

    # the read path (MCP tools) never fetches, even though the cache is old enough to refresh
    prov.now = NOW + timedelta(hours=30)
    cached = prov.billed_costs(store, fetch=False)
    assert sess.requested.count("ce") == 1 and {r["account"] for r in cached} == {A, B, M}

    forced = prov.billed_costs(store, refresh=True)
    assert sess.requested.count("ce") == 2 and forced[0]["fetched_at"] == prov.now.isoformat()
    sess.ce_stub.assert_no_pending_responses()


def test_multi_account_failed_fetch_is_cached_and_noted(monkeypatch):
    prov, sess = multi_provider(monkeypatch, lambda s: s.add_client_error(
        "get_cost_and_usage", "AccessDeniedException", "no ce"))
    store = Store(":memory:")
    recs = prov.billed_costs(store)
    assert len(recs) == 1 and "AccessDeniedException" in recs[0]["notes"][0] and recs[0]["daily"] == []
    prov.billed_costs(store)                    # cached for 24 h too: no second charge
    assert sess.requested.count("ce") == 1


def test_engine_cost_report_group_by_and_account_filter(monkeypatch):
    prov, _ = multi_provider(monkeypatch, lambda s: s.add_response("get_cost_and_usage", by_account_response()))
    e = Engine(Policy(providers=["aws"]), store=Store(":memory:"), providers={"aws": prov})
    r = e.cost_report(fetch=True, group_by="account", account_ok=lambda a: a != A)
    assert [a["account"] for a in r["by_account"]] == [B, M] and r["total"] == 35.0
    # the by-account cache is what the read-only MCP path sees afterwards
    r2 = e.cost_report(fetch=False, group_by="service")
    assert r2["group_by"] == "service" and r2["total"] == 110.0 and "by_account" not in r2
