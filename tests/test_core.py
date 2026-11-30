import json
import os
from pathlib import Path

from infralens.engine import Engine
from infralens.models import Category, Finding
from infralens.policy import Policy, load_policy
from infralens.report import render_markdown
from infralens.safety import MASK, audited, mask
from infralens.store import Store


def engine(**kw):
    return Engine(Policy(providers=["mock"], **kw), store=Store())


def test_mock_scan_discovers_savings_incidents_and_ownership_gaps():
    r = engine().scan()
    assert len(r.incidents) == 3
    assert r.monthly_savings_usd > 500
    assert r.ownership, "untagged resources must be reported"
    assert r.incidents[0].severity.value == "critical", "incidents sorted by severity"


def test_policy_ignore_tags_drop_sandbox():
    r = engine().scan()
    assert all(f.env != "sandbox" for f in r.findings)
    r2 = Engine(Policy(providers=["mock"], ignore_tags={}), store=Store()).scan()
    assert any(f.resource_id == "i-0sandbox-ignored" for f in r2.findings)


def test_owner_enrichment_from_tags():
    r = engine().scan()
    vol = next(f for f in r.savings if f.resource_id.startswith("vol-"))
    assert (vol.owner, vol.team, vol.env) == ("priya", "data", "prod")


def test_correlation_points_at_the_deploy_not_unrelated_changes():
    r = engine().scan()
    spike = next(f for f in r.incidents if f.check == "log_error_spike")
    suspects = spike.evidence["suspected_changes"]
    assert suspects and all(s["matches_service"] for s in suspects)
    assert "DB_POOL_MAX" in json.dumps(suspects)
    cap = next(f for f in r.incidents if f.check == "capacity_forecast")
    assert "suspected_changes" not in cap.evidence


def test_secrets_are_masked_in_findings():
    r = engine().scan()
    dump = json.dumps([f.model_dump(mode="json") for f in r.findings])
    assert "password=" not in dump
    assert MASK in dump


def test_mask_patterns():
    data = {"api_key": "abc", "msg": "token=ghp_abcdefghijklmnopqrstuvwxyz123456 AKIAABCDEFGHIJKLMNOP",
            "nested": [{"Password": "hunter2"}], "safe": "hello"}
    out = mask(data)
    assert out["api_key"] == MASK and out["nested"][0]["Password"] == MASK
    assert "AKIA" not in out["msg"] and "ghp_" not in out["msg"]
    assert out["safe"] == "hello"


def test_lifecycle_new_open_resolved_and_savings():
    store = Store()
    e = Engine(Policy(providers=["mock"]), store=store)
    r1 = e.scan()
    assert len(r1.new_ids) == len(r1.findings)
    r2 = e.scan()
    assert r2.new_ids == [] and r2.resolved_ids == []
    # simulate someone deleting the unattached volume
    prov = e.provider("mock")
    orig = prov.find_cost_savings
    prov.find_cost_savings = lambda: [f for f in orig() if not f.resource_id.startswith("vol-")]
    prov.list_resources = prov.find_cost_savings
    r3 = e.scan()
    assert len(r3.resolved_ids) == 1
    s = store.savings()
    assert s["realised_monthly_savings_usd"] == 50.0 and s["captured_savings_findings"] == 1
    # and it comes back -> flagged as new again (regression)
    prov.find_cost_savings = orig
    prov.list_resources = orig
    r4 = e.scan()
    assert len(r4.new_ids) == 1


def test_suppressed_findings_are_hidden():
    e = engine()
    r = e.scan()
    target = r.savings[0].id
    assert e.suppress(target, "intentional DR standby")
    assert target not in {f.id for f in e.scan().findings}


def test_finding_id_is_stable():
    kw = dict(cloud="aws", account="1", region="us-east-1", category=Category.SAVINGS, check="x",
              resource_type="t", resource_id="r", title="a")
    assert Finding(**kw).id == Finding(**{**kw, "title": "different"}).id


def test_broken_provider_does_not_break_scan():
    class Boom:
        def find_cost_savings(self):
            raise RuntimeError("no creds")

    e = Engine(Policy(providers=["mock", "boom"]), store=Store())
    e._providers = {"mock": e.provider("mock"), "boom": Boom()}
    r = e.scan()
    assert r.errors and r.errors[0].startswith("boom:")
    assert r.incidents


def test_policy_yaml(tmp_path):
    p = tmp_path / "infralens.yaml"
    p.write_text("providers: [mock]\nsavings:\n  min_monthly_cost_usd: 100\n")
    pol = load_policy(p)
    r = Engine(pol, store=Store()).scan()
    assert all(f.est_monthly_cost_usd >= 100 for f in r.savings)


def test_markdown_report():
    e = engine()
    md = render_markdown(e.scan(), savings=e.store.savings())
    assert "Likely cause" in md and "Total" in md and "read-only" in md


def test_audit_log_written():
    @audited("t")
    def f(x=1):
        return x

    f(x=2)
    lines = Path(os.environ["INFRALENS_AUDIT_LOG"]).read_text().splitlines()
    assert json.loads(lines[-1])["tool"] == "t"


def test_correlation_prefers_changes_before_the_alert_and_words_after_correctly():
    from datetime import timedelta

    from infralens.models import Change
    from infralens.report import _when

    e = engine()
    inc = Finding(cloud="aws", category=Category.INCIDENT, check="log_error_spike", resource_type="log_group",
                  resource_id="/demo/payment-api", title="spike", tags={"service": "payment-api"})
    t0 = inc.detected_at
    inc.evidence["started_at"] = t0.isoformat()
    after = Change(cloud="aws", at=t0 + timedelta(minutes=1), actor="a", action="CreateLogStream",
                   resource="/demo/payment-api")
    before = Change(cloud="aws", at=t0 - timedelta(minutes=8), actor="a", action="CreateLogGroup",
                    resource="/demo/payment-api")
    e._correlate([inc], [after, before])
    assert [s["action"] for s in inc.evidence["suspected_changes"]] == ["CreateLogGroup", "CreateLogStream"]
    assert _when(-1.0) == "1.0 min after it started" and _when(8.0) == "8.0 min before it started"


def test_missing_cloud_package_says_how_to_install():
    from infralens.engine import _explain

    msg = _explain("aws", ModuleNotFoundError("No module named 'boto3'", name="boto3"))
    assert 'pip install "infralens-mcp[aws]"' in msg and "boto3" in msg
    assert _explain("kubernetes", ModuleNotFoundError("x", name="kubernetes")).endswith('"infralens-mcp[k8s]"')
    assert _explain("aws", ValueError("boom")) == "ValueError: boom"
