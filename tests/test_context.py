"""v0.8 ops context: catalog + runbooks + store, every fact with its source and as-of time."""

import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from infralens import cli, context, mcp_server
from infralens.policy import ContextPolicy, Policy, load_policy

NOW = datetime.now(timezone.utc)
FAKE_KEY = "AKIAABCDEFGHIJKLMNOP"


def _f(**kw):
    base = dict(id="f1", category="incident", check="alarm_firing", status="open", resource_id="r1",
                est_monthly_cost_usd=0.0, tags={"service": "payment-api", "env": "prod"},
                first_seen=NOW.isoformat(), last_seen=NOW.isoformat(), owner=None, team=None, env="prod")
    base.update(kw)
    return base


def _policy(tmp_path, **kw):
    p = Policy(context=ContextPolicy(**kw))
    p._base_dir = tmp_path
    return p


CATALOG = """apiVersion: backstage.io/v1alpha1
kind: Component
metadata:
  name: payment-api
  description: Payments
  annotations:
    infralens.io/runbooks: "special.md"
spec: {owner: "group:payments", system: checkout, lifecycle: production}
---
kind: API
metadata: {name: ignored}
---
kind: Resource
metadata:
  name: orders-db
  annotations:
    infralens.io/selector: "team=orders,env=prod"
spec: {owner: "group:orders"}
"""


@pytest.fixture
def cat(tmp_path):
    d = tmp_path / "catalog"
    d.mkdir()
    (d / "catalog-info.yaml").write_text(CATALOG)
    return d


def test_catalog_multidoc_and_invalid_file_noted(tmp_path, cat):
    (cat / "bad.yaml").write_text("a: [unclosed")
    services, notes = context.load_catalog([str(cat)])
    assert set(services) == {"payment-api", "orders-db"}
    assert services["payment-api"]["owner"] == "group:payments"
    assert services["payment-api"]["source"].endswith("catalog-info.yaml")
    assert any("bad.yaml" in n and "invalid YAML" in n for n in notes)


def test_symlink_and_outside_dir_skipped(tmp_path, cat):
    outside = tmp_path / "outside.yaml"
    outside.write_text("kind: Component\nmetadata: {name: sneaky}\nspec: {owner: x}\n")
    (cat / "link.yaml").symlink_to(outside)
    services, notes = context.load_catalog([str(cat)])
    assert "sneaky" not in services
    assert any("link.yaml" in n and "symlink" in n for n in notes)


def test_oversize_and_missing_dir_noted(tmp_path, cat):
    (cat / "big.yaml").write_text("# " + "x" * (context.MAX_FILE_BYTES + 1))
    services, notes = context.load_catalog([str(cat), str(tmp_path / "nope")])
    assert "payment-api" in services
    assert any("big.yaml" in n and "larger" in n for n in notes)
    assert any("directory not found" in n for n in notes)


def test_file_count_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(context, "MAX_FILES_PER_DIR", 2)
    d = tmp_path / "rb"
    d.mkdir()
    for i in range(4):
        (d / f"r{i}.md").write_text(f"# R{i}")
    rbs, notes = context.load_runbooks([str(d)])
    assert len(rbs) == 2 and any("stopped after" in n for n in notes)


def test_relative_paths_resolve_against_policy_file(tmp_path, cat):
    pol = tmp_path / "infralens.yaml"
    pol.write_text("context:\n  catalog_paths: [catalog]\n")
    p = load_policy(pol)
    c = context.service_context("payment-api", p, [], NOW)
    assert c["found_in_catalog"] and c["owner"]["value"] == "group:payments"


def test_selector_default_and_explicit():
    assert context.selector_matches({"service": "a"}, {"service": "a", "env": "x"})
    assert not context.selector_matches({"service": "a"}, {"service": "b"})
    assert context.selector_matches({"team": "o", "env": "prod"}, {"team": "o", "env": "prod", "x": "y"})
    assert not context.selector_matches({"team": "o", "env": "prod"}, {"team": "o"})
    assert not context.selector_matches({}, {"team": "o"})
    assert context.parse_selector(None, "svc") == {"service": "svc"}
    assert context.parse_selector("team=o, env=prod", "svc") == {"team": "o", "env": "prod"}


def test_explicit_selector_used_for_resources(tmp_path, cat):
    fs = [_f(id="a", resource_id="orders-db", tags={"team": "orders", "env": "prod"}),
          _f(id="b", resource_id="other", tags={"service": "orders-db"})]
    c = context.service_context("orders-db", _policy(tmp_path, catalog_paths=[str(cat)]), fs, NOW)
    assert c["resources"] == ["orders-db"] and c["selector"] == {"team": "orders", "env": "prod"}


def test_owner_catalog_then_tags_then_none(tmp_path, cat):
    pol = _policy(tmp_path, catalog_paths=[str(cat)])
    fs = [_f(owner="maria"), _f(id="f2", owner="maria"), _f(id="f3", owner="li")]
    c = context.service_context("payment-api", pol, fs, NOW)
    assert c["owner"]["value"] == "group:payments" and c["owner"]["source"].endswith("catalog-info.yaml")
    assert c["owner"]["as_of"]
    t = context.service_context("payment-api", _policy(tmp_path), fs, NOW)
    assert t["owner"] == {"value": "maria", "source": "resource tags", "as_of": NOW.isoformat()}
    assert not t["found_in_catalog"]
    n = context.service_context("ghost", _policy(tmp_path), [], NOW)
    assert n["owner"]["value"] is None and "no owner in catalog or tags" in n["notes"]


def test_savings_and_incident_counts(tmp_path):
    old = (NOW - timedelta(days=45)).isoformat()
    fs = [_f(id="s1", category="savings", check="unattached_volume", est_monthly_cost_usd=40.0),
          _f(id="s2", category="savings", status="resolved", est_monthly_cost_usd=25.5),
          _f(id="s3", category="savings", status="suppressed", est_monthly_cost_usd=99.0),
          _f(id="i1"), _f(id="i2", first_seen=old, status="resolved")]
    c = context.service_context("payment-api", _policy(tmp_path), fs, NOW)
    assert c["savings"] == {"available_monthly_usd": 40.0, "captured_monthly_usd": 25.5, "resolved_count": 1}
    assert c["incidents_last_30d"] == 1
    assert {f["id"] for f in c["findings"]} == {"s1", "i1"}
    assert all(f["source"] == "infralens store" for f in c["findings"])


def _runbooks(tmp_path):
    d = tmp_path / "rb"
    d.mkdir()
    (d / "a.md").write_text("---\nservices: [payment-api]\n---\n# Pay runbook\nbody\n")
    (d / "payment-api.md").write_text("no heading here")
    (d / "special.md").write_text("# Special\n")
    (d / "vols.md").write_text("---\nchecks: [unattached_volume]\n---\n# Volumes\n")
    (d / "other.md").write_text("# Other\n")
    (d / "broken.md").write_text("---\n: : [\n---\n# Broken fm\n")
    return d


def test_runbook_matching(tmp_path, cat):
    rb = _runbooks(tmp_path)
    pol = _policy(tmp_path, catalog_paths=[str(cat)], runbook_paths=[str(rb)])
    fs = [_f(check="unattached_volume", id="v1", category="savings")]
    c = context.service_context("payment-api", pol, fs, NOW)
    by = {Path(r["path"]).name: r for r in c["runbooks"]}
    assert set(by) == {"a.md", "payment-api.md", "special.md", "vols.md"}
    assert by["a.md"]["title"] == "Pay runbook" and by["a.md"]["matched_by"] == ["front matter services"]
    assert by["payment-api.md"]["matched_by"] == ["filename"]
    assert by["payment-api.md"]["title"] == "payment-api"
    assert by["special.md"]["matched_by"] == ["catalog annotation"]
    assert by["vols.md"]["matched_by"] == ["front matter checks"]
    assert c["findings"][0]["runbooks"] == [by["vols.md"]["path"]]
    assert any("broken.md" in n for n in c["notes"])


def test_excerpt_masks_secret_and_truncates(tmp_path):
    d = tmp_path / "rb"
    d.mkdir()
    (d / "payment-api.md").write_text(f"# R\nkey {FAKE_KEY}\n" + "z" * 2000)
    rbs, _ = context.load_runbooks([str(d)])
    assert FAKE_KEY not in rbs[0]["excerpt"] and "REDACTED" in rbs[0]["excerpt"]
    assert len(rbs[0]["excerpt"]) <= context.EXCERPT_CHARS


def test_stale_flag(tmp_path, cat):
    old = time.time() - 400 * 86400
    os.utime(cat / "catalog-info.yaml", (old, old))
    pol = _policy(tmp_path, catalog_paths=[str(cat)], stale_after_days=180)
    c = context.service_context("payment-api", pol, [_f()], NOW)
    flags = {s["source"].split("/")[-1]: s["stale"] for s in c["sources"]}
    assert flags["catalog-info.yaml"] is True and flags["infralens store"] is False


def test_list_services_and_who_owns(tmp_path, cat):
    pol = _policy(tmp_path, catalog_paths=[str(cat)])
    fs = [_f(owner="maria", team="payments", tags={"service": "payment-api", "team": "payments", "owner": "maria"}),
          _f(id="x", resource_id="r9", tags={"service": "extra"})]
    rows = {r["service"]: r for r in context.list_services(pol, fs)}
    assert rows["payment-api"]["owner"] == "group:payments" and rows["payment-api"]["in_catalog"]
    assert rows["extra"]["in_catalog"] is False and rows["extra"]["open_findings"] == 1
    w = context.who_owns("r1", pol, fs)
    assert w["owner"]["value"] == "maria" and w["services"][0]["service"] == "payment-api"
    assert w["services"][0]["source"].endswith("catalog-info.yaml")
    assert context.who_owns("nope", pol, fs)["found"] is False


# --- MCP tools and CLI ------------------------------------------------------------------------------
@pytest.fixture
def demo(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1] / "demo"
    policy = tmp_path / "infralens.yaml"
    policy.write_text(f"providers: [mock]\ncontext:\n  catalog_paths: ['{root}/context']\n"
                      f"  runbook_paths: ['{root}/context/runbooks']\n")
    monkeypatch.setenv("INFRALENS_POLICY", str(policy))
    monkeypatch.setenv("INFRALENS_DB", str(tmp_path / "state.db"))
    monkeypatch.setenv("INFRALENS_PROVIDERS", "mock")
    monkeypatch.setattr(mcp_server, "_engine", None)
    mcp_server.scan()
    return policy


def test_mcp_tools_direct(demo):
    c = mcp_server.service_context("payment-api")
    assert c["owner"]["value"] == "group:payments" and c["found_in_catalog"]
    assert {r["title"] for r in c["runbooks"]} >= {"payment-api: 5xx rate and error spikes"}
    assert {"alarm_firing", "log_error_spike"} <= {f["check"] for f in c["findings"]}
    assert mcp_server.list_services()["count"] >= 2
    w = mcp_server.who_owns("payment-api-5xx-rate")
    assert w["found"] and w["services"][0]["service"] == "payment-api"


def test_agent_rule_hides_prod_from_service_context(demo, monkeypatch):
    import yaml

    data = yaml.safe_load(demo.read_text())
    data["agents"] = [{"match": "local", "deny_envs": ["prod"]}]
    demo.write_text(yaml.safe_dump(data))
    monkeypatch.setattr(mcp_server, "_engine", None)
    c = mcp_server.service_context("payment-api")
    assert c["findings"] == [] and c["resources"] == [] and c["incidents_last_30d"] == 0
    assert mcp_server.who_owns("payment-api-5xx-rate")["found"] is False


def test_cli_context_smoke(demo, capsys):
    assert cli.main(["--policy", str(demo), "context", "payment-api"]) == 0
    out = capsys.readouterr().out
    assert "group:payments" in out and "runbook:" in out and "catalog-info.yaml" in out
    assert cli.main(["--policy", str(demo), "context", "payment-api", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["service"] == "payment-api"
    assert cli.main(["--policy", str(demo), "services"]) == 0
    assert "orders" in capsys.readouterr().out
    assert cli.main(["--policy", str(demo), "owner", "nope"]) == 0
    assert "unknown" in capsys.readouterr().out
