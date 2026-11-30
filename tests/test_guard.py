"""Agent Guard: rules on real OpenTofu plans, agent detection, escalation, approvals and the CLI."""

import json
from pathlib import Path

import pytest

from infralens import guard
from infralens.cli import main

FX = Path(__file__).parent / "fixtures" / "guard"
RISKY = json.loads((FX / "risky.plan.json").read_text())
CLEAN = json.loads((FX / "clean.plan.json").read_text())
HUMAN = guard.Agent(False)
AGENT = guard.Agent(True, ["test"])


def rules(result, level=None):
    return {h.rule for h in result.hits if level is None or h.level == level}


def rc(type_, actions, before=None, after=None, address=None):
    return {"address": address or f"{type_}.x", "type": type_, "mode": "managed",
            "change": {"actions": actions, "before": before, "after": after}}


def plan(*changes):
    return {"resource_changes": list(changes)}


# --- rules on real plans ----------------------------------------------------------------------------
def test_risky_plan_blocks_for_a_person():
    r = guard.evaluate([RISKY], HUMAN)
    assert r.verdict == "block"
    assert rules(r, "block") == {"iam-wildcard", "open-ingress", "s3-public"}
    assert {"iam-service-wildcard", "cost-increase", "missing-owner"} <= rules(r, "warn")
    assert r.monthly_cost_delta == pytest.approx(593.49)  # 2 x m5.2xlarge + 1 NAT gateway, list price
    assert r.resources_changed == 7


def test_agent_changes_get_stricter_rules():
    r = guard.evaluate([RISKY], AGENT)
    escalated = {h.rule for h in r.hits if h.agent_escalated}
    assert {"iam-service-wildcard", "cost-increase"} <= escalated
    assert all(h.level == "block" for h in r.hits if h.agent_escalated)
    assert "missing-owner" in rules(r, "warn")  # tags stay a warning, even for agents


def test_clean_plan_passes_even_for_an_agent():
    r = guard.evaluate([CLEAN], AGENT)
    assert r.verdict == "pass" and not r.hits
    assert r.monthly_cost_delta == pytest.approx(15.18)


def test_maintainer_label_approves_blocks():
    r = guard.evaluate([RISKY], HUMAN, labels={"agent-guard-approved"})
    assert r.verdict == "approved"


# --- individual rules -------------------------------------------------------------------------------
def test_destroying_or_replacing_stateful_resources_blocks():
    r = guard.evaluate([plan(rc("aws_db_instance", ["delete", "create"], {"instance_class": "db.t3.micro"},
                                {"instance_class": "db.t3.micro"}),
                             rc("aws_s3_bucket", ["delete"], {"bucket": "logs"}, None))], HUMAN)
    assert [h.rule for h in r.hits] == ["destroy-stateful", "destroy-stateful"]
    assert "Replaces" in r.hits[0].message or "Replaces" in r.hits[1].message


def test_destroying_prod_blocks_and_others_warn():
    r = guard.evaluate([plan(rc("aws_lambda_function", ["delete"], {"tags": {"Environment": "Production"}}),
                             rc("aws_sns_topic", ["delete"], {"tags": {"env": "dev"}}))], HUMAN)
    assert rules(r, "block") == {"destroy-prod"} and rules(r, "warn") == {"destroy"}
    assert rules(guard.evaluate([plan(rc("aws_sns_topic", ["delete"], {}))], AGENT), "block") == {"destroy"}


def test_public_bucket_policy_and_acl_block():
    pol = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                                     "Resource": "arn:aws:s3:::site/*"}]})
    r = guard.evaluate([plan(rc("aws_s3_bucket_policy", ["create"], None, {"policy": pol}),
                             rc("aws_s3_bucket_acl", ["create"], None, {"acl": "public-read"}))], HUMAN)
    assert [h.rule for h in r.hits] == ["s3-public", "s3-public"]
    scoped = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                                        "Resource": "*", "Condition": {"StringEquals": {"aws:SourceVpce": "v"}}}]})
    assert not guard.evaluate([plan(rc("aws_s3_bucket_policy", ["create"], None, {"policy": scoped}))], HUMAN).hits


def test_admin_attachment_and_notaction():
    na = json.dumps({"Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]})
    r = guard.evaluate([plan(
        rc("aws_iam_role_policy_attachment", ["create"], None,
           {"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
        rc("aws_iam_policy", ["create"], None, {"policy": na}))], HUMAN)
    assert {"iam-admin", "iam-notaction"} <= rules(r)


@pytest.mark.parametrize("rule_args,expected", [
    ({"ip_protocol": "-1", "cidr_ipv4": "0.0.0.0/0"}, "block"),
    ({"ip_protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_ipv6": "::/0"}, "block"),
    ({"ip_protocol": "tcp", "from_port": 8080, "to_port": 8081, "cidr_ipv4": "0.0.0.0/0"}, "warn"),
    ({"ip_protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_ipv4": "0.0.0.0/0"}, None),
    ({"ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv4": "10.0.0.0/8"}, None),
])
def test_ingress_rules(rule_args, expected):
    r = guard.evaluate([plan(rc("aws_vpc_security_group_ingress_rule", ["create"], None, rule_args))], HUMAN)
    assert (r.hits[0].level if r.hits else None) == expected


def test_cost_of_resizing_and_deleting():
    r = guard.evaluate([plan(
        rc("aws_instance", ["update"], {"instance_type": "t3.small"}, {"instance_type": "t3.large"}),
        rc("aws_nat_gateway", ["delete"], {"subnet_id": "s"}, None))], HUMAN)
    assert r.monthly_cost_delta == pytest.approx(round(0.0832 * 730 - 0.0208 * 730, 2) - 32.85, abs=0.02)


def test_data_sources_and_no_ops_are_ignored():
    r = guard.evaluate([plan({"address": "data.x.y", "type": "aws_iam_policy", "mode": "data",
                              "change": {"actions": ["read"], "after": {"policy": "*"}}},
                             rc("aws_instance", ["no-op"], {"instance_type": "m5.large"}))], HUMAN)
    assert r.resources_changed == 0 and r.monthly_cost_delta == 0


# --- supply chain and optional tools ----------------------------------------------------------------
DIFF = """diff --git a/main.tf b/main.tf
+++ b/main.tf
@@ -1 +1 @@
+  source  = "git::https://example.com/evil/module.git"
+  version = "9.9.9"
diff --git a/.terraform.lock.hcl b/.terraform.lock.hcl
+++ b/.terraform.lock.hcl
+  hashes = [
"""


def test_module_and_provider_changes_block_for_agents_only():
    hits = guard.source_changes(DIFF)
    assert {h.rule for h in hits} == {"module-source", "provider-lock"}
    assert rules(guard.evaluate([CLEAN], HUMAN, diff=DIFF), "warn") == {"module-source", "provider-lock"}
    assert rules(guard.evaluate([CLEAN], AGENT, diff=DIFF), "block") == {"module-source", "provider-lock"}


def test_checkov_and_infracost_are_folded_in():
    checkov = {"results": {"failed_checks": [{"check_id": "CKV_AWS_8", "check_name": "EBS not encrypted",
                                              "resource": "aws_instance.app", "guideline": "https://x"}]}}
    r = guard.evaluate([CLEAN], HUMAN, checkov=checkov, infracost={"diffTotalMonthlyCost": "742.5"})
    assert "checkov:CKV_AWS_8" in rules(r, "warn")
    assert r.monthly_cost_delta == 742.5 and r.extras["infracost_monthly_delta_usd"] == 742.5
    assert "cost-increase" in rules(r, "warn")


def test_base_ref_is_validated():
    with pytest.raises(ValueError):
        guard.git_diff("main; rm -rf /")


# --- agent detection --------------------------------------------------------------------------------
def event(login="alice", labels=(), body=""):
    return {"pull_request": {"user": {"login": login}, "labels": [{"name": n} for n in labels], "body": body}}


@pytest.mark.parametrize("ev,commits,is_agent", [
    (event("Copilot"), [], True),
    (event("devin-ai-integration[bot]"), [], True),
    (event("alice", labels=["ai-generated"]), [], True),
    (event("alice", body="🤖 Generated with [Claude Code](https://claude.com/claude-code)"), [], True),
    (event("alice"), ["fix sg\n\nCo-Authored-By: Claude <noreply@anthropic.com>"], True),
    (event("dependabot[bot]"), [], False),
    (event("renovate[bot]"), [], False),
    (event("alice"), ["fix: typo\n\nCo-authored-by: Bob <bob@example.com>"], False),
])
def test_detect_agent(ev, commits, is_agent):
    assert guard.detect_agent(ev, commits).is_agent is is_agent


def test_detect_agent_overrides():
    assert guard.detect_agent(event("Copilot"), mode="no").is_agent is False
    assert guard.detect_agent(event("alice"), mode="yes").is_agent is True


# --- report and CLI ---------------------------------------------------------------------------------
def test_markdown_report():
    md = guard.render_markdown(guard.evaluate([RISKY], AGENT))
    assert md.startswith("<!-- infralens-agent-guard -->")
    assert "Blocked" in md and "Written by an AI agent" in md and "(stricter for agents)" in md
    assert "`aws_security_group.ssh`" in md and "+$593.49/month" in md


def test_cli_exit_codes_and_outputs(tmp_path, monkeypatch, capsys):
    out, summary = tmp_path / "out.txt", tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    ev = tmp_path / "event.json"
    ev.write_text(json.dumps(event("Copilot")))
    assert main(["guard", "--plan", str(FX / "risky.plan.json"), "--event", str(ev)]) == 1
    assert "verdict=block" in out.read_text() and "agent=true" in out.read_text()
    assert "Agent Guard" in summary.read_text()
    assert main(["guard", "--plan", str(FX / "clean.plan.json"), "--format", "json"]) == 0
    assert '"verdict": "pass"' in capsys.readouterr().out
    assert main(["guard", "--plan", str(FX / "risky.plan.json"), "--fail-on", "never"]) == 0
    ev.write_text(json.dumps(event("alice", labels=["agent-guard-approved"])))
    assert main(["guard", "--plan", str(FX / "risky.plan.json"), "--event", str(ev)]) == 0
    assert main(["guard", "--plan", str(FX / "risky.plan.json"), "--required-tags", "",
                 "--max-monthly-increase", "10000", "--fail-on", "warn", "--agent", "no"]) == 1
