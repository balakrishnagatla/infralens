"""`infralens prove` (v0.13): the proof file for a security reviewer, generated against a simulated account."""

import json
import re
from pathlib import Path

import pytest
from test_aws import R, aws, seed  # noqa: F401  (`aws` is the moto fixture from test_aws)
from test_aws_multi import member_session, org, plant  # noqa: F401  (`org` is the moto Organization fixture)

from infralens import prove
from infralens.cli import main
from infralens.policy import AgentRule, Policy
from infralens.providers.aws import AWSProvider
from infralens.safety import write_audit

EVIL = "<script>alert('x')</script>&\"'"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in list(__import__("os").environ):
        if k.startswith("INFRALENS_"):
            if k in ("INFRALENS_DB", "INFRALENS_AUDIT_LOG"):
                continue
            monkeypatch.delenv(k)


def policy(**kw):
    p = Policy(providers=["aws"], regions=[R], **kw)
    p.savings.snapshot_max_age_days = 0
    return p


def make_proof(aws_session, pol=None, **kw):
    return prove.build_proof(pol or policy(), session=aws_session, **kw)


def test_pass_proof_has_every_section(aws):  # noqa: F811
    seed(aws)
    write_audit({"actor": "claude-desktop", "tool": "scan"})
    pr = make_proof(aws)
    assert pr["verdict"] == "PASS" and pr["reasons"] == []
    for key in ("schema_version", "generated_at", "infralens_version", "python_version", "identities", "scan",
                "cloudtrail", "audit_log", "agent_policies", "verdict"):
        assert key in pr, key
    scan = pr["scan"]
    assert scan["all_reads"] is True and scan["non_read_calls"] == []
    ops = {f"{c['service']}:{c['operation']}" for c in scan["api_calls"]}
    assert {"ec2:DescribeVolumes", "sts:GetCallerIdentity", "cloudwatch:GetMetricStatistics"} <= ops, sorted(ops)
    first = scan["api_calls"][0]
    assert set(first) == {"account", "service", "operation", "region", "count", "read"}
    assert scan["totals"]["calls"] == sum(c["count"] for c in scan["api_calls"]) > 20
    assert scan["accounts"] == ["123456789012"] and scan["regions"] == [R]
    assert all(c["account"] == "123456789012" for c in scan["api_calls"])
    assert pr["audit_log"]["records"] == 1 and pr["audit_log"]["chain_ok"] is True
    ident = pr["identities"]
    assert ident["accounts"][0]["caller_arn"].startswith("arn:aws:") and ident["fixes_enabled"] is False
    assert ident["remediation_role_name"] is None and ident["external_id"] == "unset"
    assert pr["cloudtrail"]["window_hours"] == 24.0


def test_remediation_role_and_fixes_flag(aws, monkeypatch):  # noqa: F811
    monkeypatch.setenv("INFRALENS_FIXES", "1")
    monkeypatch.setenv("INFRALENS_FIX_ROLE_ARN", "arn:aws:iam::123456789012:role/ops/infralens-remediation")
    monkeypatch.setenv("INFRALENS_FIX_EXTERNAL_ID", "super-secret-ext")
    ident = make_proof(aws, scan=False, cloudtrail=False)["identities"]
    assert ident["remediation_role_name"] == "infralens-remediation" and ident["fixes_enabled"] is True


def test_write_then_html_manifest_and_verify(aws, tmp_path):  # noqa: F811
    seed(aws)
    pr = make_proof(aws)
    out = tmp_path / "proof"
    files = prove.write_proof(pr, out)
    assert {f.name for f in files} == {"proof.json", "proof.html", "MANIFEST.sha256"}
    html = (out / "proof.html").read_text()
    assert "PASS" in html and "ec2" in html and "DescribeVolumes" in html
    assert "<script" not in html.lower() and not re.search(r"(src|href)\s*=\s*[\"']?(https?:)?//", html)
    assert "http://" not in html and "https://" not in html
    manifest = (out / "MANIFEST.sha256").read_text().splitlines()
    assert [ln.split("  ")[1] for ln in manifest] == ["proof.json", "proof.html"]
    assert prove.verify_dir(out) == []
    assert main(["prove", "--verify", str(out)]) == 0


def test_html_escapes_malicious_values(aws, tmp_path):  # noqa: F811
    pol = policy(agents=[AgentRule(match=EVIL, deny_tools=[EVIL], deny_accounts=[EVIL])])
    pr = make_proof(aws, pol, scan=False, cloudtrail=False)
    prove.write_proof(pr, tmp_path)
    html = (tmp_path / "proof.html").read_text()
    assert "<script>alert" not in html
    assert "&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;" in html


def test_tampering_is_detected(aws, tmp_path):  # noqa: F811
    pr = make_proof(aws)
    for target, change in (("proof.json", lambda t: t.replace('"PASS"', '"FAIL"')),
                           ("proof.html", lambda t: t.replace("PASS", "PASS ")),
                           ("MANIFEST.sha256", lambda t: t.replace("a", "b", 1) if "a" in t else t + "x")):
        out = tmp_path / target.replace(".", "_")
        prove.write_proof(pr, out)
        assert prove.verify_dir(out) == []
        f = out / target
        f.write_text(change(f.read_text()))
        assert prove.verify_dir(out), f"{target} change not detected"
    for target in ("proof.json", "proof.html", "MANIFEST.sha256"):  # deleted file
        out = tmp_path / f"del-{target}"
        prove.write_proof(pr, out)
        (out / target).unlink()
        assert any("missing" in p for p in prove.verify_dir(out)), target
        assert main(["prove", "--verify", str(out)]) == 1


def test_rewritten_json_with_matching_manifest_but_false_verdict_is_caught(aws, tmp_path):  # noqa: F811
    """Someone changes a write to look like a read and fixes the manifest: the data no longer supports it."""
    pr = make_proof(aws)
    pr["scan"]["api_calls"].append({"account": "1", "service": "ec2", "operation": "DeleteVolume",
                                    "region": R, "count": 1, "read": True})
    prove.write_proof(pr, tmp_path)   # manifest matches, verdict still says PASS
    problems = prove.verify_dir(tmp_path)
    assert any("PASS" in p and "FAIL" in p for p in problems), problems
    assert any("classified wrongly" in p or "all_reads" in p for p in problems)


def test_a_write_in_the_scan_path_fails_the_proof(aws, monkeypatch, tmp_path):  # noqa: F811
    seed(aws)

    def bad_check(self, region):
        self._client("ec2", region).create_volume(Size=1, AvailabilityZone=f"{region}a")
        return []

    monkeypatch.setattr(AWSProvider, "_unassociated_ips", bad_check)
    pr = make_proof(aws)
    assert pr["verdict"] == "FAIL" and pr["scan"]["all_reads"] is False
    assert [(c["service"], c["operation"]) for c in pr["scan"]["non_read_calls"]] == [("ec2", "CreateVolume")]
    assert "ec2:CreateVolume" in pr["reasons"][0]
    prove.write_proof(pr, tmp_path)
    assert "FAIL" in (tmp_path / "proof.html").read_text() and prove.verify_dir(tmp_path) == []


def test_cli_exit_codes_and_json(aws, monkeypatch, tmp_path, capsys):  # noqa: F811
    seed(aws)
    real = prove.build_proof
    monkeypatch.setattr(prove, "build_proof", lambda pol, **kw: real(pol, session=aws, **kw))
    pol = tmp_path / "p.yaml"
    pol.write_text("providers: [aws]\nregions: [us-east-1]\n")
    out = tmp_path / "o"
    assert main(["--policy", str(pol), "prove", "--out", str(out), "--json", "--no-cloudtrail"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["verdict"] == "PASS" and json.loads((out / "proof.json").read_text()) == printed
    assert main(["prove", "--verify", str(tmp_path / "nope")]) == 2
    assert main(["prove", "--hours", "0"]) == 2
    (out / "proof.json").write_text("{}")
    assert main(["prove", "--verify", str(out)]) == 1


def test_audit_log_edit_and_delete_are_detected(aws, tmp_path):  # noqa: F811
    log = Path(__import__("os").environ["INFRALENS_AUDIT_LOG"])
    for i in range(4):
        write_audit({"actor": "a", "tool": f"t{i}"})
    assert make_proof(aws, scan=False, cloudtrail=False)["audit_log"]["chain_ok"] is True
    original = log.read_text()
    lines = original.splitlines()
    log.write_text("\n".join([lines[0], lines[1].replace('"t1"', '"tX"'), *lines[2:]]) + "\n")      # edit
    pr = make_proof(aws, scan=False, cloudtrail=False)
    assert pr["audit_log"]["chain_ok"] is False and pr["audit_log"]["first_bad_record"] == 2
    assert pr["verdict"] == "FAIL" and "audit log" in pr["reasons"][0]
    log.write_text("\n".join([lines[0], *lines[2:]]) + "\n")                                          # delete
    pr = make_proof(aws, scan=False, cloudtrail=False)
    assert pr["audit_log"]["chain_ok"] is False and pr["verdict"] == "FAIL"
    log.write_text(original)
    assert make_proof(aws, scan=False, cloudtrail=False)["verdict"] == "PASS"


def test_cloudtrail_unavailable_is_recorded_not_fatal(aws, monkeypatch):  # noqa: F811
    def boom(*_a, **_k):
        raise RuntimeError("AccessDenied: cloudtrail:LookupEvents")

    monkeypatch.setattr(prove, "cloudtrail_writes", boom)
    pr = make_proof(aws, scan=False)
    ct = pr["cloudtrail"]
    assert ct["checked"] is False and "AccessDenied" in ct["error"] and ct["write_events_found"] == 0
    assert pr["verdict"] == "PASS" and any("CloudTrail" in w for w in pr["warnings"])


def test_cloudtrail_write_events_fail_the_proof(aws, monkeypatch):  # noqa: F811
    ev = {"region": R, "time": "2026-12-07", "event": "ec2.amazonaws.com:StopInstances",
          "principal": "arn:aws:iam::1:role/infralens-readonly", "resources": ["i-1"]}
    monkeypatch.setattr(prove, "cloudtrail_writes", lambda *a, **k: ([ev], []))
    pr = make_proof(aws, scan=False)
    assert pr["verdict"] == "FAIL" and pr["cloudtrail"]["write_events_found"] == 1
    assert pr["cloudtrail"]["details"][0]["account"] == "123456789012"


def test_no_scan_and_no_cloudtrail(aws):  # noqa: F811
    pr = make_proof(aws, scan=False, cloudtrail=False)
    assert pr["scan"]["api_calls"] == [] and pr["cloudtrail"]["checked"] is False
    assert pr["verdict"] == "PASS" and len(pr["warnings"]) == 2


def test_multi_account_calls_are_recorded_per_account(org, monkeypatch):  # noqa: F811
    mgmt, ids = org
    two = list(ids.values())[:2]
    monkeypatch.setenv("INFRALENS_AWS_ACCOUNTS", ",".join(two))
    monkeypatch.setenv("INFRALENS_AWS_EXTERNAL_ID", "ext-id-123")
    for acct in two:
        plant(member_session(mgmt, acct))
    pr = prove.build_proof(Policy(providers=["aws"], regions=["us-east-1"]), session=mgmt, cloudtrail=False)
    assert pr["verdict"] == "PASS"
    by_acct = {}
    for c in pr["scan"]["api_calls"]:
        by_acct.setdefault(c["account"], set()).add(f"{c['service']}:{c['operation']}")
    for acct in two:
        assert "ec2:DescribeVolumes" in by_acct[acct], by_acct.keys()
    assert "sts:AssumeRole" in by_acct["123456789012"]            # made with the caller's own credentials
    assert set(pr["scan"]["accounts"]) >= set(two)
    assert pr["identities"]["read_only_role_name"] == "infralens-readonly"
    assert pr["identities"]["external_id"] == "set" and "ext-id-123" not in json.dumps(pr)
    assert {a["access"] for a in pr["identities"]["accounts"]} >= {"assumed role"}


def test_no_secrets_in_output(aws, monkeypatch, tmp_path):  # noqa: F811
    secrets = ["AKIAABCDEFGHIJKLMNOP", "ghp_" + "a" * 30, "hunter2-slack-secret", "ext-secret-9", "sess-token-zzz"]
    monkeypatch.setenv("INFRALENS_FIX_EXTERNAL_ID", secrets[3])
    monkeypatch.setenv("INFRALENS_AWS_EXTERNAL_ID", secrets[3])
    monkeypatch.setenv("INFRALENS_SLACK_WEBHOOK", secrets[2])
    monkeypatch.setenv("INFRALENS_API_TOKEN", secrets[1])
    monkeypatch.setenv("AWS_SESSION_TOKEN", secrets[4])
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", secrets[0])
    seed(aws)
    pr = make_proof(aws)
    prove.write_proof(pr, tmp_path)
    blob = "".join((tmp_path / n).read_text() for n in ("proof.json", "proof.html"))
    for s in secrets:
        assert s not in blob, s
