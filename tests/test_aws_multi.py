"""Multi-account AWS (v0.11): an AWS Organization simulated with moto, one account whose role is denied."""

import threading
import time
from datetime import datetime, timedelta, timezone

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from infralens.engine import Engine
from infralens.models import Category, Finding
from infralens.policy import Policy, load_policy
from infralens.providers import aws_accounts
from infralens.providers.aws import AWSProvider
from infralens.readonly_proof import record_calls, writes_in
from infralens.store import Store

REGIONS = ["us-east-1", "us-west-2"]
MGMT = "123456789012"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in list(__import__("os").environ):
        if k.startswith("INFRALENS_"):
            monkeypatch.delenv(k)


@pytest.fixture
def org():
    """An Organization: the management account plus 10 members named member-00..member-09."""
    with mock_aws():
        mgmt = boto3.session.Session(region_name="us-east-1")
        client = mgmt.client("organizations")
        client.create_organization(FeatureSet="ALL")
        ids = {}
        for i in range(10):
            name = f"member-{i:02d}"
            resp = client.create_account(AccountName=name, Email=f"{name}@example.com")
            ids[name] = resp["CreateAccountStatus"]["AccountId"]
        yield mgmt, ids


def member_session(mgmt, account_id):
    """Credentials inside a member account, used only to plant resources there."""
    c = mgmt.client("sts").assume_role(RoleArn=f"arn:aws:iam::{account_id}:role/seed", RoleSessionName="seed-it")
    c = c["Credentials"]
    return boto3.session.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                                 aws_session_token=c["SessionToken"], region_name="us-east-1")


def plant(session, volumes=1, ips=1, region="us-east-1"):
    """Unattached volumes and unused Elastic IPs; returns their ids."""
    ec2 = session.client("ec2", region_name=region)
    vols = [ec2.create_volume(Size=100, AvailabilityZone=f"{region}a")["VolumeId"] for _ in range(volumes)]
    eips = [ec2.allocate_address(Domain="vpc")["AllocationId"] for _ in range(ips)]
    return vols, eips


def make_engine(mgmt, policy=None, **kw):
    policy = policy or Policy(providers=["aws"], regions=REGIONS)
    prov = AWSProvider(policy, session=mgmt, **kw)
    return Engine(policy, store=Store(":memory:"), providers={"aws": prov}), prov


def deny_assume(mgmt, account_id, seen=None):
    """Make sts:AssumeRole into `account_id` fail with AccessDenied; record every AssumeRole request."""
    def handler(params, **_kw):
        if seen is not None:
            seen.append(dict(params))
        if account_id and account_id in params.get("RoleArn", ""):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "not authorized to assume role"}},
                              "AssumeRole")

    mgmt._session.register("provide-client-params.sts.AssumeRole", handler)


def test_ten_member_accounts_one_denied(org, monkeypatch):
    mgmt, ids = org
    monkeypatch.setenv("INFRALENS_AWS_ACCOUNTS", "organization")
    planted = {}                                                    # account id -> (volume ids, eip ids)
    planted[MGMT] = plant(mgmt, volumes=1, ips=1)
    for name, acct in ids.items():
        s = member_session(mgmt, acct)
        planted[acct] = plant(s, volumes=2 if name == "member-03" else 1, ips=1)
        if name in ("member-01", "member-02"):                      # a second region in two accounts
            planted[acct] = tuple(a + b for a, b in zip(planted[acct], plant(s, 1, 1, "us-west-2"), strict=True))
    denied = ids["member-07"]
    deny_assume(mgmt, denied)
    e, _ = make_engine(mgmt)

    r = e.scan(categories=("savings",))

    assert len(r.errors) == 1, r.errors
    assert r.errors[0].startswith(f"{denied} (member-07): AccessDenied"), r.errors
    seen = {f.account for f in r.savings}
    assert seen == {MGMT, *ids.values()} - {denied}                 # management + 9 members
    assert len(seen) == 10
    for f in r.savings:
        assert f.account_name == ("master" if f.account == MGMT else next(n for n, a in ids.items() if a == f.account))
    got = {(f.account, f.resource_id) for f in r.savings}
    for acct, (vols, eips) in planted.items():
        for rid in (vols + eips):
            assert ((acct, rid) in got) == (acct != denied), (acct, rid)
    assert len({f.id for f in r.savings}) == len(r.savings), "finding ids must be unique across accounts"
    regions = {f.region for f in r.savings if f.account in (ids["member-01"], ids["member-02"])}
    assert regions == set(REGIONS)


def test_denied_account_findings_are_not_marked_resolved(org, monkeypatch):
    mgmt, ids = org
    monkeypatch.setenv("INFRALENS_AWS_ACCOUNTS", "organization")
    victim, healthy = ids["member-00"], ids["member-01"]
    plant(member_session(mgmt, victim))
    plant(member_session(mgmt, healthy))
    e, prov = make_engine(mgmt, Policy(providers=["aws"], regions=["us-east-1"]))
    first = e.scan()
    stored = {f["id"]: f for f in e.store.list()}
    assert {f["account"] for f in stored.values()} >= {victim, healthy}

    deny_assume(mgmt, victim)
    prov._children.clear()                                          # drop the cached session
    second = e.scan()
    assert second.errors and second.errors[0].startswith(victim)
    assert not second.resolved_ids, "an unreadable account is not the same as a clean account"
    victim_ids = [i for i, f in stored.items() if f["account"] == victim]
    assert victim_ids and all(e.store.status_of(i) != "resolved" for i in victim_ids)
    assert first.errors == []


def test_same_resource_id_in_two_accounts_does_not_collide():
    common = dict(cloud="aws", region="us-east-1", category=Category.SAVINGS, check="unattached_volume",
                  resource_type="ebs_volume", resource_id="vol-0123456789abcdef0", title="t")
    a = Finding(account="111111111111", account_name="a", **common)
    b = Finding(account="222222222222", account_name="b", **common)
    assert a.id != b.id
    store = Store(":memory:")
    new, _ = store.reconcile([a, b], ["aws"])
    assert sorted(new) == sorted([a.id, b.id]) and len(store.list()) == 2
    # single-account ids are unchanged by this feature: the account was already part of the id
    assert Finding(account="123456789012", **common).id == Finding(account="123456789012", **common).id


def test_single_account_mode_is_unchanged(org):
    mgmt, ids = org
    plant(member_session(mgmt, ids["member-00"]))
    vols, _ = plant(mgmt)
    e, prov = make_engine(mgmt)
    assert prov.multi is None
    r = e.scan(categories=("savings",))
    assert {f.account for f in r.savings} == {MGMT} and {f.account_name for f in r.savings} == {None}
    assert vols[0] in {f.resource_id for f in r.savings} and r.errors == []


def test_explicit_account_list_role_name_and_external_id(org, monkeypatch):
    mgmt, ids = org
    a, b = ids["member-04"], ids["member-05"]
    other = ids["member-06"]
    for acct in (a, b, other):
        plant(member_session(mgmt, acct))
    plant(mgmt)
    monkeypatch.setenv("INFRALENS_AWS_ACCOUNTS", f"{a}, {b}")
    monkeypatch.setenv("INFRALENS_AWS_ROLE_NAME", "security/infralens-scanner")
    monkeypatch.setenv("INFRALENS_AWS_EXTERNAL_ID", "ext-id-0123456789")
    seen: list[dict] = []
    deny_assume(mgmt, None, seen)
    e, _ = make_engine(mgmt)
    r = e.scan(categories=("savings",))
    assert {f.account for f in r.savings} == {MGMT, a, b}           # the third member is not listed
    assert {f.account_name for f in r.savings if f.account == a} == {"member-04"}   # names from Organizations
    assert {p["RoleArn"] for p in seen} == {f"arn:aws:iam::{a}:role/security/infralens-scanner",
                                            f"arn:aws:iam::{b}:role/security/infralens-scanner"}
    assert all(p["ExternalId"] == "ext-id-0123456789" and p["RoleSessionName"] == "infralens-scan"
               and p["DurationSeconds"] == 3600 for p in seen)


def test_include_current_controls_the_calling_account(org, monkeypatch):
    mgmt, ids = org
    a, b = ids["member-00"], ids["member-01"]
    plant(mgmt)
    plant(member_session(mgmt, a))
    plant(member_session(mgmt, b))
    one_region = Policy(providers=["aws"], regions=["us-east-1"])
    seen: list[dict] = []
    deny_assume(mgmt, None, seen)

    monkeypatch.setenv("INFRALENS_AWS_ACCOUNTS", f"{a},{b}")        # default: the caller is scanned too
    r = make_engine(mgmt, one_region)[0].scan(categories=("savings",))
    assert {f.account for f in r.savings} == {MGMT, a, b}
    assert not any(MGMT in p["RoleArn"] for p in seen), "the caller is scanned with its own credentials"

    monkeypatch.setenv("INFRALENS_AWS_INCLUDE_CURRENT", "false")
    r = make_engine(mgmt, one_region)[0].scan(categories=("savings",))
    assert {f.account for f in r.savings} == {a, b}

    # organization mode with include_current=false: the management account is a normal target, role assumed
    seen.clear()
    monkeypatch.setenv("INFRALENS_AWS_ACCOUNTS", "organization")
    make_engine(mgmt, one_region)[0].scan(categories=("savings",))
    assert any(MGMT in p["RoleArn"] for p in seen) and len(seen) == 11


def test_max_parallel_is_honoured(org, monkeypatch):
    mgmt, ids = org
    monkeypatch.setenv("INFRALENS_AWS_ACCOUNTS", "organization")
    monkeypatch.setenv("INFRALENS_AWS_MAX_PARALLEL", "3")
    lock, state = threading.Lock(), {"now": 0, "peak": 0, "calls": 0}
    original = AWSProvider._unattached_volumes

    def slow(self, region):
        with lock:
            state["now"] += 1
            state["calls"] += 1
            state["peak"] = max(state["peak"], state["now"])
        time.sleep(0.05)
        try:
            return original(self, region)
        finally:
            with lock:
                state["now"] -= 1

    monkeypatch.setattr(AWSProvider, "_unattached_volumes", slow)
    r = make_engine(mgmt, Policy(providers=["aws"], regions=["us-east-1"]))[0].scan(categories=("savings",))
    assert not r.errors
    assert state["calls"] == 11 and 2 <= state["peak"] <= 3, state


def test_policy_file_equivalents(tmp_path):
    p = tmp_path / "infralens.yaml"
    p.write_text("provider_options:\n  aws:\n    accounts: ['111111111111', '222222222222']\n"
                 "    role_name: my-role\n    max_parallel: 2\n    include_current: false\n")
    cfg = aws_accounts.load_config(load_policy(p).provider_options["aws"], env={})
    assert cfg.account_ids == ["111111111111", "222222222222"] and cfg.role_name == "my-role"
    assert cfg.max_parallel == 2 and cfg.include_current is False and cfg.organization is False
    env = {"INFRALENS_AWS_ACCOUNTS": "organization", "INFRALENS_AWS_ROLE_NAME": "from-env"}
    cfg = aws_accounts.load_config(load_policy(p).provider_options["aws"], env=env)
    assert cfg.organization and cfg.role_name == "from-env", "environment wins over the policy file"


def test_config_defaults_and_errors():
    assert aws_accounts.load_config({}, env={}) is None
    cfg = aws_accounts.load_config({}, env={"INFRALENS_AWS_ACCOUNTS": "organization"})
    assert (cfg.role_name, cfg.max_parallel, cfg.include_current, cfg.external_id) == (
        "infralens-readonly", 4, True, None)
    with pytest.raises(ValueError, match="12-digit"):
        aws_accounts.load_config({}, env={"INFRALENS_AWS_ACCOUNTS": "1234"})
    with pytest.raises(ValueError, match="MAX_PARALLEL"):
        aws_accounts.load_config({}, env={"INFRALENS_AWS_ACCOUNTS": "organization",
                                          "INFRALENS_AWS_MAX_PARALLEL": "many"})


def test_bad_account_setting_is_a_scan_error_not_a_crash(monkeypatch):
    monkeypatch.setenv("INFRALENS_AWS_ACCOUNTS", "not-an-id")
    engine = Engine(Policy(providers=["aws"], regions=REGIONS), store=Store(":memory:"))
    r = engine.scan(categories=("savings",))
    assert r.errors and r.errors[0].startswith("aws: ") and "12-digit" in r.errors[0]


def test_every_call_in_a_multi_account_scan_is_allowed(org, monkeypatch):
    """The read-only gate: AssumeRole, GetCallerIdentity and organizations:List* are allowed; nothing else but reads."""
    mgmt, ids = org
    three = list(ids.values())[:3]
    monkeypatch.setenv("INFRALENS_AWS_ACCOUNTS", ",".join(three))
    for acct in three:
        plant(member_session(mgmt, acct))
    calls = record_calls(mgmt)                       # the management session: STS and Organizations
    per_account: list[list] = []
    e, prov = make_engine(mgmt, Policy(providers=["aws"], regions=["us-east-1"]),
                          session_hook=lambda s: per_account.append(record_calls(s)))
    e.scan()
    prov.recent_changes(datetime.now(timezone.utc) - timedelta(hours=1))
    prov.search_logs("anything", minutes=30)
    e.exit_report()
    everything = list(calls) + [c for lst in per_account for c in lst]
    ops = {f"{svc}:{op}" for svc, op in everything}
    assert {"sts:AssumeRole", "organizations:ListAccounts", "ec2:DescribeVolumes"} <= ops, sorted(ops)
    assert per_account, "assumed-role sessions must be recorded too"
    assert writes_in(everything) == [], writes_in(everything)
    # ...and a write through an assumed session is still caught
    sess = member_session(mgmt, ids["member-09"])
    rec = record_calls(sess)
    sess.client("ec2", region_name="us-east-1").create_volume(Size=1, AvailabilityZone="us-east-1a")
    assert writes_in(rec) == ["ec2:CreateVolume"]


def test_throttling_is_retried_by_every_client(org):
    """Every client retries throttling (adaptive mode, 10 retries): two throttled responses, then success."""
    mgmt, _ = org
    _, prov = make_engine(mgmt)
    assert prov._client("sts", "us-east-1").meta.config.retries["mode"] == "adaptive"
    ec2 = prov._client("ec2", "us-east-1")
    assert ec2.meta.config.retries == {"mode": "adaptive", "total_max_attempts": 11}   # max_attempts=10 retries
    from botocore.awsrequest import AWSResponse

    class Raw:
        def __init__(self, body):
            self.body = body

        def stream(self, *a, **k):
            yield self.body

    throttled = {"n": 0}
    xml = (b"<Response><Errors><Error><Code>RequestLimitExceeded</Code><Message>slow down</Message></Error>"
           b"</Errors><RequestID>r-1</RequestID></Response>")

    def before_send(request, **_kw):
        if throttled["n"] < 2:
            throttled["n"] += 1
            return AWSResponse(request.url, 503, {}, Raw(xml))
        return None

    ec2.meta.events.register("before-send.ec2.DescribeVolumes", before_send)
    out = ec2.describe_volumes()
    assert throttled["n"] == 2 and out["ResponseMetadata"]["RetryAttempts"] == 2


def test_account_sessions_are_reused_between_calls(org, monkeypatch):
    mgmt, ids = org
    monkeypatch.setenv("INFRALENS_AWS_ACCOUNTS", ",".join(list(ids.values())[:2]))
    seen: list[dict] = []
    deny_assume(mgmt, None, seen)
    e, _ = make_engine(mgmt)
    e.scan()                                                         # savings + incidents + ownership
    assert len(seen) == 2, "one AssumeRole per account per scan, not one per check"
