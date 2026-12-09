"""Scale (v0.14): a simulated AWS Organization of 10 member accounts x 3 regions with a few hundred resources each.

Run with `pytest -m scale` (CI runs it as its own job); the normal run skips it. It enforces budgets for wall time,
AWS API calls and peak memory, and checks that API calls grow with accounts x regions, not with resources.
"""

import os
import time
import tracemalloc

import boto3
import pytest
from moto import mock_aws

from infralens.engine import Engine
from infralens.policy import Policy
from infralens.prove import CallRecorder
from infralens.providers.aws import AWSProvider
from infralens.store import Store

pytestmark = pytest.mark.scale

ACCOUNTS = 10
REGIONS = ["us-east-1", "us-west-2", "eu-west-1"]
MGMT = "123456789012"
# Three things cost API calls per resource by nature, so both orgs hold them constant and the comparison stays fair:
# S3 buckets (no bulk API), load balancers (target health is per target group) and log groups (the error-spike check
# reads at most `max_log_groups`, 25, per region; both orgs have more than that).
BUCKETS_PER_ACCOUNT = 4
LOG_GROUPS_PER_REGION = 30

# Budgets: measured on the dev machine (the test prints the numbers), then wall x3, calls x1.25, memory x2.
BUDGET_WALL_SECONDS = 70      # measured 22 s on the dev machine (CI variance)
BUDGET_CALLS = 1850           # measured 1,484
BUDGET_PEAK_MB = 90           # measured 43 MB (was 303 MB before member sessions shared one service-model loader)
BIG, SMALL = 30, 6      # instances per account-region in the big and the small organisation


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in list(os.environ):
        if k.startswith("INFRALENS_"):
            monkeypatch.delenv(k)
    monkeypatch.setenv("INFRALENS_AWS_ACCOUNTS", "organization")
    # moto ships ~1,500 default AMI snapshots per account and region; they would drown the resources planted here
    monkeypatch.setenv("MOTO_EC2_LOAD_DEFAULT_AMIS", "false")


def _seed_region(session, region: str, n: int, extras: bool, buckets: int, tag: str):
    """About 3n + 30 resources in one account-region: n running instances (half gp2 / half gp3 root disks, so n
    in-use volumes), n/2 unattached volumes (gp2 and gp3), n/3 Elastic IPs and snapshots, 30 log groups, plus
    optionally a NAT gateway and an ALB."""
    ec2 = session.client("ec2", region_name=region)
    img = "ami-12345678"
    for vtype, count in (("gp2", n - n // 2), ("gp3", n // 2)):
        ec2.run_instances(ImageId=img, MinCount=count, MaxCount=count, InstanceType="t3.micro",
                          BlockDeviceMappings=[{"DeviceName": "/dev/sda1",
                                                "Ebs": {"VolumeSize": 50, "VolumeType": vtype}}])
    vols = [ec2.create_volume(Size=20 + i, VolumeType="gp2" if i % 2 else "gp3",
                              AvailabilityZone=f"{region}a")["VolumeId"] for i in range(n // 2)]
    for _ in range(n // 3):
        ec2.allocate_address(Domain="vpc")
    for v in vols[: n // 3]:
        ec2.create_snapshot(VolumeId=v)
    logs = session.client("logs", region_name=region)
    for i in range(LOG_GROUPS_PER_REGION):
        logs.create_log_group(logGroupName=f"/{tag}/{region}/app-{i}")
    s3 = session.client("s3", region_name=region)
    for i in range(buckets):
        name = f"{tag}-{region}-{i}"
        s3.create_bucket(Bucket=name, **({} if region == "us-east-1" else {
            "CreateBucketConfiguration": {"LocationConstraint": region}}))
    if extras:
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        subnets = [ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.0.{i}.0/24",
                                     AvailabilityZone=f"{region}{az}")["Subnet"]["SubnetId"]
                   for i, az in ((1, "a"), (2, "b"))]
        alloc = ec2.allocate_address(Domain="vpc")["AllocationId"]
        ec2.create_nat_gateway(SubnetId=subnets[0], AllocationId=alloc)
        sg = ec2.create_security_group(GroupName="lb", Description="lb", VpcId=vpc)["GroupId"]
        session.client("elbv2", region_name=region).create_load_balancer(
            Name=f"alb-{tag}", Subnets=subnets, SecurityGroups=[sg], Type="application")


def build_org(per_region: int):
    """Create the Organization (management + 10 members) and plant resources; returns (mgmt session, member ids)."""
    mgmt = boto3.session.Session(region_name="us-east-1")
    orgs = mgmt.client("organizations")
    orgs.create_organization(FeatureSet="ALL")
    ids = []
    for i in range(ACCOUNTS):
        name = f"member-{i:02d}"
        created = orgs.create_account(AccountName=name, Email=f"{name}@example.com")
        ids.append(created["CreateAccountStatus"]["AccountId"])
    for idx, acct in enumerate(ids):
        c = mgmt.client("sts").assume_role(RoleArn=f"arn:aws:iam::{acct}:role/seed",
                                           RoleSessionName="seed")["Credentials"]
        sess = boto3.session.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                                     aws_session_token=c["SessionToken"], region_name="us-east-1")
        for r_idx, region in enumerate(REGIONS):
            _seed_region(sess, region, per_region, extras=(idx % 3 == 0 and r_idx == 0),
                         buckets=BUCKETS_PER_ACCOUNT if r_idx == 0 else 0, tag=f"acct{idx:02d}")
    return mgmt, ids


def scan_once(mgmt):
    """One full multi-account scan. Returns the result and the AWS calls it made (CallRecorder)."""
    rec = CallRecorder()
    rec.attach(mgmt)
    policy = Policy(providers=["aws"], regions=REGIONS)
    prov = AWSProvider(policy, session=mgmt, session_hook=rec.attach)
    engine = Engine(policy, store=Store(":memory:"), providers={"aws": prov})
    result = engine.scan()
    return result, rec


def measure(per_region: int, trace_memory: bool) -> dict:
    with mock_aws():
        mgmt, ids = build_org(per_region)
        resources = _count_resources(mgmt, ids)
        t0 = time.perf_counter()
        result, rec = scan_once(mgmt)
        wall = time.perf_counter() - t0
        calls = rec.calls(MGMT)
        peak = None
        if trace_memory:        # a second scan: tracemalloc slows everything down, so it never times the first
            tracemalloc.start()
            try:
                scan_once(mgmt)
                peak = tracemalloc.get_traced_memory()[1] / 1024 / 1024
            finally:
                tracemalloc.stop()
    total = sum(c["count"] for c in calls)
    pairs = len({(c["account"], c["region"]) for c in calls if c["region"]})
    return {"per_region": per_region, "resources": resources, "findings": len(result.findings),
            "errors": result.errors, "wall_s": wall, "calls": total, "peak_mb": peak, "account_regions": pairs,
            "calls_per_account_region": total / pairs, "by_op": _by_op(calls)}


def _by_op(calls):
    out: dict[str, int] = {}
    for c in calls:
        k = f"{c['service']}:{c['operation']}"
        out[k] = out.get(k, 0) + c["count"]
    return out


def _count_resources(mgmt, ids) -> int:
    n = 0
    for acct in ids:
        c = mgmt.client("sts").assume_role(RoleArn=f"arn:aws:iam::{acct}:role/seed",
                                           RoleSessionName="count")["Credentials"]
        s = boto3.session.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                                  aws_session_token=c["SessionToken"], region_name="us-east-1")
        for region in REGIONS:
            ec2 = s.client("ec2", region_name=region)
            n += sum(len(r["Instances"]) for r in ec2.describe_instances()["Reservations"])
            n += len(ec2.describe_volumes()["Volumes"]) + len(ec2.describe_addresses()["Addresses"])
            n += len(ec2.describe_snapshots(OwnerIds=["self"])["Snapshots"])
            n += len(s.client("logs", region_name=region).describe_log_groups()["logGroups"])
        n += len(s.client("s3").list_buckets()["Buckets"])
    return n


def test_scan_scales_within_budgets():
    big = measure(per_region=BIG, trace_memory=True)
    small = measure(per_region=SMALL, trace_memory=False)
    for m in (big, small):
        assert m["errors"] == [], m["errors"]
        assert m["account_regions"] >= ACCOUNTS * len(REGIONS), "every member account and region must be scanned"
    print(f"\nSCALE {ACCOUNTS} accounts x {len(REGIONS)} regions, {big['resources']} resources, "
          f"{big['findings']} findings: wall {big['wall_s']:.1f}s, {big['calls']} AWS calls "
          f"({big['calls_per_account_region']:.1f} per account-region), peak memory {big['peak_mb']:.0f} MB | "
          f"small org: {small['resources']} resources, {small['calls']} calls, {small['wall_s']:.1f}s")
    top = sorted(big["by_op"].items(), key=lambda kv: -kv[1])[:6]
    print("SCALE busiest calls:", ", ".join(f"{k} x{v}" for k, v in top))

    # Budgets (set from the measured numbers above: wall x3, calls x1.25, memory x2).
    assert big["wall_s"] <= BUDGET_WALL_SECONDS, f"scan took {big['wall_s']:.1f}s"
    assert big["calls"] <= BUDGET_CALLS, f"{big['calls']} AWS calls"
    assert big["peak_mb"] <= BUDGET_PEAK_MB, f"peak memory {big['peak_mb']:.0f} MB"

    # Calls grow with accounts x regions, not with resources: the big org has several times the resources and
    # the same accounts and regions, so calls per account-region must stay (nearly) the same.
    assert big["resources"] >= 2 * small["resources"], (big["resources"], small["resources"])
    assert big["findings"] > 2 * small["findings"]
    assert big["calls"] <= small["calls"] * 1.1, (
        f"API calls grew with resource count: {small['calls']} calls for {small['resources']} resources, "
        f"{big['calls']} for {big['resources']}. Busiest: {top}")
