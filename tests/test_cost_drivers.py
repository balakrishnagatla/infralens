"""v0.12 top AWS cost drivers: each check with seeded resources (moto), the gp2 to gp3 approved fix, read-only gate."""

import os
from datetime import datetime, timedelta, timezone

import boto3
import pytest
from moto import mock_aws

from infralens.engine import Engine
from infralens.fixes import FixError, Fixes, aws_executor
from infralens.policy import Policy
from infralens.providers import pricing
from infralens.providers.aws import AWSProvider
from infralens.readonly_proof import is_read_operation, record_calls, writes_in
from infralens.store import Store

R = "us-east-1"
GIB = 1024**3


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in list(os.environ):
        if k.startswith("INFRALENS_") and k not in ("INFRALENS_DB", "INFRALENS_AUDIT_LOG"):
            monkeypatch.delenv(k)


@pytest.fixture
def aws():
    with mock_aws():
        yield boto3.session.Session(region_name=R)


def provider(session, now=None, days=7):
    policy = Policy(providers=["aws"], regions=[R])
    policy.savings.idle_lookback_days = days
    policy.savings.min_monthly_cost_usd = 0.0     # moto resources are tiny; the threshold is tested elsewhere
    return AWSProvider(policy, session=session, now=now)



def in_use_gp2(ec2, size):
    """A gp2 volume attached to an instance (available volumes are the unattached_volume check)."""
    inst = ec2.run_instances(ImageId=ec2.describe_images()["Images"][0]["ImageId"], MinCount=1, MaxCount=1,
                             Placement={"AvailabilityZone": f"{R}a"})["Instances"][0]["InstanceId"]
    vol = ec2.create_volume(Size=size, AvailabilityZone=f"{R}a", VolumeType="gp2")["VolumeId"]
    ec2.attach_volume(VolumeId=vol, InstanceId=inst, Device="/dev/sdf")
    return vol


def findings(session, check, **kw):
    return [f for f in provider(session, **kw).find_cost_savings() if f.check == check]


def put_metric(session, namespace, name, dims, value, days=3):
    cw = session.client("cloudwatch", region_name=R)
    now = datetime.now(timezone.utc)
    for d in range(days):
        cw.put_metric_data(Namespace=namespace, MetricData=[{
            "MetricName": name, "Dimensions": [{"Name": k, "Value": v} for k, v in dims.items()],
            "Timestamp": now - timedelta(days=d, hours=1), "Value": value}])


def network(session):
    ec2 = session.client("ec2", region_name=R)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnets = [ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.0.{i}.0/24",
                                 AvailabilityZone=f"{R}{az}")["Subnet"]["SubnetId"] for i, az in ((1, "a"), (2, "b"))]
    return ec2, vpc, subnets


# --- idle NAT gateways ----------
def nat(session, ec2, subnet):
    alloc = ec2.allocate_address(Domain="vpc")["AllocationId"]
    return ec2.create_nat_gateway(SubnetId=subnet, AllocationId=alloc)["NatGateway"]["NatGatewayId"]


def test_idle_nat_gateway_found_and_busy_one_is_not(aws):
    ec2, _, subnets = network(aws)
    idle, busy = nat(aws, ec2, subnets[0]), nat(aws, ec2, subnets[1])
    for metric in ("BytesOutToDestination", "BytesInFromSource"):
        put_metric(aws, "AWS/NATGateway", metric, {"NatGatewayId": idle}, 0)
        put_metric(aws, "AWS/NATGateway", metric, {"NatGatewayId": busy}, 5e9)
    got = findings(aws, "idle_nat_gateway")
    assert [f.resource_id for f in got] == [idle]
    f = got[0]
    assert f.resource_type == "nat_gateway" and f.est_monthly_cost_usd == round(0.045 * 730, 2)
    assert f.evidence["lookback_days"] == 7 and "waste" not in f.title.lower()
    assert f.id == findings(aws, "idle_nat_gateway")[0].id              # and stable across scans


def test_new_nat_gateway_without_metrics_is_not_called_idle_but_an_old_one_is(aws):
    ec2, _, subnets = network(aws)
    nat(aws, ec2, subnets[0])
    assert findings(aws, "idle_nat_gateway") == []                       # created just now: no data yet
    later = datetime.now(timezone.utc) + timedelta(days=10)
    assert len(findings(aws, "idle_nat_gateway", now=later)) == 1        # 10 days old, still no bytes


# --- idle load balancers ----------
def lb_with_target(session, ec2, vpc, subnets, name, kind="application", healthy=True):
    elb = session.client("elbv2", region_name=R)
    kw = {"SecurityGroups": [ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]]} \
        if kind == "application" else {}
    lb = elb.create_load_balancer(Name=name, Subnets=subnets, Type=kind, **kw)["LoadBalancers"][0]
    tg = elb.create_target_group(Name=f"{name}-tg", Protocol="HTTP" if kind == "application" else "TCP", Port=80,
                                 VpcId=vpc)["TargetGroups"][0]
    if healthy:
        img = ec2.describe_images()["Images"][0]["ImageId"]
        inst = ec2.run_instances(ImageId=img, MinCount=1, MaxCount=1, SubnetId=subnets[0])["Instances"][0]["InstanceId"]
        elb.register_targets(TargetGroupArn=tg["TargetGroupArn"], Targets=[{"Id": inst}])
    elb.create_listener(LoadBalancerArn=lb["LoadBalancerArn"], Protocol="HTTP" if kind == "application" else "TCP",
                        Port=80, DefaultActions=[{"Type": "forward", "TargetGroupArn": tg["TargetGroupArn"]}])
    return lb["LoadBalancerArn"].split("loadbalancer/")[1]


def test_idle_alb_no_requests_and_busy_alb_with_healthy_targets_is_fine(aws):
    ec2, vpc, subnets = network(aws)
    quiet = lb_with_target(aws, ec2, vpc, subnets, "quiet")
    busy = lb_with_target(aws, ec2, vpc, subnets, "busy")
    put_metric(aws, "AWS/ApplicationELB", "RequestCount", {"LoadBalancer": quiet}, 0)
    put_metric(aws, "AWS/ApplicationELB", "RequestCount", {"LoadBalancer": busy}, 90_000)
    got = findings(aws, "idle_load_balancer")
    assert [f.resource_id for f in got] == ["quiet"]
    f = got[0]
    assert f.resource_type == "load_balancer" and f.evidence["type"] == "application"
    assert f.evidence["no_traffic"] and not f.evidence["no_healthy_targets"] and f.evidence["healthy_targets"] == 1
    assert f.est_monthly_cost_usd == round(0.0225 * 730, 2)


def test_idle_nlb_no_new_flows(aws):
    ec2, vpc, subnets = network(aws)
    idle = lb_with_target(aws, ec2, vpc, subnets, "idle-nlb", kind="network")
    live = lb_with_target(aws, ec2, vpc, subnets, "live-nlb", kind="network")
    put_metric(aws, "AWS/NetworkELB", "NewFlowCount", {"LoadBalancer": idle}, 0)
    put_metric(aws, "AWS/NetworkELB", "NewFlowCount", {"LoadBalancer": live}, 50_000)
    got = findings(aws, "idle_load_balancer")
    assert [f.resource_id for f in got] == ["idle-nlb"] and got[0].evidence["type"] == "network"


def test_lb_with_traffic_but_no_healthy_targets_is_found(aws):
    ec2, vpc, subnets = network(aws)
    lb = lb_with_target(aws, ec2, vpc, subnets, "orphan", healthy=False)       # target group, nothing registered
    put_metric(aws, "AWS/ApplicationELB", "RequestCount", {"LoadBalancer": lb}, 1_000)
    got = findings(aws, "idle_load_balancer")
    assert [f.resource_id for f in got] == ["orphan"]
    assert got[0].evidence["no_healthy_targets"] and not got[0].evidence["no_traffic"]
    assert "no healthy targets" in got[0].title


# --- gp2 to gp3 ----------
def test_gp2_in_use_found_but_available_and_gp3_are_not(aws):
    ec2 = aws.client("ec2", region_name=R)
    ids = {t: ec2.create_volume(Size=100, AvailabilityZone=f"{R}a", VolumeType=t)["VolumeId"] for t in ("gp2", "gp3")}
    attached = in_use_gp2(ec2, 50)
    got = {f.resource_id: f for f in findings(aws, "gp2_to_gp3")}
    assert ids["gp3"] not in got
    assert ids["gp2"] not in got             # unattached: counted once, by unattached_volume
    assert got[attached].est_monthly_cost_usd == 1.0 and got[attached].evidence["state"] == "in-use"
    assert len(got[attached].evidence["attached_to"]) == 1


def test_gp2_to_gp3_estimate_accounts_for_iops_above_the_3000_included():
    assert pricing.aws_gp2_to_gp3_savings(1000) == 20.0                         # 3,000 baseline IOPS: all included
    assert pricing.gp3_extra_iops(2000) == 3000                                  # gp2 earns 6,000 IOPS
    assert pricing.aws_gp2_to_gp3_savings(2000) == round(2000 * 0.02 - 3000 * 0.005, 2)


# --- CloudWatch log groups ----------
def test_log_groups_without_retention_ordered_by_stored_bytes(aws):
    logs = aws.client("logs", region_name=R)
    now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
    groups = (("/small", 100, None), ("/big", 5000, None), ("/kept", 9000, 30), ("/empty", 0, None))
    for name, size, retention in groups:
        logs.create_log_group(logGroupName=name)
        if retention:
            logs.put_retention_policy(logGroupName=name, retentionInDays=retention)
        if size:
            logs.create_log_stream(logGroupName=name, logStreamName="s")
            logs.put_log_events(logGroupName=name, logStreamName="s",
                                logEvents=[{"timestamp": now_ms, "message": "x" * size}])
    got = findings(aws, "log_group_no_retention")
    assert [f.resource_id for f in got] == ["/big", "/small"]                    # biggest first; kept and empty skipped
    assert got[0].evidence["stored_bytes"] == 5000 and got[0].evidence["retention_days"] is None
    assert got[0].est_monthly_cost_usd == round(5000 / GIB * 0.03, 2)


# --- S3 ----------
def s3_bucket(session, name, region=R):
    s3 = session.client("s3", region_name=region)
    kw = {} if region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": region}}
    s3.create_bucket(Bucket=name, **kw)
    return s3


def test_bucket_without_lifecycle_found_and_bucket_with_rules_is_not(aws):
    s3_bucket(aws, "no-rules")
    s3 = s3_bucket(aws, "has-rules")
    s3.put_bucket_lifecycle_configuration(Bucket="has-rules", LifecycleConfiguration={"Rules": [{
        "ID": "expire", "Status": "Enabled", "Filter": {"Prefix": ""}, "Expiration": {"Days": 90}}]})
    put_metric(aws, "AWS/S3", "BucketSizeBytes", {"BucketName": "no-rules", "StorageType": "StandardStorage"},
               500 * GIB)
    got = findings(aws, "s3_no_lifecycle")
    assert [f.resource_id for f in got] == ["no-rules"]
    assert got[0].resource_type == "s3_bucket" and got[0].est_monthly_cost_usd == round(500 * 0.023, 2)
    assert got[0].evidence["standard_storage_bytes"] == 500 * GIB


def test_s3_is_scanned_once_even_with_several_regions(aws):
    s3_bucket(aws, "only-one")
    policy = Policy(providers=["aws"], regions=[R, "us-west-2"])
    policy.savings.min_monthly_cost_usd = 0.0
    calls = record_calls(aws)
    found = [f for f in AWSProvider(policy, session=aws).find_cost_savings() if f.check == "s3_no_lifecycle"]
    assert len(found) == 1
    assert sum(1 for svc, op in calls if (svc, op) == ("s3", "ListBuckets")) == 1


def test_bucket_in_another_region_is_checked_there(aws):
    s3_bucket(aws, "west-bucket", region="us-west-2")
    got = findings(aws, "s3_no_lifecycle")
    assert [(f.resource_id, f.region) for f in got] == [("west-bucket", "us-west-2")]


def test_incomplete_multipart_uploads_older_than_a_week(aws):
    s3 = s3_bucket(aws, "uploads")
    s3_bucket(aws, "clean")
    up = s3.create_multipart_upload(Bucket="uploads", Key="big.bin")["UploadId"]
    s3.upload_part(Bucket="uploads", Key="big.bin", UploadId=up, PartNumber=1, Body=b"x" * 5_000_000)
    got = findings(aws, "s3_incomplete_multipart")        # moto stamps uploads in 2010: far older than a week
    assert [f.resource_id for f in got] == ["uploads"]
    f = got[0]
    assert f.evidence["uploads"] == 1 and f.evidence["part_bytes"] == 5_000_000
    assert f.est_monthly_cost_usd == round(5_000_000 / GIB * 0.023, 2)
    assert f.evidence["sample_keys"] == ["big.bin"]
    # The same upload, judged two days after it started, is still in progress, not a leftover.
    assert findings(aws, "s3_incomplete_multipart", now=datetime(2010, 11, 12, tzinfo=timezone.utc)) == []


def test_s3_failure_on_one_bucket_is_recorded_and_the_scan_goes_on(aws, monkeypatch):
    s3_bucket(aws, "fine")
    s3_bucket(aws, "denied")
    prov = provider(aws)
    real = prov._s3_bucket

    def flaky(name, region):
        if name == "denied":
            from botocore.exceptions import ClientError
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "nope"}}, "GetBucketLifecycle")
        return real(name, region)

    monkeypatch.setattr(prov, "_s3_bucket", flaky)
    out = prov.find_cost_savings()
    assert [f.resource_id for f in out if f.check == "s3_no_lifecycle"] == ["fine"]
    errors, failed = prov.drain_errors()
    assert any("s3 bucket denied" in e and "AccessDenied" in e for e in errors) and failed == set()


# --- one API error never crashes the scan ----------
def test_a_failing_check_is_recorded_and_the_others_still_report(aws, monkeypatch):
    ec2 = aws.client("ec2", region_name=R)
    vol = in_use_gp2(ec2, 100)
    prov = provider(aws)

    def boom(region):
        raise RuntimeError("throttled beyond retries")

    monkeypatch.setattr(prov, "_idle_nat_gateways", boom)
    out = prov.find_cost_savings()
    assert vol in [f.resource_id for f in out if f.check == "gp2_to_gp3"]
    errors, failed = prov.drain_errors()
    assert errors == [f"idle NAT gateways ({R}): RuntimeError: throttled beyond retries"] and len(failed) == 1


def test_engine_reports_check_errors_and_does_not_resolve_stored_findings(aws, monkeypatch):
    ec2 = aws.client("ec2", region_name=R)
    in_use_gp2(ec2, 500)
    policy = Policy(providers=["aws"], regions=[R])
    policy.savings.min_monthly_cost_usd = 0.0
    prov = AWSProvider(policy, session=aws)
    e = Engine(policy, store=Store(), providers={"aws": prov})
    first = e.scan()
    assert [f.check for f in first.savings if f.check == "gp2_to_gp3"] and not first.errors
    monkeypatch.setattr(prov, "_gp2_volumes", lambda region: (_ for _ in ()).throw(RuntimeError("AccessDenied")))
    second = e.scan()
    assert any(err.startswith(f"gp2 volumes ({R}): RuntimeError") for err in second.errors)
    assert second.resolved_ids == []          # we could not look, so nothing is marked resolved


# --- through the engine, and positive wording ----------
def test_new_checks_flow_through_the_engine_with_cost_savings_wording(aws):
    ec2 = aws.client("ec2", region_name=R)
    in_use_gp2(ec2, 1000)
    s3_bucket(aws, "engine-bucket")
    policy = Policy(providers=["aws"], regions=[R])
    policy.savings.min_monthly_cost_usd = 0.0
    e = Engine(policy, store=Store(), providers={"aws": AWSProvider(policy, session=aws)})
    r = e.scan()
    checks = {f.check for f in r.savings}
    assert {"gp2_to_gp3", "s3_no_lifecycle"} <= checks
    text = " ".join(f"{f.title} {f.recommendation}" for f in r.savings).lower()
    assert "waste" not in text
    ids = [f.id for f in r.savings]
    assert len(ids) == len(set(ids))
    again = [f.id for f in e.scan().savings if f.check == "gp2_to_gp3"]
    assert again == [f.id for f in r.savings if f.check == "gp2_to_gp3"]


# --- the approved fix: gp2 to gp3 ----------
@pytest.fixture
def store():
    return Fixes(os.environ["INFRALENS_DB"])


def gp2_finding(vol, size_cost=2.0):
    return {"id": f"f-{vol}", "cloud": "aws", "account": "123456789012", "region": R, "check": "gp2_to_gp3",
            "resource_id": vol, "est_monthly_cost_usd": size_cost, "status": "open"}


def run_fix(session):
    return aws_executor(session)


def test_gp2_to_gp3_fix_end_to_end(aws, store):
    ec2 = aws.client("ec2", region_name=R)
    vol = in_use_gp2(ec2, 100)
    f = next(x for x in findings(aws, "gp2_to_gp3") if x.resource_id == vol)
    assert f.resource_id == vol
    fix = store.propose({**f.model_dump(mode="json"), "id": f.id, "status": "open"}, "claude-desktop")
    assert fix["status"] == "pending" and fix["action"] == "gp2_to_gp3" and fix["region"] == R
    assert "gp3" in fix["description"]
    assert ec2.describe_volumes(VolumeIds=[vol])["Volumes"][0]["VolumeType"] == "gp2"   # a proposal changes nothing
    out = store.decide(fix["id"], True, "bob", "cli", executor=run_fix(aws))
    assert out["status"] == "executed"
    assert out["result"] == {"modified": vol, "from": "gp2", "to": "gp3", "size_gb": 100}
    assert ec2.describe_volumes(VolumeIds=[vol])["Volumes"][0]["VolumeType"] == "gp3"
    assert store.get(fix["id"])["decided_by"] == "bob"
    from infralens.audit import query
    assert any(r["args"]["action"] == "gp2_to_gp3" for r in query(tool="fix_decision"))


def test_large_gp2_volume_keeps_its_iops(aws, store):
    ec2 = aws.client("ec2", region_name=R)
    vol = ec2.create_volume(Size=2000, AvailabilityZone=f"{R}a", VolumeType="gp2")["VolumeId"]
    out = store.decide(store.propose(gp2_finding(vol), "a")["id"], True, "bob", "cli", executor=run_fix(aws))
    assert out["status"] == "executed" and out["result"]["Iops"] == 6000
    v = ec2.describe_volumes(VolumeIds=[vol])["Volumes"][0]
    assert v["VolumeType"] == "gp3" and v["Iops"] == 6000


def test_gp2_to_gp3_refuses_protected_and_already_changed_volumes(aws, store):
    ec2 = aws.client("ec2", region_name=R)
    prot = ec2.create_volume(Size=10, AvailabilityZone=f"{R}a", VolumeType="gp2", TagSpecifications=[{
        "ResourceType": "volume", "Tags": [{"Key": "infralens-protect", "Value": "true"}]}])["VolumeId"]
    out = store.decide(store.propose(gp2_finding(prot), "a")["id"], True, "bob", "cli", executor=run_fix(aws))
    assert out["status"] == "failed" and "infralens-protect" in out["result"]["error"]
    assert ec2.describe_volumes(VolumeIds=[prot])["Volumes"][0]["VolumeType"] == "gp2"

    moved = ec2.create_volume(Size=10, AvailabilityZone=f"{R}a", VolumeType="gp2")["VolumeId"]
    fix = store.propose(gp2_finding(moved), "a")
    ec2.modify_volume(VolumeId=moved, VolumeType="io1", Iops=100)               # someone changed it meanwhile
    out = store.decide(fix["id"], True, "bob", "cli", executor=run_fix(aws))
    assert out["status"] == "failed" and "not gp2" in out["result"]["error"]
    assert ec2.describe_volumes(VolumeIds=[moved])["Volumes"][0]["VolumeType"] == "io1"

    never_gp2 = ec2.create_volume(Size=10, AvailabilityZone=f"{R}a", VolumeType="gp3")["VolumeId"]
    out = store.decide(store.propose(gp2_finding(never_gp2), "a")["id"], True, "bob", "cli", executor=run_fix(aws))
    assert out["status"] == "failed" and "not gp2" in out["result"]["error"]


def test_gp2_to_gp3_fix_for_another_account_is_refused(aws, store):
    ec2 = aws.client("ec2", region_name=R)
    vol = ec2.create_volume(Size=10, AvailabilityZone=f"{R}a", VolumeType="gp2")["VolumeId"]
    f = {**gp2_finding(vol), "account": "999999999999"}
    out = store.decide(store.propose(f, "a")["id"], True, "bob", "cli", executor=run_fix(aws))
    assert out["status"] == "failed" and "999999999999" in out["result"]["error"]
    assert ec2.describe_volumes(VolumeIds=[vol])["Volumes"][0]["VolumeType"] == "gp2"


def test_other_new_checks_have_no_approved_fix(store):
    for check in ("idle_nat_gateway", "idle_load_balancer", "log_group_no_retention", "s3_no_lifecycle",
                  "s3_incomplete_multipart"):
        with pytest.raises(FixError, match="No approved fix"):
            store.propose({"id": "f", "cloud": "aws", "check": check, "resource_id": "x"}, "a")


# --- multi-account ----------
def test_new_checks_run_in_every_account_of_an_organization():
    with mock_aws():
        mgmt = boto3.session.Session(region_name=R)
        org = mgmt.client("organizations")
        org.create_organization(FeatureSet="ALL")
        member = org.create_account(AccountName="member-a", Email="a@example.com")["CreateAccountStatus"]["AccountId"]
        c = mgmt.client("sts").assume_role(RoleArn=f"arn:aws:iam::{member}:role/seed",
                                           RoleSessionName="seed-it")["Credentials"]
        msess = boto3.session.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                                      aws_session_token=c["SessionToken"], region_name=R)
        in_use_gp2(mgmt.client("ec2", region_name=R), 100)
        in_use_gp2(msess.client("ec2", region_name=R), 300)
        s3_bucket(msess, "member-bucket")
        policy = Policy(providers=["aws"], regions=[R], provider_options={"aws": {"accounts": "organization"}})
        policy.savings.min_monthly_cost_usd = 0.0
        e = Engine(policy, store=Store(), providers={"aws": AWSProvider(policy, session=mgmt)})
        r = e.scan()
        gp2 = {f.account: f for f in r.savings if f.check == "gp2_to_gp3" and f.evidence.get("size_gb", 0) >= 100}
        assert set(gp2) == {"123456789012", member} and gp2[member].est_monthly_cost_usd == 6.0
        assert [f.account for f in r.savings if f.check == "s3_no_lifecycle"] == [member]
        assert not r.errors, r.errors


def test_failure_inside_one_account_is_reported_against_that_account():
    with mock_aws():
        mgmt = boto3.session.Session(region_name=R)
        org = mgmt.client("organizations")
        org.create_organization(FeatureSet="ALL")
        policy = Policy(providers=["aws"], regions=[R], provider_options={"aws": {"accounts": "organization"}})
        prov = AWSProvider(policy, session=mgmt)
        child_cls = AWSProvider

        def boom(self, region):
            raise RuntimeError("AccessDenied: logs:DescribeLogGroups")

        mp = pytest.MonkeyPatch()
        mp.setattr(child_cls, "_log_groups_no_retention", boom)
        try:
            prov.find_cost_savings()
        finally:
            mp.undo()
        errors, failed = prov.drain_errors()
        assert errors == ["123456789012 (master): log group retention (us-east-1): "
                          "RuntimeError: AccessDenied: logs:DescribeLogGroups"]
        assert failed == {"123456789012"}


# --- read-only gate ----------
def test_every_new_api_call_is_a_read_and_modify_volume_is_not(aws):
    ec2, vpc, subnets = network(aws)
    n = nat(aws, ec2, subnets[0])
    put_metric(aws, "AWS/NATGateway", "BytesOutToDestination", {"NatGatewayId": n}, 0)
    lb_with_target(aws, ec2, vpc, subnets, "gate-alb")
    ec2.create_volume(Size=10, AvailabilityZone=f"{R}a", VolumeType="gp2")
    aws.client("logs", region_name=R).create_log_group(logGroupName="/gate")
    s3 = s3_bucket(aws, "gate-bucket")
    up = s3.create_multipart_upload(Bucket="gate-bucket", Key="k")["UploadId"]
    s3.upload_part(Bucket="gate-bucket", Key="k", UploadId=up, PartNumber=1, Body=b"x" * 5_000_000)
    calls = record_calls(aws)
    provider(aws).find_cost_savings()
    used = {f"{svc}:{op}" for svc, op in calls}
    for expected in ("ec2:DescribeNatGateways", "elbv2:DescribeLoadBalancers",
                     "elbv2:DescribeTargetHealth", "logs:DescribeLogGroups",
                     "s3:ListBuckets", "s3:GetBucketLifecycleConfiguration", "s3:ListMultipartUploads",
                     "s3:ListParts", "cloudwatch:GetMetricStatistics"):
        assert expected in used, f"{expected} not called; got {sorted(used)}"
    assert writes_in(calls) == []
    assert not is_read_operation("ModifyVolume", "ec2")


def test_modify_volume_only_in_the_fix_path():
    import pathlib
    src = pathlib.Path(__file__).parent.parent / "src" / "infralens"
    hits = sorted(p.name for p in src.rglob("*.py") if "modify_volume" in p.read_text())
    assert hits == ["fixes.py"]
