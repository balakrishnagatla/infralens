"""AWS provider against a simulated AWS account (moto): no real cloud needed."""

from datetime import datetime, timedelta, timezone

import boto3
import pytest
from moto import mock_aws

from infralens.engine import Engine
from infralens.policy import Policy
from infralens.providers.aws import AWSProvider
from infralens.store import Store

R = "us-east-1"


@pytest.fixture
def aws():
    with mock_aws():
        yield boto3.session.Session(region_name=R)


def seed(session):
    now = datetime.now(timezone.utc)
    ec2 = session.client("ec2", region_name=R)
    cw = session.client("cloudwatch", region_name=R)
    logs = session.client("logs", region_name=R)
    rds = session.client("rds", region_name=R)

    vol = ec2.create_volume(Size=200, AvailabilityZone=f"{R}a", VolumeType="gp3",
                            TagSpecifications=[{"ResourceType": "volume", "Tags": [
                                {"Key": "team", "Value": "data"}, {"Key": "owner", "Value": "priya"}]}])
    ec2.create_volume(Size=50, AvailabilityZone=f"{R}a", TagSpecifications=[{"ResourceType": "volume", "Tags": [
        {"Key": "env", "Value": "sandbox"}]}])                       # ignored by policy
    eip = ec2.allocate_address(Domain="vpc")
    snap = ec2.create_snapshot(VolumeId=vol["VolumeId"], Description="old-backup")

    img = ec2.describe_images()["Images"][0]["ImageId"]
    idle = ec2.run_instances(ImageId=img, MinCount=1, MaxCount=1, InstanceType="m5.xlarge",
                             TagSpecifications=[{"ResourceType": "instance", "Tags": [
                                 {"Key": "Name", "Value": "idle-box"}, {"Key": "team", "Value": "ml"}]}]
                             )["Instances"][0]["InstanceId"]
    busy = ec2.run_instances(ImageId=img, MinCount=1, MaxCount=1, InstanceType="t3.large",
                             TagSpecifications=[{"ResourceType": "instance", "Tags": [
                                 {"Key": "owner", "Value": "a"}, {"Key": "team", "Value": "b"},
                                 {"Key": "env", "Value": "prod"}]}])["Instances"][0]["InstanceId"]
    for h in range(0, 24 * 6, 6):
        ts = now - timedelta(hours=h + 1)
        cw.put_metric_data(Namespace="AWS/EC2", MetricData=[
            {"MetricName": "CPUUtilization", "Dimensions": [{"Name": "InstanceId", "Value": idle}],
             "Timestamp": ts, "Value": 1.5},
            {"MetricName": "CPUUtilization", "Dimensions": [{"Name": "InstanceId", "Value": busy}],
             "Timestamp": ts, "Value": 62.0}])

    rds.create_db_instance(DBInstanceIdentifier="old-staging-db", DBInstanceClass="db.t3.medium",
                           Engine="postgres", MasterUsername="admin", MasterUserPassword="Sup3rSecret!",
                           AllocatedStorage=100)
    for h in range(0, 24 * 6, 6):
        cw.put_metric_data(Namespace="AWS/RDS", MetricData=[{
            "MetricName": "DatabaseConnections",
            "Dimensions": [{"Name": "DBInstanceIdentifier", "Value": "old-staging-db"}],
            "Timestamp": now - timedelta(hours=h + 1), "Value": 0}])

    cw.put_metric_alarm(AlarmName="checkout-5xx-critical", MetricName="5XXError", Namespace="AWS/ApplicationELB",
                        Statistic="Sum", Period=60, EvaluationPeriods=1, Threshold=10,
                        ComparisonOperator="GreaterThanThreshold")
    cw.set_alarm_state(AlarmName="checkout-5xx-critical", StateValue="ALARM", StateReason="Threshold crossed")

    logs.create_log_group(logGroupName="/ecs/checkout")
    logs.create_log_stream(logGroupName="/ecs/checkout", logStreamName="s")
    events = []
    for i in range(6):  # quiet baseline: 6 errors spread over the last day
        events.append({"timestamp": int((now - timedelta(hours=20 - i * 3)).timestamp() * 1000),
                       "message": "ERROR transient blip"})
    for i in range(40):  # spike in the last 30 minutes
        events.append({"timestamp": int((now - timedelta(minutes=30 - i * 0.5)).timestamp() * 1000),
                       "message": f"ERROR redis timeout password=hunter{i} req={i}"})
    events.sort(key=lambda e: e["timestamp"])
    logs.put_log_events(logGroupName="/ecs/checkout", logStreamName="s", logEvents=events)
    return {"vol": vol["VolumeId"], "eip": eip["AllocationId"], "snap": snap["SnapshotId"], "idle": idle,
            "busy": busy}


def make_engine(session, **policy_kw):
    policy = Policy(providers=["aws"], regions=[R], **policy_kw)
    policy.savings.snapshot_max_age_days = 0  # moto can't backdate snapshots
    prov = AWSProvider(policy, session=session)
    return Engine(policy, store=Store(), providers={"aws": prov}), prov


def test_aws_savings_detection(aws):
    ids = seed(aws)
    e, _ = make_engine(aws)
    r = e.scan()
    by_check = {}
    for f in r.savings:
        by_check.setdefault(f.check, []).append(f)
    assert [f.resource_id for f in by_check["unattached_volume"]] == [ids["vol"]]  # sandbox one ignored
    assert by_check["unattached_volume"][0].est_monthly_cost_usd == 16.0
    assert by_check["unattached_volume"][0].owner == "priya"
    assert [f.resource_id for f in by_check["unassociated_ip"]] == [ids["eip"]]
    assert ids["snap"] in [f.resource_id for f in by_check["old_snapshot"]]
    idle = [f.resource_id for f in by_check["idle_instance"]]
    assert ids["idle"] in idle and ids["busy"] not in idle
    assert [f.resource_id for f in by_check["idle_database"]] == ["old-staging-db"]
    assert r.monthly_savings_usd > 100
    assert not r.errors, r.errors


def test_metrics_are_batched_and_a_role_without_get_metric_data_still_works(aws):
    """CloudWatch is read with batched GetMetricData (not one call per resource); a read-only role deployed before
    v0.14 lacks that action, so an AccessDenied falls back to GetMetricStatistics and the findings are the same."""
    from botocore.exceptions import ClientError

    from infralens.readonly_proof import record_calls

    ids = seed(aws)
    calls = record_calls(aws)
    base, _ = make_engine(aws)
    expected = {(f.check, f.resource_id) for f in base.scan(categories=("savings",)).savings}
    ops = [op for svc, op in calls if svc == "cloudwatch"]
    assert "GetMetricData" in ops and "GetMetricStatistics" not in ops
    assert ops.count("GetMetricData") <= 4, "one batched call per check, not one per instance or database"

    def deny(**_kw):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "not authorized"}}, "GetMetricData")

    aws._session.register("provide-client-params.cloudwatch.GetMetricData", deny)
    calls.clear()
    e, _ = make_engine(aws)
    r = e.scan(categories=("savings",))
    assert {(f.check, f.resource_id) for f in r.savings} == expected and not r.errors, r.errors
    assert ids["idle"] in {f.resource_id for f in r.savings if f.check == "idle_instance"}
    assert "GetMetricStatistics" in [op for svc, op in calls if svc == "cloudwatch"]


def test_aws_incidents_alarm_and_log_spike(aws):
    seed(aws)
    e, _ = make_engine(aws)
    r = e.scan(categories=("incident",))
    checks = {f.check: f for f in r.incidents}
    assert checks["alarm_firing"].resource_id == "checkout-5xx-critical"
    assert checks["alarm_firing"].severity.value == "critical"
    spike = checks["log_error_spike"]
    assert spike.resource_id == "/ecs/checkout"
    assert spike.evidence["recent_errors"] == 40
    assert spike.evidence["ratio"] >= 10
    assert "hunter" not in str(spike.evidence), "log secrets must be masked"


def test_aws_ownership_untagged(aws):
    ids = seed(aws)
    e, _ = make_engine(aws)
    r = e.scan(categories=("ownership",))
    flagged = {f.resource_id for f in r.ownership}
    assert ids["idle"] in flagged          # missing owner/env
    assert ids["busy"] not in flagged      # fully tagged


def test_aws_changes_and_log_search_do_not_crash(aws):
    seed(aws)
    _, prov = make_engine(aws)
    assert isinstance(prov.recent_changes(datetime.now(timezone.utc) - timedelta(hours=1)), list)
    hits = prov.search_logs("redis", minutes=60, source="/ecs/checkout")
    assert hits and all("redis" in h["message"] for h in hits)


def test_aws_resolution_tracks_savings(aws):
    ids = seed(aws)
    e, _ = make_engine(aws)
    e.scan()
    aws.client("ec2", region_name=R).delete_volume(VolumeId=ids["vol"])
    aws.client("ec2", region_name=R).release_address(AllocationId=ids["eip"])
    r = e.scan()
    assert len(r.resolved_ids) >= 2
    assert e.store.savings()["realised_monthly_savings_usd"] >= 16.0 + 3.65


def test_cloudtrail_noise_filtered_and_resource_names_extracted(aws):
    """Regression from the first real-account run: CloudShell heartbeats were reported as 'likely causes'
    and PutMetricAlarm (no Resources field) could not be matched to its alarm."""
    import json as _json

    now = datetime.now(timezone.utc)

    def ev(name, source, minutes_ago, params=None, resources=None, arn="arn:aws:sts::1:assumed-role/SSO_Admin/bala"):
        detail = {"eventSource": source, "requestParameters": params or {}, "userIdentity": {"arn": arn}}
        return {"EventName": name, "EventSource": source, "EventTime": now - timedelta(minutes=minutes_ago),
                "Username": "8458b4e8-9001", "Resources": resources or [], "CloudTrailEvent": _json.dumps(detail)}

    events = [
        ev("SendHeartBeat", "cloudshell.amazonaws.com", 1),
        ev("SendHeartBeat", "cloudshell.amazonaws.com", 2),
        ev("PutMetricAlarm", "monitoring.amazonaws.com", 6, {"alarmName": "demo-payment-api-errors-critical"}),
        ev("CreateLogGroup", "logs.amazonaws.com", 6, {"logGroupName": "/demo/payment-api"}),
        ev("CreateVolume", "ec2.amazonaws.com", 6, resources=[{"ResourceName": "vol-123"}]),
    ]

    class FakeCT:
        def get_paginator(self, _):
            return type("P", (), {"paginate": lambda self, **kw: [{"Events": events}]})()

    _, prov = make_engine(aws)
    prov._account = "123456789012"
    real_client = prov._client
    prov._client = lambda svc, region: FakeCT() if svc == "cloudtrail" else real_client(svc, region)
    changes = prov.recent_changes(now - timedelta(hours=1))
    assert [c.action for c in changes] == ["PutMetricAlarm", "CreateLogGroup", "CreateVolume"]
    assert changes[0].resource == "demo-payment-api-errors-critical" and changes[0].actor == "bala"
    assert changes[1].resource == "/demo/payment-api"
