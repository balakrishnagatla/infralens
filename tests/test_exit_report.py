"""v0.6 cloud exit report: classification, score, egress, AWS inventory (moto), MCP tool and CLI."""

import json

import anyio
import boto3
import pytest
from moto import mock_aws

from infralens import mcp_server
from infralens.cli import main
from infralens.engine import Engine
from infralens.exit_report import build, classify, egress_usd, render_markdown
from infralens.policy import Policy
from infralens.providers.aws import AWSProvider
from infralens.store import Store


def item(t, engine=None, size=None, rid=None):
    return {"cloud": "aws", "region": "us-east-1", "resource_type": t, "resource_id": rid or t,
            "engine": engine, "size_gb": size}


@pytest.mark.parametrize("it,tier", [
    (item("ec2_instance"), "portable"),
    (item("rds_instance", "postgres"), "portable"),
    (item("rds_cluster", "aurora-postgresql"), "moderate"),
    (item("rds_instance", "sqlserver-se"), "moderate"),
    (item("ecs_cluster"), "moderate"),
    (item("dynamodb_table"), "specific"),
    (item("cognito_user_pool"), "specific"),
    (item("something_new"), "moderate"),
])
def test_classify(it, tier):
    assert classify(it)[0] == tier


def test_egress_tiers_after_the_free_100_gb():
    assert egress_usd(100) == 0
    assert egress_usd(10_340) == pytest.approx(10_240 * 0.09)
    assert egress_usd(51_300) == pytest.approx(10_240 * 0.09 + 40_960 * 0.085)
    big = 200_000 + 100
    assert egress_usd(big) == pytest.approx(10_240 * 0.09 + 40_960 * 0.085 + 102_400 * 0.07 +
                                            (200_000 - 153_600) * 0.05)


def test_score_from_all_portable_to_all_specific():
    assert build([item("ec2_instance"), item("eks_cluster")])["lock_in_score"] == 0
    assert build([item("lambda_function"), item("sqs_queue")])["lock_in_score"] == 100
    r = build([item("ec2_instance"), item("dynamodb_table", size=40.0), item("rds_cluster", "aurora-mysql")])
    assert r["lock_in_score"] == 50 and r["level"] == "high"
    assert r["hardest_to_move"][0]["service"] == "dynamodb_table"
    assert build([])["lock_in_score"] == 0
    counted = build([item("ec2_instance"), {**item("lambda_function"), "count": 3}])
    assert counted["resources"] == 4 and counted["lock_in_score"] == 75


def test_unknown_bucket_size_is_noted():
    r = build([item("s3_bucket", size=None), item("s3_bucket", size=12.5)], ["aws: lambda (us-east-1): AccessDenied"])
    assert r["data_gb"] == 12.5
    assert any("no CloudWatch size" in n for n in r["notes"]) and any("AccessDenied" in n for n in r["notes"])


def test_demo_report_and_markdown():
    eng = Engine(Policy(providers=["mock"]), store=Store(":memory:"))
    r = eng.exit_report()
    assert r["resources"] == 16 and r["lock_in_score"] == 41
    assert r["by_tier"] == {"portable": 9, "moderate": 1, "specific": 6}
    md = render_markdown(r)
    assert "Lock-in score: 41/100 (medium)" in md and "cognito_user_pool" in md and "AWS Support" in md


@mock_aws
def test_aws_inventory_with_moto():
    region = "us-east-1"
    ec2 = boto3.client("ec2", region_name=region)
    ec2.run_instances(ImageId="ami-12345678", MinCount=2, MaxCount=2, InstanceType="t3.micro")
    ec2.create_volume(AvailabilityZone="us-east-1a", Size=50)
    boto3.client("rds", region_name=region).create_db_instance(
        DBInstanceIdentifier="orders", Engine="postgres", DBInstanceClass="db.t3.micro", AllocatedStorage=20,
        MasterUsername="admin", MasterUserPassword="password123")  # moto only
    boto3.client("s3", region_name=region).create_bucket(Bucket="acme-assets")
    boto3.client("dynamodb", region_name=region).create_table(
        TableName="sessions", KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}], BillingMode="PAY_PER_REQUEST")
    boto3.client("sqs", region_name=region).create_queue(QueueName="orders")
    boto3.client("sns", region_name=region).create_topic(Name="alerts")

    prov = AWSProvider(Policy(providers=["aws"], regions=[region]), session=boto3.Session())
    items, notes = prov.inventory()
    types = sorted(i["resource_type"] for i in items)
    assert types.count("ec2_instance") == 2
    assert {"ebs_volume", "rds_instance", "s3_bucket", "dynamodb_table", "sqs_queue", "sns_topic"} <= set(types)
    assert next(i for i in items if i["resource_type"] == "rds_instance")["engine"] == "postgres"
    r = build(items, notes)
    assert r["by_tier"]["specific"] >= 3 and r["data_gb"] >= 70  # 50 GB volume + 20 GB database (+ root disks)


def test_mcp_tool_and_cli(capsys, monkeypatch):
    from mcp.client.client import Client

    monkeypatch.setattr(mcp_server, "_engine", None)

    async def go():
        async with Client(mcp_server.mcp) as c:
            res = await c.call_tool("exit_report", {})
            data = res.structured_content or json.loads(res.content[0].text)
            assert data["lock_in_score"] == 41 and data["hardest_to_move"]

    anyio.run(go)
    assert main(["exit-report"]) == 0
    assert "Cloud exit report" in capsys.readouterr().out
    assert main(["exit-report", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["resources"] == 16
