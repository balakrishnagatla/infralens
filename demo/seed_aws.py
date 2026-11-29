"""Seed a simulated (moto/LocalStack) or real *sandbox* AWS account with realistic discoveries:
idle resources (cost savings opportunities) + a payment-api reliability alert right after a deploy.

    AWS_ENDPOINT_URL=http://localhost:5000 python demo/seed_aws.py

Refuses to run against real AWS unless INFRALENS_DEMO_REAL_AWS=1 (it CREATES resources that cost money).
"""

import os
import sys
from datetime import datetime, timedelta, timezone

import boto3

R = os.environ.get("AWS_DEFAULT_REGION", "us-east-1")
if not os.environ.get("AWS_ENDPOINT_URL") and os.environ.get("INFRALENS_DEMO_REAL_AWS") != "1":
    sys.exit("Refusing to seed real AWS. Set AWS_ENDPOINT_URL (moto/LocalStack) or INFRALENS_DEMO_REAL_AWS=1.")

s = boto3.session.Session(region_name=R)
ec2, cw, logs, rds = (s.client(x, region_name=R) for x in ("ec2", "cloudwatch", "logs", "rds"))
now = datetime.now(timezone.utc)


def tags(rt, **kv):
    return [{"ResourceType": rt, "Tags": [{"Key": k, "Value": v} for k, v in kv.items()]}]


vol = ec2.create_volume(Size=500, AvailabilityZone=f"{R}a", VolumeType="gp2",
                        TagSpecifications=tags("volume", team="data", owner="priya", env="prod"))
ec2.create_volume(Size=100, AvailabilityZone=f"{R}a", VolumeType="gp3",
                  TagSpecifications=tags("volume", Name="old-jenkins-cache"))
ec2.allocate_address(Domain="vpc")
ec2.create_snapshot(VolumeId=vol["VolumeId"], Description="pre-migration-backup")

img = ec2.describe_images()["Images"][0]["ImageId"]
idle = ec2.run_instances(ImageId=img, MinCount=1, MaxCount=1, InstanceType="m5.2xlarge",
                         TagSpecifications=tags("instance", Name="ml-experiment-box", team="ml", owner="sam",
                                                env="dev"))["Instances"][0]["InstanceId"]
busy = ec2.run_instances(ImageId=img, MinCount=1, MaxCount=1, InstanceType="t3.large",
                         TagSpecifications=tags("instance", Name="web-1", team="web", owner="jo",
                                                env="prod"))["Instances"][0]["InstanceId"]
for h in range(0, 24 * 7, 6):
    ts = now - timedelta(hours=h + 1)
    cw.put_metric_data(Namespace="AWS/EC2", MetricData=[
        {"MetricName": "CPUUtilization", "Dimensions": [{"Name": "InstanceId", "Value": idle}], "Timestamp": ts,
         "Value": 1.2},
        {"MetricName": "CPUUtilization", "Dimensions": [{"Name": "InstanceId", "Value": busy}], "Timestamp": ts,
         "Value": 55.0}])

rds.create_db_instance(DBInstanceIdentifier="staging-orders-old", DBInstanceClass="db.m5.large",
                       Engine="postgres", MasterUsername="admin", MasterUserPassword="DemoOnly-Pass1",
                       AllocatedStorage=200, Tags=[{"Key": "team", "Value": "orders"},
                                                   {"Key": "env", "Value": "staging"}])
for h in range(0, 24 * 7, 6):
    cw.put_metric_data(Namespace="AWS/RDS", MetricData=[{
        "MetricName": "DatabaseConnections", "Timestamp": now - timedelta(hours=h + 1), "Value": 0,
        "Dimensions": [{"Name": "DBInstanceIdentifier", "Value": "staging-orders-old"}]}])

cw.put_metric_alarm(AlarmName="payment-api-5xx-critical", MetricName="HTTPCode_Target_5XX_Count",
                    Namespace="AWS/ApplicationELB", Statistic="Sum", Period=60, EvaluationPeriods=1, Threshold=50,
                    ComparisonOperator="GreaterThanThreshold")
cw.set_alarm_state(AlarmName="payment-api-5xx-critical", StateValue="ALARM",
                   StateReason="Threshold Crossed: 1 datapoint [412.0] was greater than the threshold (50.0).")

g = "/ecs/payment-api"
logs.create_log_group(logGroupName=g)
logs.create_log_stream(logGroupName=g, logStreamName="task-149")
ev = [{"timestamp": int((now - timedelta(hours=22 - i * 2)).timestamp() * 1000),
       "message": "ERROR stripe webhook retry (transient)"} for i in range(10)]
ev.append({"timestamp": int((now - timedelta(minutes=40)).timestamp() * 1000),
           "message": "INFO starting payment-api build=149 DB_POOL_MAX=20"})
msgs = ["ERROR psycopg2.OperationalError: connection pool exhausted (max=20)",
        "ERROR POST /v1/charge 503 upstream timeout after 30000ms",
        "ERROR db connect failed password=DemoOnly-Pass1 host=orders-db.internal"]
ev += [{"timestamp": int((now - timedelta(minutes=35) + timedelta(seconds=i * 6)).timestamp() * 1000),
        "message": msgs[i % 3]} for i in range(300)]
ev.sort(key=lambda e: e["timestamp"])
logs.put_log_events(logGroupName=g, logStreamName="task-149", logEvents=ev)

print(f"Seeded demo account in {R}: idle={idle}, volume={vol['VolumeId']}, incident on {g}")
