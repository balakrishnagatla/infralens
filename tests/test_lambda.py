"""Watch mode on Lambda: state survives between runs via S3, report is published."""

import boto3
from moto import mock_aws

from infralens import lambda_handler


def test_lambda_daily_run_persists_state(monkeypatch):
    with mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="il-state")
        sm = boto3.client("secretsmanager", region_name="us-east-1")
        arn = sm.create_secret(Name="il", SecretString='{"INFRALENS_TEST_SECRET": "x"}')["ARN"]
        monkeypatch.setenv("INFRALENS_STATE_S3", "s3://il-state/infralens/state.db")
        monkeypatch.setenv("INFRALENS_SECRETS_ARN", arn)
        monkeypatch.setenv("INFRALENS_PROVIDERS", "mock")
        assert lambda_handler.handler({}, None)["ok"]
        report = s3.get_object(Bucket="il-state", Key="infralens/latest-report.md")["Body"].read().decode()
        assert "Waste" in report and "New since last scan:** 10" in report
        assert lambda_handler.handler({}, None)["ok"]
        report2 = s3.get_object(Bucket="il-state", Key="infralens/latest-report.md")["Body"].read().decode()
        assert "New since last scan:** 0" in report2, "second run must remember the first (state in S3)"
        assert "Scans run: 2" in report2
        import os
        assert os.environ.get("INFRALENS_TEST_SECRET") == "x"
