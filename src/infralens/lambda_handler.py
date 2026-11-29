"""AWS Lambda entry point for watch mode (scheduled daily by EventBridge).

State (finding lifecycle + savings) is persisted to S3 between runs via INFRALENS_STATE_S3=s3://bucket/key.
"""

from __future__ import annotations

import os
import tempfile

from .agent import run_daily
from .engine import Engine
from .policy import load_policy
from .store import Store


def _s3(uri: str):
    import boto3

    bucket, _, key = uri.removeprefix("s3://").partition("/")
    return boto3.client("s3"), bucket, key or "infralens/state.db"


def _export_secrets() -> None:
    """Load optional agent secrets (LLM keys, GITHUB_TOKEN, SLACK_WEBHOOK_URL) from one JSON secret."""
    arn = os.environ.get("INFRALENS_SECRETS_ARN")
    if not arn:
        return
    import json

    import boto3

    try:
        values = json.loads(boto3.client("secretsmanager").get_secret_value(SecretId=arn)["SecretString"] or "{}")
    except Exception:  # noqa: BLE001
        return
    for k, v in values.items():
        os.environ.setdefault(k, str(v))


def handler(event, context):  # noqa: ARG001
    _export_secrets()
    tmp = tempfile.gettempdir()  # Lambda's only writable location
    db = os.path.join(tmp, "infralens-state.db")
    os.environ.setdefault("INFRALENS_AUDIT_LOG", os.path.join(tmp, "infralens-audit.jsonl"))
    uri = os.environ.get("INFRALENS_STATE_S3")
    if uri:
        s3, bucket, key = _s3(uri)
        if os.path.exists(db):  # S3 is the source of truth, not a warm container's /tmp
            os.remove(db)
        try:
            s3.download_file(bucket, key, db)
        except Exception:  # noqa: BLE001 - first run
            pass
    engine = Engine(load_policy(os.environ.get("INFRALENS_POLICY")), store=Store(db))
    md = run_daily(engine, model=os.environ.get("INFRALENS_MODEL") or None,
                   github_repo=os.environ.get("INFRALENS_GITHUB_REPO") or None,
                   slack=bool(os.environ.get("SLACK_WEBHOOK_URL")))
    if uri:
        s3.upload_file(db, bucket, key)
        s3.put_object(Bucket=bucket, Key=key.rsplit("/", 1)[0] + "/latest-report.md", Body=md.encode())
        audit = os.environ["INFRALENS_AUDIT_LOG"]
        if os.path.exists(audit):
            s3.upload_file(audit, bucket, key.rsplit("/", 1)[0] + "/audit.jsonl")
    return {"ok": True, "report_chars": len(md)}
