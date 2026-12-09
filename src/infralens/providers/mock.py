"""Mock provider: a realistic, credential-free environment for demos, tests and CI.

Scenario: "Acme Shop" on a Monday morning.
  * Several idle resources are ready to be reclaimed (cost savings opportunities).
  * payment-api started throwing DB connection errors right after a deploy.
  * A database disk is trending towards full.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from ..models import Category, Change, Finding, Severity, utcnow
from .base import Provider
from .pricing import aws_ebs_monthly, aws_ec2_monthly, aws_rds_monthly


class MockProvider(Provider):
    """Two mock accounts, so demos and tests exercise the multi-account fields (account_name, per-account costs)."""

    name = "mock"
    ACCOUNT_NAMES = {"acme-prod": "Acme Production", "acme-data": "Acme Data Platform"}
    DATA_ACCOUNT = "acme-data"

    def __init__(self, policy, now: datetime | None = None):
        super().__init__(policy)
        self.now = now or utcnow()
        self.account = self.options.get("account", "acme-prod")
        self.region = self.options.get("region", "us-east-1")

    def _f(self, **kw) -> Finding:
        kw.setdefault("cloud", "mock")
        kw.setdefault("account", self.account)
        kw.setdefault("account_name", self.ACCOUNT_NAMES.get(kw["account"]))
        kw.setdefault("region", self.region)
        return Finding(**kw)

    def find_cost_savings(self) -> list[Finding]:
        return [
            self._f(category=Category.SAVINGS, check="unattached_volume", resource_type="block_volume",
                    resource_id="vol-0a1b2c3d4e5f60001", severity=Severity.MEDIUM,
                    title="500 GiB gp2 volume unattached for 63 days",
                    est_monthly_cost_usd=aws_ebs_monthly(500, "gp2"),
                    evidence={"size_gb": 500, "type": "gp2", "unattached_days": 63,
                              "last_attached_to": "i-0legacy-reporting"},
                    recommendation="Snapshot if needed, then delete: "
                                   "aws ec2 delete-volume --volume-id vol-0a1b2c3d4e5f60001",
                    tags={"team": "data", "env": "prod", "owner": "priya"}),
            self._f(category=Category.SAVINGS, check="idle_instance", resource_type="vm",
                    resource_id="i-0f9e8d7c6b5a40002", severity=Severity.HIGH,
                    title="m5.2xlarge averaging 1.2% CPU over 7 days",
                    est_monthly_cost_usd=aws_ec2_monthly("m5.2xlarge"),
                    evidence={"instance_type": "m5.2xlarge", "avg_cpu_7d": 1.2, "max_cpu_7d": 4.8,
                              "name": "ml-experiment-box"},
                    recommendation="Stop it, or right-size to t3.large (saves ~$220/mo).",
                    tags={"Name": "ml-experiment-box", "team": "ml", "env": "dev", "owner": "sam"}),
            self._f(account=self.DATA_ACCOUNT, category=Category.SAVINGS, check="idle_database",
                    resource_type="database", resource_id="db-staging-orders-old", severity=Severity.HIGH,
                    title="RDS db.m5.large with 0 connections for 7 days",
                    est_monthly_cost_usd=aws_rds_monthly("db.m5.large", 200),
                    evidence={"instance_class": "db.m5.large", "max_connections_7d": 0, "storage_gb": 200},
                    recommendation="Take a final snapshot and delete the instance.",
                    tags={"team": "orders", "env": "staging"}),
            self._f(category=Category.SAVINGS, check="unassociated_ip", resource_type="public_ip",
                    resource_id="eipalloc-0123456789abc0004", severity=Severity.LOW,
                    title="Elastic IP 3.91.24.17 not attached to anything",
                    est_monthly_cost_usd=3.65, evidence={"public_ip": "3.91.24.17"},
                    recommendation="Release: aws ec2 release-address --allocation-id eipalloc-0123456789abc0004",
                    tags={}),
            self._f(account=self.DATA_ACCOUNT, category=Category.SAVINGS, check="old_snapshot",
                    resource_type="snapshot", resource_id="snap-0aa11bb22cc330005", severity=Severity.LOW,
                    title="1 TiB snapshot is 412 days old",
                    est_monthly_cost_usd=round(1024 * 0.05, 2),
                    evidence={"size_gb": 1024, "age_days": 412, "description": "pre-migration-backup"},
                    recommendation="Confirm retention requirement; archive to snapshot archive tier or delete.",
                    tags={"team": "platform", "env": "prod", "owner": "alex"}),
            self._f(category=Category.SAVINGS, check="stopped_instance", resource_type="vm",
                    resource_id="i-0sandbox-ignored", severity=Severity.LOW,
                    title="Sandbox instance stopped 30 days (ignored by policy)",
                    est_monthly_cost_usd=8.0, evidence={"stopped_days": 30},
                    tags={"env": "sandbox", "owner": "intern"}),
        ]

    # -- billed costs: behaves as if Cost Explorer were enabled; clearly mock data ----------
    MOCK_MONTHLY = {  # service -> typical 30-day billed USD (the mock account's list-price waste is inside these)
        "Amazon Elastic Compute Cloud - Compute": 4210.40, "Amazon Relational Database Service": 2385.15,
        "EC2 - Other": 962.80, "Amazon Simple Storage Service": 641.30, "Amazon Elastic Container Service": 512.00,
        "AWSELB": 233.70, "Amazon CloudWatch": 187.45, "Amazon Virtual Private Cloud": 142.60,
        "AWS Lambda": 64.20, "Amazon DynamoDB": 58.90, "Tax": 0.0}
    MOCK_DATA_MONTHLY = {  # the second mock account (data platform), 30-day billed USD per service
        "Amazon Relational Database Service": 1120.60, "Amazon Simple Storage Service": 893.25,
        "EC2 - Other": 214.30, "Amazon Elastic Compute Cloud - Compute": 402.15}
    MOCK_RESOURCE_MONTHLY = {  # billed 30-day cost of the mock findings' resources
        "vol-0a1b2c3d4e5f60001": 52.10, "i-0f9e8d7c6b5a40002": 281.63, "db-staging-orders-old": 168.40,
        "eipalloc-0123456789abc0004": 3.72}
    MOCK_DATA_RESOURCES = {"db-staging-orders-old"}

    def cost_explorer_enabled(self) -> bool:
        return True

    def billed_costs(self, store=None, refresh: bool = False, services=None, fetch: bool = True) -> list[dict]:
        def record(account: str, monthly: dict[str, float], resources: dict[str, float]) -> dict:
            daily = []
            for d in range(30):
                day = (self.now - timedelta(days=29 - d)).date()
                wobble = 1 + 0.06 * (((d * 7) % 5) - 2) / 2          # deterministic, weekday-ish variation
                for svc, month in monthly.items():
                    if month:
                        daily.append({"date": day.isoformat(), "service": svc, "usd": round(month / 30 * wobble, 4)})
            return {"cloud": "mock", "account": account, "account_name": self.ACCOUNT_NAMES.get(account),
                    "source": "AWS Cost Explorer", "mock": True,
                    "fetched_at": self.now.isoformat(), "currency": "USD",
                    "start": (self.now - timedelta(days=29)).date().isoformat(), "end": self.now.date().isoformat(),
                    "daily": daily, "resource_monthly_usd": resources,
                    "resource_fetched_at": self.now.isoformat(),
                    "notes": ["Mock data: not a real bill."]}

        data_res = {k: v for k, v in self.MOCK_RESOURCE_MONTHLY.items() if k in self.MOCK_DATA_RESOURCES}
        prod_res = {k: v for k, v in self.MOCK_RESOURCE_MONTHLY.items() if k not in self.MOCK_DATA_RESOURCES}
        out = [record(self.account, self.MOCK_MONTHLY, prod_res)]
        if self.account == "acme-prod":
            out.append(record(self.DATA_ACCOUNT, self.MOCK_DATA_MONTHLY, data_res))
        return out

    def cached_billed_costs(self, store=None) -> list[dict]:
        return self.billed_costs()

    def find_incidents(self) -> list[Finding]:
        spike_start = self.now - timedelta(minutes=38)
        return [
            self._f(category=Category.INCIDENT, check="log_error_spike", resource_type="log_group",
                    resource_id="/ecs/payment-api", severity=Severity.CRITICAL,
                    title="payment-api errors up 14.2x in the last 60 min",
                    evidence={"recent_errors": 1278, "recent_window_min": 60, "baseline_per_hour": 90,
                              "ratio": 14.2, "started_at": spike_start.isoformat(),
                              "top_messages": [
                                  "ERROR psycopg2.OperationalError: connection pool exhausted (max=20)",
                                  "ERROR POST /v1/charge 503 upstream timeout after 30000ms",
                                  "ERROR password=******** host=orders-db.internal timeout"]},
                    recommendation="Check DB connection pool settings changed in the latest deploy; "
                                   "consider rollback of payment-api.",
                    tags={"service": "payment-api", "team": "payments", "env": "prod", "owner": "maria"}),
            self._f(category=Category.INCIDENT, check="alarm_firing", resource_type="alarm",
                    resource_id="payment-api-5xx-rate", severity=Severity.HIGH,
                    title="Alarm payment-api-5xx-rate is in ALARM",
                    evidence={"metric": "HTTPCode_Target_5XX_Count", "threshold": 50, "current": 412,
                              "since": (spike_start + timedelta(minutes=6)).isoformat()},
                    recommendation="Correlates with the log error spike; same root cause likely.",
                    tags={"service": "payment-api", "team": "payments", "env": "prod"}),
            self._f(category=Category.INCIDENT, check="capacity_forecast", resource_type="database",
                    resource_id="orders-db", severity=Severity.MEDIUM,
                    title="orders-db free storage will run out in ~5 days",
                    evidence={"free_storage_gb": 18.4, "daily_growth_gb": 3.6, "days_left": 5.1},
                    recommendation="Enable storage autoscaling or increase allocated storage before Friday.",
                    tags={"service": "orders", "team": "orders", "env": "prod", "owner": "li"}),
        ]

    def recent_changes(self, since: datetime) -> list[Change]:
        changes = [
            Change(cloud="mock", account=self.account, account_name=self.ACCOUNT_NAMES.get(self.account),
                   region=self.region, at=self.now - timedelta(minutes=42), actor="role/github-actions-deployer",
                   action="UpdateService", resource="ecs/prod/payment-api (task def :148 -> :149)",
                   source="cloudtrail"),
            Change(cloud="mock", account=self.account, region=self.region,
                   at=self.now - timedelta(minutes=44), actor="role/github-actions-deployer",
                   action="RegisterTaskDefinition",
                   resource="payment-api:149 (env DB_POOL_MAX 50 -> 20)", source="cloudtrail"),
            Change(cloud="mock", account=self.account, region=self.region,
                   at=self.now - timedelta(hours=6), actor="user/sam",
                   action="RunInstances", resource="ec2/i-0f9e8d7c6b5a40002", source="cloudtrail"),
        ]
        return [c for c in changes if c.at >= since]

    def list_resources(self) -> list[Finding]:
        return self.find_cost_savings()

    def inventory(self) -> tuple[list[dict], list[str]]:
        """A small demo company: containers on Kubernetes, PostgreSQL, S3, plus some AWS-only services."""
        r = "us-east-1"
        rows = [("ec2_instance", "i-0web01", "m5.large", None), ("ec2_instance", "i-0web02", "m5.large", None),
                ("ebs_volume", "vol-0data", None, 500.0), ("ebs_volume", "vol-0logs", None, 200.0),
                ("eks_cluster", "prod", None, None), ("rds_instance", "orders-db", "postgres", 400.0),
                ("rds_cluster", "payments-aurora", "aurora-postgresql", 250.0),
                ("s3_bucket", "acme-assets", None, 1800.0), ("s3_bucket", "acme-backups", None, 6200.0),
                ("dynamodb_table", "sessions", None, 35.0), ("lambda_function", "thumbnailer", None, None),
                ("lambda_function", "invoice-mailer", None, None), ("sqs_queue", "orders-queue", None, None),
                ("sns_topic", "alerts", None, None), ("cognito_user_pool", "customers", None, None),
                ("elasticache_cluster", "sessions-cache", "redis", None)]
        return [{"cloud": "mock", "region": r, "resource_type": t, "resource_id": i, "engine": e, "size_gb": g}
                for t, i, e, g in rows], []

    def search_logs(self, query: str, minutes: int = 60, source: str | None = None) -> list[dict]:
        lines = [
            {"source": "/ecs/payment-api", "message": "ERROR psycopg2.OperationalError: connection pool "
                                                      "exhausted (max=20)"},
            {"source": "/ecs/payment-api", "message": "WARN pool wait 29.8s for connection"},
            {"source": "/ecs/payment-api", "message": "ERROR POST /v1/charge 503 upstream timeout"},
            {"source": "/ecs/payment-api", "message": "INFO starting payment-api build=149 DB_POOL_MAX=20"},
            {"source": "/ecs/orders", "message": "INFO order 88123 created"},
        ]
        q = query.lower()
        return [ln for ln in lines if (not source or ln["source"] == source)
                and (q in ln["message"].lower() or q == "*")]
