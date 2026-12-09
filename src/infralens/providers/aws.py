"""AWS provider (read-only). Needs only the IAM permissions in the aws-readonly-role module (infralens-modules).

Works against real AWS, LocalStack (set AWS_ENDPOINT_URL) and moto (tests).
"""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from ..models import Category, Change, Finding, Severity, utcnow
from . import aws_accounts
from .base import Provider
from .pricing import (
    AWS,
    HOURS_PER_MONTH,
    aws_ebs_monthly,
    aws_ec2_monthly,
    aws_gp2_to_gp3_savings,
    aws_lb_monthly,
    aws_log_storage_monthly,
    aws_nat_gateway_monthly,
    aws_rds_monthly,
    aws_s3_storage_monthly,
    gp2_baseline_iops,
    gp3_extra_iops,
)

# "About zero" traffic over the lookback window. A NAT gateway moving less than 1 MB in a week, or a load balancer
# with a handful of requests (health checks and port scans), is not serving anyone.
IDLE_NAT_BYTES = 1_000_000
IDLE_LB_MAX_COUNT = {"application": 10, "network": 100}
MULTIPART_MIN_AGE_DAYS = 7
MULTIPART_MAX_UPLOADS = 200     # uploads whose parts are sized per bucket; keeps ListParts calls bounded


def _tags(tag_list: list[dict] | None) -> dict[str, str]:
    return {t["Key"]: t.get("Value", "") for t in (tag_list or [])}


def _age_days(dt: datetime | None, now: datetime) -> float:
    if not dt:
        return 0.0
    if dt.tzinfo is None:
        from datetime import timezone
        dt = dt.replace(tzinfo=timezone.utc)
    return (now - dt).total_seconds() / 86400



# CloudTrail write events that are background housekeeping, not changes to the user's infrastructure.
NOISE_EVENT_SOURCES = {
    "cloudshell.amazonaws.com", "signin.amazonaws.com", "sts.amazonaws.com", "sso.amazonaws.com",
    "notifications.amazonaws.com", "health.amazonaws.com", "q.amazonaws.com", "freetier.amazonaws.com",
    "billingconsole.amazonaws.com", "ce.amazonaws.com", "resource-explorer-2.amazonaws.com",
}
NOISE_EVENT_NAMES = {"SendHeartBeat", "CreateSession", "ConsoleLogin", "AssumeRole", "GetRoleCredentials"}
_NAME_KEYS = ("Name", "Names", "Id", "Ids", "Identifier", "Arn")


def _event_detail(event: dict) -> dict:
    try:
        return json.loads(event.get("CloudTrailEvent") or "{}")
    except ValueError:
        return {}


def _request_names(detail: dict) -> list[str]:
    """Resource names from requestParameters (e.g. alarmName, logGroupName, volumeId) when Resources is empty."""
    params = detail.get("requestParameters") or {}
    names: list[str] = []
    for key, val in params.items() if isinstance(params, dict) else []:
        if not key.endswith(_NAME_KEYS):
            continue
        vals = val if isinstance(val, list) else [val]
        names += [str(v) for v in vals if isinstance(v, (str, int))]
    return names[:3]


def _actor(event: dict, detail: dict) -> str:
    arn = (detail.get("userIdentity") or {}).get("arn", "")
    if arn:
        return arn.rsplit("/", 1)[-1] if "/" in arn else arn.rsplit(":", 1)[-1]
    return event.get("Username", "unknown")


def client_config():
    """Every boto3 client retries throttling with adaptive back-off (up to 10 attempts)."""
    from botocore.config import Config

    return Config(retries={"mode": "adaptive", "max_attempts": 10})


@dataclass
class _Target:
    id: str
    name: str
    current: bool = False   # the calling account: scanned with the current credentials, no role assumed


_ACCESS_DENIED = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}


class AWSProvider(Provider):
    name = "aws"

    def __init__(self, policy, session: Any = None, now: datetime | None = None,
                 session_hook: Callable[[Any], None] | None = None,
                 _target: tuple[str, str] | None = None):
        super().__init__(policy)
        import boto3  # lazy: only needed when the AWS plugin is enabled

        self.session = session or boto3.session.Session(profile_name=self.options.get("profile"))
        self.regions = self.options.get("regions") or policy.regions
        self.endpoint = self.options.get("endpoint_url") or os.environ.get("AWS_ENDPOINT_URL")
        self.now = now or utcnow()
        self._account: str | None = None
        self.account_name: str | None = None
        self._partition: str | None = None
        # Multi-account (see aws_accounts.py). A per-account child scans exactly one account, as before.
        self.multi = None if _target else aws_accounts.load_config(self.options)
        self._session_hook = session_hook
        self._children: dict[str, tuple[AWSProvider, datetime | None]] = {}
        self._lock = threading.Lock()
        self._errors: list[str] = []
        self._failed_accounts: set[str] = set()
        if _target:
            self._account, self.account_name = _target

    # -- helpers -------------------------------------------------------------
    def _client(self, service: str, region: str):
        kw: dict[str, Any] = {"region_name": region, "config": client_config()}
        if self.endpoint:
            kw["endpoint_url"] = self.endpoint
        return self.session.client(service, **kw)

    def _identity(self) -> dict:
        try:
            return self._client("sts", self.regions[0]).get_caller_identity()
        except Exception:  # noqa: BLE001
            return {}

    @property
    def account(self) -> str:
        if self._account is None:
            ident = self._identity()
            self._account = ident.get("Account", "unknown")
            parts = str(ident.get("Arn", "")).split(":")
            self._partition = parts[1] if len(parts) > 1 and parts[1] else None
        return self._account

    # -- multi-account -------------------------------------------------------
    def drain_errors(self) -> tuple[list[str], set[str]]:
        with self._lock:
            errs, failed = self._errors, self._failed_accounts
            self._errors, self._failed_accounts = [], set()
        return list(dict.fromkeys(errs)), failed

    def _note_failure(self, label: str, account: str | None, exc: Exception) -> None:
        with self._lock:
            self._errors.append(f"{label}: {aws_accounts.error_reason(exc)}")
            if account:
                self._failed_accounts.add(account)

    @staticmethod
    def _label(t: _Target) -> str:
        return t.id if t.name == t.id else f"{t.id} ({t.name})"

    def _targets(self) -> list[_Target]:
        """The accounts to scan: the caller (when include_current) plus the organization or listed accounts."""
        cfg = self.multi
        names: dict[str, str] = {}
        ids: list[str] = list(cfg.account_ids)
        try:
            org = self.session.client("organizations", region_name="us-east-1", config=client_config(),
                                      **({"endpoint_url": self.endpoint} if self.endpoint else {}))
            listed = aws_accounts.list_organization_accounts(org)
            names = {a["id"]: a["name"] for a in listed}
            if cfg.organization:
                ids = [a["id"] for a in listed]
        except Exception as exc:  # noqa: BLE001
            if cfg.organization:  # listed accounts are only named by Organizations: a failure there is not fatal
                self._note_failure("organizations", None, exc)
        current = self.account
        targets: list[_Target] = []
        if cfg.include_current:
            targets.append(_Target(current, names.get(current, current), current=True))
        targets += [_Target(i, names.get(i, i)) for i in ids if i != current or not cfg.include_current]
        return targets

    def _member_botocore_session(self) -> Any:
        """A botocore session for one member account that shares the caller's service-model loader. Every
        botocore session otherwise parses and keeps its own copy of the service models (about 30 MB for the services
        infralens reads), so memory grew with the number of accounts: 10 accounts held about 300 MB."""
        import botocore.session

        bs = botocore.session.Session()
        try:
            bs.register_component("data_loader", self.session._session.get_component("data_loader"))
        except Exception:  # noqa: BLE001  a session without a loader keeps its own, as before
            pass
        return bs

    def _assume(self, account_id: str) -> tuple[Any, datetime | None]:
        import boto3

        cfg = self.multi
        _ = self.account
        arn = f"arn:{self._partition or 'aws'}:iam::{account_id}:role/{cfg.role_name}"
        kw: dict[str, Any] = {"RoleArn": arn, "RoleSessionName": aws_accounts.SESSION_NAME,
                              "DurationSeconds": aws_accounts.SESSION_SECONDS}
        if cfg.external_id:
            kw["ExternalId"] = cfg.external_id
        creds = self._client("sts", self.regions[0]).assume_role(**kw)["Credentials"]
        sess = boto3.session.Session(
            botocore_session=self._member_botocore_session(),
            aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"], region_name=self.regions[0])
        sess._infralens_account = account_id  # lets a call recorder attribute this session's calls
        if self._session_hook:
            self._session_hook(sess)
        return sess, creds.get("Expiration")

    def _child(self, t: _Target) -> AWSProvider:
        """A single-account provider for `t`; assumed-role sessions are reused until 5 minutes before expiry."""
        with self._lock:
            hit = self._children.get(t.id)
        if hit:
            child, exp = hit
            if exp is None or exp - self.now > timedelta(minutes=5):
                child.now = self.now
                return child
        if t.current:
            sess, exp = self.session, None
        else:
            sess, exp = self._assume(t.id)
        child = AWSProvider(self.policy, session=sess, now=self.now, _target=(t.id, t.name))
        with self._lock:
            self._children[t.id] = (child, exp)
        return child

    def _fan_out(self, method: str, *args) -> list:
        """Run `method` for every target account, `max_parallel` at a time. One account failing (role missing,
        AccessDenied, throttling that survives retries...) is recorded and never stops the others."""
        targets = self._targets()

        def run(t: _Target) -> list:
            try:
                child = self._child(t)
                try:
                    return getattr(child, method)(*args)
                finally:  # a check that failed inside the account is reported against that account
                    errs, failed = child.drain_errors()
                    with self._lock:
                        self._errors += [f"{self._label(t)}: {e}" for e in errs]
                        self._failed_accounts |= failed
            except Exception as exc:  # noqa: BLE001
                self._note_failure(self._label(t), t.id, exc)
                return []

        if not targets:
            return []
        with ThreadPoolExecutor(max_workers=self.multi.max_parallel, thread_name_prefix="infralens-acct") as ex:
            results = list(ex.map(run, targets))
        return [x for r in results for x in r]

    # -- billed costs (opt-in; see costs.py) ----------------------------------
    def cost_explorer_enabled(self) -> bool:
        from .. import costs

        return costs.enabled(self.policy)

    def cached_billed_costs(self, store: Any) -> list[dict]:
        """Billed-cost records already cached for any AWS account. No AWS call, not even STS."""
        from .. import costs

        accounts = sorted({a for kind in ("service", "resource") for a, _ in store.cost_cache_all("aws", kind)})
        recs = [costs.load(store, "aws", a, self.now, [], False, False, lambda: None) for a in accounts]
        by_account = sorted({a for a, _ in store.cost_cache_all("aws", costs.KIND_BY_ACCOUNT)})
        for a in by_account:
            recs += costs.load_by_account(store, "aws", a, self.now, False, False, lambda: None, dict)
        return [r for r in recs if r]

    def billed_costs(self, store: Any, refresh: bool = False, services: list[str] | None = None,
                     fetch: bool = True) -> list[dict]:
        from .. import costs

        if not self.cost_explorer_enabled():
            return []
        try:
            if not fetch:
                return self.cached_billed_costs(store)
            if self.multi:  # one fetch from the calling (management) account, grouped by SERVICE and account
                return costs.load_by_account(store, "aws", self.account, self.now, refresh, True,
                                             lambda: self.session,
                                             lambda: {t.id: t.name for t in self._targets()})
            rec = costs.load(store, "aws", self.account, self.now, services or [], refresh, True,
                             lambda: self.session)
            return [rec] if rec else []
        except Exception:  # noqa: BLE001  billed costs must never fail a scan
            return []

    def _f(self, region: str, **kw) -> Finding:
        return Finding(cloud="aws", account=self.account, account_name=self.account_name, region=region, **kw)

    def _avg_metric(self, cw, namespace: str, metric: str, dims: list[dict], days: int,
                    stat: str = "Average") -> tuple[float | None, float | None]:
        resp = cw.get_metric_statistics(
            Namespace=namespace, MetricName=metric, Dimensions=dims,
            StartTime=self.now - timedelta(days=days), EndTime=self.now,
            Period=3600 * 6, Statistics=[stat, "Maximum"],
        )
        points = resp.get("Datapoints", [])
        if not points:
            return None, None
        avg = sum(p[stat] for p in points) / len(points)
        mx = max(p["Maximum"] for p in points)
        return round(avg, 2), round(mx, 2)

    def _sum_metric(self, cw, namespace: str, metric: str, dims: list[dict], days: int) -> float | None:
        """Total of a metric over the lookback, or None when CloudWatch has no datapoints at all."""
        resp = cw.get_metric_statistics(
            Namespace=namespace, MetricName=metric, Dimensions=dims,
            StartTime=self.now - timedelta(days=days), EndTime=self.now, Period=86400, Statistics=["Sum"])
        points = resp.get("Datapoints", [])
        return float(sum(p["Sum"] for p in points)) if points else None

    def _metric_series(self, cw, namespace: str, metric: str, dim_name: str, ids: list[str], days: int,
                       period: int, stats: tuple[str, ...]) -> dict[str, dict[str, list[float]]]:
        """CloudWatch values for one metric of many resources, in batched GetMetricData calls (500 queries each)
        instead of one GetMetricStatistics call per resource. Returns {resource id: {stat: [values]}}; a resource
        CloudWatch has no datapoints for maps to empty lists."""
        out: dict[str, dict[str, list[float]]] = {i: {s: [] for s in stats} for i in ids}
        per_call = 500 // len(stats)
        for start in range(0, len(ids), per_call):
            chunk = ids[start:start + per_call]
            queries, owner = [], {}
            for n, rid in enumerate(chunk):
                for stat in stats:
                    qid = f"q{n}_{stat.lower()}"
                    owner[qid] = (rid, stat)
                    queries.append({"Id": qid, "ReturnData": True, "MetricStat": {
                        "Metric": {"Namespace": namespace, "MetricName": metric,
                                   "Dimensions": [{"Name": dim_name, "Value": rid}]},
                        "Period": period, "Stat": stat}})
            token: str | None = None
            while True:
                kw: dict[str, Any] = {"MetricDataQueries": queries, "StartTime": self.now - timedelta(days=days),
                                      "EndTime": self.now}
                if token:
                    kw["NextToken"] = token
                try:
                    resp = cw.get_metric_data(**kw)
                except Exception as exc:  # noqa: BLE001
                    if getattr(exc, "response", {}).get("Error", {}).get("Code") not in _ACCESS_DENIED:
                        raise
                    # A read-only role deployed before v0.14 lacks cloudwatch:GetMetricData: keep working, one
                    # GetMetricStatistics call per resource, until the role gains the action.
                    return self._metric_series_legacy(cw, namespace, metric, dim_name, ids, days, period, stats)
                for r in resp.get("MetricDataResults", []):
                    rid, stat = owner[r["Id"]]
                    out[rid][stat] += r.get("Values", [])
                token = resp.get("NextToken")
                if not token:
                    break
        return out

    def _metric_series_legacy(self, cw, namespace: str, metric: str, dim_name: str, ids: list[str], days: int,
                              period: int, stats: tuple[str, ...]) -> dict[str, dict[str, list[float]]]:
        out: dict[str, dict[str, list[float]]] = {}
        for rid in ids:
            points = cw.get_metric_statistics(
                Namespace=namespace, MetricName=metric, Dimensions=[{"Name": dim_name, "Value": rid}],
                StartTime=self.now - timedelta(days=days), EndTime=self.now, Period=period,
                Statistics=list(stats)).get("Datapoints", [])
            out[rid] = {s: [p[s] for p in points] for s in stats}
        return out

    def _avg_max_metrics(self, cw, namespace: str, metric: str, dim_name: str, ids: list[str], days: int,
                         ) -> dict[str, tuple[float | None, float | None]]:
        """Batched `_avg_metric`: {id: (average, maximum)} over 6-hour periods, (None, None) without data."""
        series = self._metric_series(cw, namespace, metric, dim_name, ids, days, 3600 * 6, ("Average", "Maximum"))
        out: dict[str, tuple[float | None, float | None]] = {}
        for rid, s in series.items():
            avgs, maxs = s["Average"], s["Maximum"]
            out[rid] = ((round(sum(avgs) / len(avgs), 2), round(max(maxs), 2)) if avgs and maxs else (None, None))
        return out

    def _sum_metrics(self, cw, namespace: str, metric: str, dim_name: str, ids: list[str], days: int,
                     ) -> dict[str, float | None]:
        """Batched `_sum_metric`: {id: total over the lookback, or None when CloudWatch has no datapoints}."""
        series = self._metric_series(cw, namespace, metric, dim_name, ids, days, 86400, ("Sum",))
        return {rid: (float(sum(s["Sum"])) if s["Sum"] else None) for rid, s in series.items()}

    def _check(self, label: str, fn: Callable[..., list[Finding]], *args) -> list[Finding]:
        """Run one check; an API error is recorded (and never loses the other checks' findings).
        The account counts as partly scanned, so its stored findings are not marked resolved on this run."""
        try:
            return fn(*args)
        except Exception as exc:  # noqa: BLE001
            self._note_failure(label, self.account, exc)
            return []

    # -- savings ---------------------------------------------------------------
    def find_cost_savings(self) -> list[Finding]:
        if self.multi:
            return self._fan_out("find_cost_savings")
        out: list[Finding] = []
        for region in self.regions:
            out += self._unattached_volumes(region)
            out += self._unassociated_ips(region)
            out += self._old_snapshots(region)
            out += self._instances(region)
            out += self._idle_rds(region)
            out += self._check(f"idle NAT gateways ({region})", self._idle_nat_gateways, region)
            out += self._check(f"idle load balancers ({region})", self._idle_load_balancers, region)
            out += self._check(f"gp2 volumes ({region})", self._gp2_volumes, region)
            out += self._check(f"log group retention ({region})", self._log_groups_no_retention, region)
        out += self._check("s3 buckets", self._s3_buckets)   # S3 is global: once per account, not per region
        return out

    def _unattached_volumes(self, region: str) -> list[Finding]:
        ec2 = self._client("ec2", region)
        out = []
        for page in ec2.get_paginator("describe_volumes").paginate(
                Filters=[{"Name": "status", "Values": ["available"]}]):
            for v in page["Volumes"]:
                cost = aws_ebs_monthly(v["Size"], v.get("VolumeType", "gp3"))
                age = round(_age_days(v.get("CreateTime"), self.now))
                out.append(self._f(
                    region, category=Category.SAVINGS, check="unattached_volume", resource_type="ebs_volume",
                    resource_id=v["VolumeId"],
                    title=f"{v['Size']} GiB {v.get('VolumeType', '')} volume is not attached to any instance",
                    severity=Severity.MEDIUM if cost >= 20 else Severity.LOW,
                    est_monthly_cost_usd=cost,
                    evidence={"size_gb": v["Size"], "type": v.get("VolumeType"), "age_days": age},
                    recommendation=f"Snapshot if needed, then: aws ec2 delete-volume --volume-id {v['VolumeId']}"
                                   f" --region {region}",
                    tags=_tags(v.get("Tags"))))
        return out

    def _unassociated_ips(self, region: str) -> list[Finding]:
        ec2 = self._client("ec2", region)
        out = []
        for a in ec2.describe_addresses().get("Addresses", []):
            if a.get("AssociationId") or a.get("InstanceId") or a.get("NetworkInterfaceId"):
                continue
            alloc = a.get("AllocationId", a.get("PublicIp"))
            out.append(self._f(
                region, category=Category.SAVINGS, check="unassociated_ip", resource_type="elastic_ip",
                resource_id=alloc, title=f"Elastic IP {a.get('PublicIp')} is not associated",
                severity=Severity.LOW, est_monthly_cost_usd=round(AWS["eip_hour"] * HOURS_PER_MONTH, 2),
                evidence={"public_ip": a.get("PublicIp")},
                recommendation=f"aws ec2 release-address --allocation-id {alloc} --region {region}",
                tags=_tags(a.get("Tags"))))
        return out

    def _old_snapshots(self, region: str) -> list[Finding]:
        ec2 = self._client("ec2", region)
        max_age = self.policy.savings.snapshot_max_age_days
        out = []
        for page in ec2.get_paginator("describe_snapshots").paginate(OwnerIds=["self"]):
            for s in page["Snapshots"]:
                age = _age_days(s.get("StartTime"), self.now)
                if age < max_age:
                    continue
                out.append(self._f(
                    region, category=Category.SAVINGS, check="old_snapshot", resource_type="ebs_snapshot",
                    resource_id=s["SnapshotId"],
                    title=f"{s['VolumeSize']} GiB snapshot is {int(age)} days old (retention policy: {max_age} days)",
                    severity=Severity.LOW,
                    est_monthly_cost_usd=round(s["VolumeSize"] * AWS["snapshot_gb_month"], 2),
                    evidence={"size_gb": s["VolumeSize"], "age_days": int(age),
                              "description": s.get("Description", "")[:120]},
                    recommendation="Confirm retention need; move to archive tier or delete: "
                                   f"aws ec2 delete-snapshot --snapshot-id {s['SnapshotId']} --region {region}",
                    tags=_tags(s.get("Tags"))))
        return out

    def _instances(self, region: str) -> list[Finding]:
        ec2 = self._client("ec2", region)
        cw = self._client("cloudwatch", region)
        wp = self.policy.savings
        rows: list[tuple[dict, str, dict]] = []     # (instance, state, tags): only running and stopped matter
        for page in ec2.get_paginator("describe_instances").paginate():
            for r in page["Reservations"]:
                for i in r["Instances"]:
                    state = i.get("State", {}).get("Name")
                    if state in ("running", "stopped"):
                        rows.append((i, state, _tags(i.get("Tags"))))
        # One batched CloudWatch query for every running instance and one batched DescribeVolumes for every
        # stopped one, never a call per instance: the API calls of a scan must not grow with the instance count.
        running = [i["InstanceId"] for i, state, _ in rows if state == "running"]
        cpu = self._avg_max_metrics(cw, "AWS/EC2", "CPUUtilization", "InstanceId", running, wp.idle_lookback_days)
        stopped_old = {i["InstanceId"]: [m["Ebs"]["VolumeId"] for m in i.get("BlockDeviceMappings", [])
                                         if "Ebs" in m]
                       for i, state, _ in rows
                       if state == "stopped" and _age_days(i.get("LaunchTime"), self.now) >= wp.stopped_instance_days}
        all_vols = sorted({v for vs in stopped_old.values() for v in vs})
        volumes: dict[str, dict] = {}
        for k in range(0, len(all_vols), 200):
            for v in ec2.describe_volumes(VolumeIds=all_vols[k:k + 200])["Volumes"]:
                volumes[v["VolumeId"]] = v
        out = []
        for i, state, tags in rows:
            iid, itype = i["InstanceId"], i.get("InstanceType", "unknown")
            if state == "running":
                avg, mx = cpu[iid]
                if avg is None or avg >= wp.idle_cpu_percent:
                    continue
                cost = aws_ec2_monthly(itype)
                out.append(self._f(
                    region, category=Category.SAVINGS, check="idle_instance", resource_type="ec2_instance",
                    resource_id=iid,
                    title=f"{itype} averaging {avg}% CPU over {wp.idle_lookback_days} days",
                    severity=Severity.HIGH if cost >= 100 else Severity.MEDIUM,
                    est_monthly_cost_usd=cost,
                    evidence={"instance_type": itype, "avg_cpu": avg, "max_cpu": mx,
                              "lookback_days": wp.idle_lookback_days, "name": tags.get("Name")},
                    recommendation=f"Stop or right-size: aws ec2 stop-instances --instance-ids {iid}"
                                   f" --region {region}",
                    tags=tags))
            elif iid in stopped_old:
                stopped_days = _age_days(i.get("LaunchTime"), self.now)
                vol_ids = stopped_old[iid]
                cost = sum(aws_ebs_monthly(volumes[v]["Size"], volumes[v].get("VolumeType", "gp3"))
                           for v in vol_ids if v in volumes)
                out.append(self._f(
                    region, category=Category.SAVINGS, check="stopped_instance",
                    resource_type="ec2_instance", resource_id=iid,
                    title=f"{itype} stopped for {int(stopped_days)}+ days; its disks still bill",
                    severity=Severity.LOW, est_monthly_cost_usd=round(cost, 2),
                    evidence={"instance_type": itype, "stopped_days_at_least": int(stopped_days),
                              "volumes": vol_ids},
                    recommendation="Create an AMI if needed, then terminate the instance.",
                    tags=tags))
        return out

    def _idle_rds(self, region: str) -> list[Finding]:
        rds = self._client("rds", region)
        cw = self._client("cloudwatch", region)
        days = self.policy.savings.idle_lookback_days
        out = []
        try:
            dbs = [d for page in rds.get_paginator("describe_db_instances").paginate()
                   for d in page.get("DBInstances", [])]
        except Exception:  # noqa: BLE001
            return out
        live = [db for db in dbs if db.get("DBInstanceStatus") == "available"]
        conns = self._avg_max_metrics(cw, "AWS/RDS", "DatabaseConnections", "DBInstanceIdentifier",
                                      [db["DBInstanceIdentifier"] for db in live], days)
        for db in live:
            dbid = db["DBInstanceIdentifier"]
            mx = conns[dbid][1]
            if mx is None or mx > 0:
                continue
            cls, storage = db.get("DBInstanceClass", ""), db.get("AllocatedStorage", 0)
            tags = _tags(db.get("TagList"))
            out.append(self._f(
                region, category=Category.SAVINGS, check="idle_database", resource_type="rds_instance",
                resource_id=dbid, title=f"RDS {cls} had 0 connections for {days} days",
                severity=Severity.HIGH, est_monthly_cost_usd=aws_rds_monthly(cls, storage),
                evidence={"instance_class": cls, "max_connections": mx, "storage_gb": storage},
                recommendation=f"Final snapshot + delete: aws rds delete-db-instance --db-instance-identifier "
                               f"{dbid} --final-db-snapshot-identifier {dbid}-final --region {region}",
                tags=tags))
        return out

    # -- top cost drivers (v0.12) -----------------------------------------------
    def _idle_nat_gateways(self, region: str) -> list[Finding]:
        ec2 = self._client("ec2", region)
        cw = self._client("cloudwatch", region)
        days = self.policy.savings.idle_lookback_days
        out = []
        nats = [n for page in ec2.get_paginator("describe_nat_gateways").paginate(
                Filter=[{"Name": "state", "Values": ["available"]}]) for n in page.get("NatGateways", [])]
        ids = [n["NatGatewayId"] for n in nats]
        sent_by = self._sum_metrics(cw, "AWS/NATGateway", "BytesOutToDestination", "NatGatewayId", ids, days)
        received_by = self._sum_metrics(cw, "AWS/NATGateway", "BytesInFromSource", "NatGatewayId", ids, days)
        for ngw in nats:
            nid = ngw["NatGatewayId"]
            sent, received = sent_by[nid], received_by[nid]
            seen = [v for v in (sent, received) if v is not None]
            if not seen:
                if _age_days(ngw.get("CreateTime"), self.now) < days:
                    continue          # no data yet: too new to call idle
            elif sum(seen) > IDLE_NAT_BYTES:
                continue
            cost = aws_nat_gateway_monthly()
            out.append(self._f(
                region, category=Category.SAVINGS, check="idle_nat_gateway", resource_type="nat_gateway",
                resource_id=nid, title=f"NAT gateway moved almost no data in {days} days",
                severity=Severity.MEDIUM if cost >= 20 else Severity.LOW, est_monthly_cost_usd=cost,
                evidence={"lookback_days": days, "bytes_out_to_destination": sent or 0,
                          "bytes_in_from_source": received or 0, "vpc_id": ngw.get("VpcId"),
                          "subnet_id": ngw.get("SubnetId")},
                recommendation="Confirm nothing routes through it, then: aws ec2 delete-nat-gateway "
                               f"--nat-gateway-id {nid} --region {region}",
                tags=_tags(ngw.get("Tags"))))
        return out

    def _idle_load_balancers(self, region: str) -> list[Finding]:
        elb = self._client("elbv2", region)
        cw = self._client("cloudwatch", region)
        days = self.policy.savings.idle_lookback_days
        flagged: list[tuple[dict, dict]] = []
        lbs = [lb for page in elb.get_paginator("describe_load_balancers").paginate()
               for lb in page.get("LoadBalancers", [])
               if lb.get("Type") in IDLE_LB_MAX_COUNT and lb.get("State", {}).get("Code") != "failed"]
        totals: dict[str, float | None] = {}
        for kind, ns, metric in (("application", "AWS/ApplicationELB", "RequestCount"),
                                 ("network", "AWS/NetworkELB", "NewFlowCount")):
            dims = [lb["LoadBalancerArn"].split("loadbalancer/", 1)[-1] for lb in lbs if lb["Type"] == kind]
            totals.update(self._sum_metrics(cw, ns, metric, "LoadBalancer", dims, days))
        for lb in lbs:
            kind = lb["Type"]
            total = totals[lb["LoadBalancerArn"].split("loadbalancer/", 1)[-1]]
            if total is None:
                no_traffic = _age_days(lb.get("CreatedTime"), self.now) >= days
            else:
                no_traffic = total <= IDLE_LB_MAX_COUNT[kind]
            tgs = self._target_groups(elb, lb["LoadBalancerArn"])
            healthy = 0
            for tg in tgs:
                health = elb.describe_target_health(TargetGroupArn=tg["TargetGroupArn"])
                healthy += sum(1 for h in health.get("TargetHealthDescriptions", [])
                               if h.get("TargetHealth", {}).get("State") == "healthy")
            no_targets = bool(tgs) and healthy == 0
            if not (no_traffic or no_targets):
                continue
            reasons = ([f"{'requests' if kind == 'application' else 'new flows'}: "
                        f"{int(total or 0)} in {days} days"] if no_traffic else [])
            reasons += [f"no healthy targets in {len(tgs)} target group(s)"] if no_targets else []
            flagged.append((lb, {"kind": kind, "total": int(total or 0), "reasons": reasons,
                                 "target_groups": len(tgs), "healthy_targets": healthy,
                                 "no_traffic": no_traffic, "no_healthy_targets": no_targets}))
        tags = self._lb_tags(elb, [lb["LoadBalancerArn"] for lb, _ in flagged])
        out = []
        for lb, info in flagged:
            cost = aws_lb_monthly()
            label = "ALB" if info["kind"] == "application" else "NLB"
            out.append(self._f(
                region, category=Category.SAVINGS, check="idle_load_balancer", resource_type="load_balancer",
                resource_id=lb["LoadBalancerName"],
                title=f"{label} {lb['LoadBalancerName']}: " + "; ".join(info["reasons"]),
                severity=Severity.MEDIUM if cost >= 20 else Severity.LOW, est_monthly_cost_usd=cost,
                evidence={"type": info["kind"], "lookback_days": days,
                          "requests_or_new_flows": info["total"], "target_groups": info["target_groups"],
                          "healthy_targets": info["healthy_targets"], "no_traffic": info["no_traffic"],
                          "no_healthy_targets": info["no_healthy_targets"], "arn": lb["LoadBalancerArn"],
                          "dns_name": lb.get("DNSName")},
                recommendation="Confirm nothing uses it, then: aws elbv2 delete-load-balancer "
                               f"--load-balancer-arn {lb['LoadBalancerArn']} --region {region}",
                tags=tags.get(lb["LoadBalancerArn"], {})))
        return out

    @staticmethod
    def _target_groups(elb, lb_arn: str) -> list[dict]:
        try:
            return elb.describe_target_groups(LoadBalancerArn=lb_arn).get("TargetGroups", [])
        except Exception as exc:  # noqa: BLE001
            if getattr(exc, "response", {}).get("Error", {}).get("Code") == "TargetGroupNotFound":
                return []     # a load balancer with no target groups (some emulators answer with an error)
            raise

    @staticmethod
    def _lb_tags(elb, arns: list[str]) -> dict[str, dict[str, str]]:
        out: dict[str, dict[str, str]] = {}
        for i in range(0, len(arns), 20):
            try:
                for d in elb.describe_tags(ResourceArns=arns[i:i + 20]).get("TagDescriptions", []):
                    out[d["ResourceArn"]] = _tags(d.get("Tags"))
            except Exception:  # noqa: BLE001  tags only feed ignore and owner rules
                pass
        return out

    def _gp2_volumes(self, region: str) -> list[Finding]:
        ec2 = self._client("ec2", region)
        out = []
        for page in ec2.get_paginator("describe_volumes").paginate(
                Filters=[{"Name": "volume-type", "Values": ["gp2"]},
                         # available volumes are already covered by unattached_volume;
                         # counting them here too would double the savings total
                         {"Name": "status", "Values": ["in-use"]}]):
            for v in page["Volumes"]:
                size, vid = v["Size"], v["VolumeId"]
                saving = aws_gp2_to_gp3_savings(size)
                if saving <= 0:
                    continue
                extra = gp3_extra_iops(size)
                attached = [a["InstanceId"] for a in v.get("Attachments", []) if a.get("InstanceId")]
                out.append(self._f(
                    region, category=Category.SAVINGS, check="gp2_to_gp3", resource_type="ebs_volume",
                    resource_id=vid, title=f"{size} GiB gp2 volume would cost less as gp3",
                    severity=Severity.LOW, est_monthly_cost_usd=saving,
                    evidence={"size_gb": size, "state": v.get("State"), "attached_to": attached,
                              "gp2_baseline_iops": gp2_baseline_iops(size), "gp3_extra_iops_to_provision": extra,
                              "approved_fix": "gp2_to_gp3 (non-destructive, online, no detach)"},
                    recommendation=(f"aws ec2 modify-volume --volume-id {vid} --volume-type gp3"
                                    + (f" --iops {gp2_baseline_iops(size)}" if extra else "")
                                    + f" --region {region}  (online change; or propose_fix for a person to approve)"),
                    tags=_tags(v.get("Tags"))))
        return out

    def _log_groups_no_retention(self, region: str) -> list[Finding]:
        logs = self._client("logs", region)
        groups = [g for page in logs.get_paginator("describe_log_groups").paginate()
                  for g in page.get("logGroups", [])
                  if g.get("retentionInDays") is None and g.get("storedBytes", 0) > 0]
        out = []
        for g in sorted(groups, key=lambda g: g["storedBytes"], reverse=True):
            cost = aws_log_storage_monthly(g["storedBytes"])
            name = g["logGroupName"]
            out.append(self._f(
                region, category=Category.SAVINGS, check="log_group_no_retention", resource_type="log_group",
                resource_id=name,
                title=f"Log group keeps logs forever ({g['storedBytes'] / 1024**3:.1f} GiB stored)",
                severity=Severity.MEDIUM if cost >= 20 else Severity.LOW, est_monthly_cost_usd=cost,
                evidence={"stored_bytes": g["storedBytes"], "stored_gb": round(g["storedBytes"] / 1024**3, 2),
                          "retention_days": None},
                recommendation=f"aws logs put-retention-policy --log-group-name {name} --retention-in-days 30"
                               f" --region {region}  (pick the period your compliance needs)",
                tags={}))
        return out

    def _s3_buckets(self) -> list[Finding]:
        s3 = self._client("s3", self.regions[0])
        out: list[Finding] = []
        for b in s3.list_buckets().get("Buckets", []):
            name = b["Name"]
            try:
                loc = s3.get_bucket_location(Bucket=name).get("LocationConstraint") or "us-east-1"
                region = "eu-west-1" if loc == "EU" else loc
                out += self._s3_bucket(name, region)
            except Exception as exc:  # noqa: BLE001  one bucket (access denied, deleted meanwhile) is skipped
                self._note_failure(f"s3 bucket {name}", None, exc)
        return out

    def _s3_bucket(self, name: str, region: str) -> list[Finding]:
        from botocore.exceptions import ClientError

        c = self._client("s3", region)
        found: list[tuple[str, str, float, dict, str]] = []   # check, title, cost, evidence, recommendation
        try:
            c.get_bucket_lifecycle_configuration(Bucket=name)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "NoSuchLifecycleConfiguration":
                raise
            size = self._bucket_standard_bytes(name, region)
            found.append((
                "s3_no_lifecycle",
                "Bucket has no lifecycle rules" + (f" ({size / 1024**3:.1f} GiB in Standard)" if size else ""),
                aws_s3_storage_monthly(size or 0),
                {"standard_storage_bytes": size, "basis": "current S3 Standard storage cost of the bucket"},
                "Add rules to move cold data to cheaper tiers or expire it: aws s3api "
                f"put-bucket-lifecycle-configuration --bucket {name} --lifecycle-configuration file://rules.json"))
        stale, part_bytes = self._stale_multipart(c, name)
        if stale:
            found.append((
                "s3_incomplete_multipart",
                f"{len(stale)} incomplete multipart upload(s) older than {MULTIPART_MIN_AGE_DAYS} days "
                f"({part_bytes / 1024**3:.2f} GiB of parts)",
                aws_s3_storage_monthly(part_bytes),
                {"uploads": len(stale), "part_bytes": part_bytes, "oldest_days": max(a for a, _ in stale),
                 "sample_keys": [k for _, k in stale[:3]]},
                "Add a lifecycle rule with AbortIncompleteMultipartUpload (DaysAfterInitiation: 7), or abort them: "
                f"aws s3api abort-multipart-upload --bucket {name} --key <key> --upload-id <id>"))
        if not found:
            return []
        tags = self._bucket_tags(c, name)
        return [self._f(region, category=Category.SAVINGS, check=chk, resource_type="s3_bucket", resource_id=name,
                        title=title, severity=Severity.LOW, est_monthly_cost_usd=cost,
                        evidence={"region": region, **ev}, recommendation=rec, tags=tags)
                for chk, title, cost, ev, rec in found]

    def _bucket_standard_bytes(self, name: str, region: str) -> int | None:
        pts = self._client("cloudwatch", region).get_metric_statistics(
            Namespace="AWS/S3", MetricName="BucketSizeBytes", StartTime=self.now - timedelta(days=3),
            EndTime=self.now, Period=86400, Statistics=["Maximum"],
            Dimensions=[{"Name": "BucketName", "Value": name},
                        {"Name": "StorageType", "Value": "StandardStorage"}]).get("Datapoints", [])
        return int(max(p["Maximum"] for p in pts)) if pts else None

    def _stale_multipart(self, c, name: str) -> tuple[list[tuple[int, str]], int]:
        """(age in days, key) of uploads older than MULTIPART_MIN_AGE_DAYS, and the bytes their parts hold."""
        stale: list[tuple[int, str, str]] = []
        for page in c.get_paginator("list_multipart_uploads").paginate(Bucket=name):
            for u in page.get("Uploads", []):
                age = _age_days(u.get("Initiated"), self.now)
                if age >= MULTIPART_MIN_AGE_DAYS:
                    stale.append((int(age), u["Key"], u["UploadId"]))
        total = 0
        for _, key, upload_id in stale[:MULTIPART_MAX_UPLOADS]:
            for page in c.get_paginator("list_parts").paginate(Bucket=name, Key=key, UploadId=upload_id):
                total += sum(p.get("Size", 0) for p in page.get("Parts", []))
        return [(a, k) for a, k, _ in stale], total

    @staticmethod
    def _bucket_tags(c, name: str) -> dict[str, str]:
        try:
            return _tags(c.get_bucket_tagging(Bucket=name).get("TagSet"))
        except Exception:  # noqa: BLE001  no tags (NoSuchTagSet) or not allowed: tags only feed ignore/owner rules
            return {}


    # -- ownership -------------------------------------------------------------
    def list_resources(self) -> list[Finding]:
        if self.multi:
            return self._fan_out("list_resources")
        out = []
        for region in self.regions:
            ec2 = self._client("ec2", region)
            for page in ec2.get_paginator("describe_instances").paginate():
                for r in page["Reservations"]:
                    for i in r["Instances"]:
                        if i.get("State", {}).get("Name") == "terminated":
                            continue
                        out.append(self._f(region, category=Category.OWNERSHIP, check="resource",
                                           resource_type="ec2_instance", resource_id=i["InstanceId"],
                                           title="", tags=_tags(i.get("Tags"))))
            for page in ec2.get_paginator("describe_volumes").paginate():
                for v in page["Volumes"]:
                    out.append(self._f(region, category=Category.OWNERSHIP, check="resource",
                                       resource_type="ebs_volume", resource_id=v["VolumeId"], title="",
                                       tags=_tags(v.get("Tags"))))
        return out

    # -- incidents -----------------------------------------------------------
    def find_incidents(self) -> list[Finding]:
        if self.multi:
            return self._fan_out("find_incidents")
        out: list[Finding] = []
        for region in self.regions:
            out += self._alarms(region)
            out += self._log_spikes(region)
        return out

    def _alarms(self, region: str) -> list[Finding]:
        cw = self._client("cloudwatch", region)
        out = []
        for page in cw.get_paginator("describe_alarms").paginate(StateValue="ALARM"):
            for a in page.get("MetricAlarms", []):
                name = a["AlarmName"]
                tags: dict[str, str] = {}
                try:
                    tags = _tags(cw.list_tags_for_resource(ResourceARN=a["AlarmArn"]).get("Tags"))
                except Exception:  # noqa: BLE001
                    pass
                out.append(self._f(
                    region, category=Category.INCIDENT, check="alarm_firing", resource_type="cloudwatch_alarm",
                    resource_id=name, title=f"Alarm {name} is in ALARM",
                    severity=Severity.CRITICAL if "crit" in name.lower() else Severity.HIGH,
                    evidence={"metric": a.get("MetricName"), "namespace": a.get("Namespace"),
                              "threshold": a.get("Threshold"), "reason": a.get("StateReason", "")[:300],
                              "since": str(a.get("StateUpdatedTimestamp", ""))},
                    recommendation="Check what changed right before the alarm (infralens what_changed).",
                    tags=tags))
        return out

    def _log_spikes(self, region: str) -> list[Finding]:
        logs = self._client("logs", region)
        ip = self.policy.incidents
        groups = self.options.get("log_groups")
        if not groups:
            groups = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate()
                      for g in page.get("logGroups", [])][: int(self.options.get("max_log_groups", 25))]
        now_ms = int(self.now.timestamp() * 1000)
        recent_start = now_ms - ip.log_window_minutes * 60_000
        base_start = now_ms - ip.log_baseline_hours * 3_600_000
        # For simple "?TERM ?TERM" patterns, re-check locally (cheap, and robust to emulators).
        terms = [t[1:] for t in ip.error_pattern.split() if t.startswith("?")]
        out = []
        for g in groups:
            recent, baseline, samples = 0, 0, []
            first_ts: int | None = None
            kwargs = {"logGroupName": g, "startTime": base_start, "endTime": now_ms,
                      "filterPattern": ip.error_pattern}
            try:
                for page in logs.get_paginator("filter_log_events").paginate(**kwargs):
                    for e in page.get("events", []):
                        if terms and not any(t in e["message"] for t in terms):
                            continue
                        if e["timestamp"] >= recent_start:
                            recent += 1
                            first_ts = e["timestamp"] if first_ts is None else min(first_ts, e["timestamp"])
                            if len(samples) < 5 and e["message"][:200] not in samples:
                                samples.append(e["message"][:200])
                        else:
                            baseline += 1
            except Exception:  # noqa: BLE001
                continue
            base_hours = max(ip.log_baseline_hours - ip.log_window_minutes / 60, 1)
            base_rate = baseline / base_hours                     # errors per hour, before the window
            recent_rate = recent / (ip.log_window_minutes / 60)
            ratio = recent_rate / base_rate if base_rate > 0 else float("inf") if recent else 0
            if recent < ip.min_errors or ratio < ip.error_spike_ratio:
                continue
            ratio_txt = (f"new: none in the previous {ip.log_baseline_hours}h" if ratio == float("inf")
                         else f"{ratio:.1f}x baseline")
            out.append(self._f(
                region, category=Category.INCIDENT, check="log_error_spike", resource_type="log_group",
                resource_id=g, title=f"{g}: {recent} errors in last {ip.log_window_minutes} min ({ratio_txt})",
                severity=Severity.CRITICAL if ratio >= 10 else Severity.HIGH,
                evidence={"recent_errors": recent, "recent_window_min": ip.log_window_minutes,
                          "baseline_per_hour": round(base_rate, 1),
                          "ratio": None if ratio == float("inf") else round(ratio, 1),
                          "started_at": datetime.fromtimestamp(first_ts / 1000, tz=self.now.tzinfo).isoformat()
                          if first_ts else None,
                          "top_messages": samples},
                recommendation="Look at what changed just before started_at; consider rollback.",
                tags={"service": g.rstrip("/").split("/")[-1]}))
        return out

    def _search_logs_for_account(self, query: str, minutes: int, source: str | None) -> list[dict]:
        return [{**r, "account": self.account} for r in self.search_logs(query, minutes, source)]

    # -- changes -------------------------------------------------------------
    def recent_changes(self, since: datetime) -> list[Change]:
        if self.multi:
            return sorted(self._fan_out("recent_changes", since), key=lambda c: c.at, reverse=True)
        out: list[Change] = []
        noise_sources = NOISE_EVENT_SOURCES | set(self.options.get("ignore_change_sources") or [])
        for region in self.regions:
            ct = self._client("cloudtrail", region)
            try:
                pages = ct.get_paginator("lookup_events").paginate(
                    LookupAttributes=[{"AttributeKey": "ReadOnly", "AttributeValue": "false"}],
                    StartTime=since, EndTime=self.now, PaginationConfig={"MaxItems": 200})
                for page in pages:
                    for e in page.get("Events", []):
                        detail = _event_detail(e)
                        if (e.get("EventName") in NOISE_EVENT_NAMES
                                or (e.get("EventSource") or detail.get("eventSource")) in noise_sources):
                            continue
                        names = [r.get("ResourceName", "") for r in e.get("Resources", [])[:3]]
                        names = [n for n in names if n] or _request_names(detail)
                        out.append(Change(cloud="aws", account=self.account, account_name=self.account_name,
                                          region=region, at=e["EventTime"], actor=_actor(e, detail),
                                          action=e.get("EventName", ""), resource=", ".join(names),
                                          source="cloudtrail"))
            except Exception:  # noqa: BLE001
                continue
        return sorted(out, key=lambda c: c.at, reverse=True)

    # -- inventory for the cloud exit report -----------------------------------
    def inventory(self) -> tuple[list[dict], list[str]]:
        if self.multi:
            return self._multi_inventory()
        items: list[dict] = []
        notes: list[str] = []

        def add(region, rtype, rid, **kw):
            items.append({"cloud": "aws", "region": region, "resource_type": rtype, "resource_id": rid, **kw})

        def safe(label, fn):
            try:
                fn()
            except Exception as exc:  # noqa: BLE001 - one service must not break the report
                code = getattr(exc, "response", {}).get("Error", {}).get("Code", type(exc).__name__)
                notes.append(f"{label}: {code}")

        for region in self.regions:
            ec2 = self._client("ec2", region)

            def instances(ec2=ec2, region=region):
                for page in ec2.get_paginator("describe_instances").paginate():
                    for res in page["Reservations"]:
                        for i in res["Instances"]:
                            if i["State"]["Name"] != "terminated":
                                add(region, "ec2_instance", i["InstanceId"], engine=i.get("InstanceType"))

            def volumes(ec2=ec2, region=region):
                for page in ec2.get_paginator("describe_volumes").paginate():
                    for v in page["Volumes"]:
                        add(region, "ebs_volume", v["VolumeId"], size_gb=float(v.get("Size", 0)))

            def rds(region=region):
                c = self._client("rds", region)
                for d in c.describe_db_instances().get("DBInstances", []):
                    if d.get("DBClusterIdentifier"):
                        continue  # counted with its cluster
                    add(region, "rds_instance", d["DBInstanceIdentifier"], engine=d.get("Engine"),
                        size_gb=float(d.get("AllocatedStorage") or 0))
                for cl in c.describe_db_clusters().get("DBClusters", []):
                    add(region, "rds_cluster", cl["DBClusterIdentifier"], engine=cl.get("Engine"),
                        size_gb=float(cl.get("AllocatedStorage") or 0))

            def dynamodb(region=region):
                c = self._client("dynamodb", region)
                for page in c.get_paginator("list_tables").paginate():
                    for t in page["TableNames"]:
                        size = c.describe_table(TableName=t)["Table"].get("TableSizeBytes", 0)
                        add(region, "dynamodb_table", t, size_gb=round(size / 1e9, 3))

            def simple(service, rtype, call, key, id_key=None, region=region, **kw):
                def run():
                    resp = getattr(self._client(service, region), call)(**kw)
                    for x in resp.get(key, []) or []:
                        add(region, rtype, x[id_key] if id_key else x)
                return run

            def elasticache(region=region):
                c = self._client("elasticache", region)
                for x in c.describe_cache_clusters().get("CacheClusters", []):
                    add(region, "elasticache_cluster", x["CacheClusterId"], engine=x.get("Engine"))

            safe(f"ec2 instances ({region})", instances)
            safe(f"ebs volumes ({region})", volumes)
            safe(f"rds ({region})", rds)
            safe(f"dynamodb ({region})", dynamodb)
            safe(f"elasticache ({region})", elasticache)
            def lambdas(region=region):
                # Account settings give the count without reading function configs (which hold env vars).
                n = self._client("lambda", region).get_account_settings()["AccountUsage"].get("FunctionCount", 0)
                if n:
                    add(region, "lambda_function", f"{n} functions in {region}", count=int(n))

            safe(f"lambda ({region})", lambdas)
            safe(f"sqs ({region})", simple("sqs", "sqs_queue", "list_queues", "QueueUrls"))
            safe(f"sns ({region})", simple("sns", "sns_topic", "list_topics", "Topics", "TopicArn"))
            safe(f"kinesis ({region})", simple("kinesis", "kinesis_stream", "list_streams", "StreamNames"))
            safe(f"eks ({region})", simple("eks", "eks_cluster", "list_clusters", "clusters"))
            safe(f"ecs ({region})", simple("ecs", "ecs_cluster", "list_clusters", "clusterArns"))
            safe(f"step functions ({region})", simple("stepfunctions", "stepfunctions_state_machine",
                                                      "list_state_machines", "stateMachines", "stateMachineArn"))
            safe(f"api gateway ({region})", simple("apigatewayv2", "apigateway_api", "get_apis", "Items",
                                                   "ApiId"))
            safe(f"cognito ({region})", simple("cognito-idp", "cognito_user_pool", "list_user_pools",
                                               "UserPools", "Id", MaxResults=60))

        def s3():
            c = self._client("s3", self.regions[0])
            cw_by_region: dict[str, Any] = {}
            for b in c.list_buckets().get("Buckets", []):
                name = b["Name"]
                try:
                    region = c.get_bucket_location(Bucket=name).get("LocationConstraint") or "us-east-1"
                except Exception:  # noqa: BLE001
                    region = self.regions[0]
                cw = cw_by_region.setdefault(region, self._client("cloudwatch", region))
                pts = cw.get_metric_statistics(
                    Namespace="AWS/S3", MetricName="BucketSizeBytes", StartTime=self.now - timedelta(days=3),
                    EndTime=self.now, Period=86400, Statistics=["Maximum"],
                    Dimensions=[{"Name": "BucketName", "Value": name},
                                {"Name": "StorageType", "Value": "StandardStorage"}]).get("Datapoints", [])
                size = max((p["Maximum"] for p in pts), default=None)
                add(region, "s3_bucket", name, size_gb=round(size / 1e9, 3) if size is not None else None)

        safe("s3", s3)
        return items, notes

    def _multi_inventory(self) -> tuple[list[dict], list[str]]:
        results = self._fan_out("_inventory_for_account")
        errs, _ = self.drain_errors()
        items = [r for r in results if isinstance(r, dict)]
        return items, errs + [r for r in results if isinstance(r, str)]

    def _inventory_for_account(self) -> list:
        items, notes = self.inventory()
        label = self.account if not self.account_name or self.account_name == self.account \
            else f"{self.account} ({self.account_name})"
        return [{**i, "account": self.account} for i in items] + [f"{label}: {n}" for n in notes]

    def search_logs(self, query: str, minutes: int = 60, source: str | None = None) -> list[dict]:
        if self.multi:
            return self._fan_out("_search_logs_for_account", query, minutes, source)[:100]
        out = []
        now_ms = int(self.now.timestamp() * 1000)
        for region in self.regions:
            logs = self._client("logs", region)
            groups = [source] if source else self.options.get("log_groups") or [
                g["logGroupName"] for g in logs.describe_log_groups(limit=10).get("logGroups", [])]
            for g in groups:
                try:
                    resp = logs.filter_log_events(logGroupName=g, startTime=now_ms - minutes * 60_000,
                                                  endTime=now_ms, filterPattern=f'"{query}"' if query != "*"
                                                  else "", limit=50)
                except Exception:  # noqa: BLE001
                    continue
                out += [{"source": g, "region": region, "message": e["message"][:500]}
                        for e in resp.get("events", [])]
        return out[:100]
