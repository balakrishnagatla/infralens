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
from .pricing import AWS, HOURS_PER_MONTH, aws_ebs_monthly, aws_ec2_monthly, aws_rds_monthly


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
            aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"], region_name=self.regions[0])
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
                return getattr(self._child(t), method)(*args)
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
        out = []
        for page in ec2.get_paginator("describe_instances").paginate():
            for r in page["Reservations"]:
                for i in r["Instances"]:
                    iid, itype = i["InstanceId"], i.get("InstanceType", "unknown")
                    state = i.get("State", {}).get("Name")
                    tags = _tags(i.get("Tags"))
                    if state == "running":
                        avg, mx = self._avg_metric(
                            cw, "AWS/EC2", "CPUUtilization", [{"Name": "InstanceId", "Value": iid}],
                            wp.idle_lookback_days)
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
                    elif state == "stopped":
                        launched = i.get("LaunchTime")
                        stopped_days = _age_days(launched, self.now)
                        if stopped_days < wp.stopped_instance_days:
                            continue
                        vol_ids = [m["Ebs"]["VolumeId"] for m in i.get("BlockDeviceMappings", []) if "Ebs" in m]
                        cost = 0.0
                        if vol_ids:
                            for v in ec2.describe_volumes(VolumeIds=vol_ids)["Volumes"]:
                                cost += aws_ebs_monthly(v["Size"], v.get("VolumeType", "gp3"))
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
            dbs = rds.describe_db_instances().get("DBInstances", [])
        except Exception:  # noqa: BLE001
            return out
        for db in dbs:
            if db.get("DBInstanceStatus") != "available":
                continue
            dbid = db["DBInstanceIdentifier"]
            _, mx = self._avg_metric(cw, "AWS/RDS", "DatabaseConnections",
                                     [{"Name": "DBInstanceIdentifier", "Value": dbid}], days, "Average")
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
