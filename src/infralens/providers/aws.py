"""AWS provider (read-only). Needs only the IAM permissions in the aws-readonly-role module (infralens-modules).

Works against real AWS, LocalStack (set AWS_ENDPOINT_URL) and moto (tests).
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta
from typing import Any

from ..models import Category, Change, Finding, Severity, utcnow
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


class AWSProvider(Provider):
    name = "aws"

    def __init__(self, policy, session: Any = None, now: datetime | None = None):
        super().__init__(policy)
        import boto3  # lazy: only needed when the AWS plugin is enabled

        self.session = session or boto3.session.Session(profile_name=self.options.get("profile"))
        self.regions = self.options.get("regions") or policy.regions
        self.endpoint = self.options.get("endpoint_url") or os.environ.get("AWS_ENDPOINT_URL")
        self.now = now or utcnow()
        self._account: str | None = None

    # -- helpers -------------------------------------------------------------
    def _client(self, service: str, region: str):
        kw = {"region_name": region}
        if self.endpoint:
            kw["endpoint_url"] = self.endpoint
        return self.session.client(service, **kw)

    @property
    def account(self) -> str:
        if self._account is None:
            try:
                self._account = self._client("sts", self.regions[0]).get_caller_identity()["Account"]
            except Exception:  # noqa: BLE001
                self._account = "unknown"
        return self._account

    def _f(self, region: str, **kw) -> Finding:
        return Finding(cloud="aws", account=self.account, region=region, **kw)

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

    # -- changes -------------------------------------------------------------
    def recent_changes(self, since: datetime) -> list[Change]:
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
                        out.append(Change(cloud="aws", account=self.account, region=region,
                                          at=e["EventTime"], actor=_actor(e, detail),
                                          action=e.get("EventName", ""), resource=", ".join(names),
                                          source="cloudtrail"))
            except Exception:  # noqa: BLE001
                continue
        return sorted(out, key=lambda c: c.at, reverse=True)

    def search_logs(self, query: str, minutes: int = 60, source: str | None = None) -> list[dict]:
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
