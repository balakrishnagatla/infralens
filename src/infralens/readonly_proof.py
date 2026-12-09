"""Read-only proof: check what infralens actually did, not what its tool descriptions say.

A tool marked "read-only" is only as read-only as the identity behind it. Two checks back that up:

1. In CI, every AWS API call a full scan makes is recorded and must be a read operation
   (see tests/test_readonly_proof.py). A new check that calls a write API fails the build.
2. On a live account, `infralens prove-readonly` asks CloudTrail for write events made by the
   identities infralens runs as (the read-only role) and exits 1 if there are any.

CloudTrail LookupEvents covers management events only (not S3 object or other data events), keeps
90 days, and can lag by up to about 15 minutes. Writes made through the separate remediation role
used by approved fixes are expected and are not counted, because that role is a different principal.

Matching follows two lessons from the first run on a real account:
- Roles can have a path (``role/managed/AccountFullAccessRole``), so ``role/<name>`` also matches
  ``role/<any path>/<name>``.
- Running infralens from AWS CloudShell makes the shell itself write (CreateSession, PutCredentials,
  SendHeartBeat). Sign-in, STS and CloudShell housekeeping is not an infrastructure change, so it is
  skipped and counted separately; ``include_housekeeping=True`` keeps it.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

# Roles infralens runs as by default (the server, agent and multi-account read-only role names).
DEFAULT_READONLY_PRINCIPALS = ["role/infralens-server-", "role/infralens-agent-", "role/infralens-readonly"]

# Operation name prefixes that only read. Anything else counts as a write.
READ_PREFIXES = ("Describe", "Get", "List", "Lookup", "Filter", "Search", "BatchGet")

# Multi-account scans need two calls that are not Get/List/Describe verbs but change nothing in an account:
# sts:AssumeRole (issues short-lived credentials for the read-only role) and sts:GetCallerIdentity. Allowed by
# name, per service, so another service's AssumeRole-like verb is still judged as a write.
NON_MUTATING = {("sts", "AssumeRole"), ("sts", "GetCallerIdentity")}
ORGANIZATIONS_READ_PREFIXES = ("List", "Describe")


def is_read_operation(name: str, service: str | None = None) -> bool:
    """True for a read. With `service` (as recorded by record_calls) the non-mutating exceptions apply:
    sts:AssumeRole, sts:GetCallerIdentity and organizations:List*/Describe*. Everything else must be a read verb."""
    if name.startswith(READ_PREFIXES):
        return True
    if service is None:
        return False
    return (service, name) in NON_MUTATING or (
        service == "organizations" and name.startswith(ORGANIZATIONS_READ_PREFIXES))


def record_calls(session: Any) -> list[tuple[str, str]]:
    """Record (service, operation) for every API call made through this boto3 session from now on."""
    calls: list[tuple[str, str]] = []

    def _hook(model, **_kw):
        calls.append((model.service_model.service_name, model.name))

    session._session.register("before-call", _hook)  # botocore session behind boto3
    return calls


def writes_in(calls: list[tuple[str, str]]) -> list[str]:
    return sorted({f"{svc}:{op}" for svc, op in calls if not is_read_operation(op, svc)})


def _housekeeping(source: str, name: str) -> bool:
    from .providers.aws import NOISE_EVENT_NAMES, NOISE_EVENT_SOURCES  # boto3 stays lazy there

    return source in NOISE_EVENT_SOURCES or name in NOISE_EVENT_NAMES


def principal_matches(pattern: str, arn: str) -> bool:
    """`pattern` is a substring of the ARN; `role/<name>` also matches a role with a path before <name>."""
    if pattern in arn:
        return True
    if pattern.startswith("role/") and ":role/" in arn:
        name = arn.split(":role/", 1)[1].rsplit("/", 1)[-1]
        return name.startswith(pattern[len("role/"):].rsplit("/", 1)[-1])
    return False


def _principal(detail: dict) -> str:
    ident = detail.get("userIdentity") or {}
    issuer = ((ident.get("sessionContext") or {}).get("sessionIssuer") or {}).get("arn", "")
    return issuer or ident.get("arn", "")


def cloudtrail_writes(session: Any, regions: list[str], principals: list[str], since: datetime,
                      until: datetime, endpoint_url: str | None = None, include_housekeeping: bool = False,
                      skipped: dict | None = None) -> tuple[list[dict], list[str]]:
    """Write (ReadOnly=false) management events made by any of `principals` (see principal_matches).

    Sign-in/STS/CloudShell housekeeping is left out unless include_housekeeping; pass a dict as `skipped`
    to get {"housekeeping": n}.
    """
    found: list[dict] = []
    errors: list[str] = []
    if skipped is None:
        skipped = {}
    skipped.setdefault("housekeeping", 0)
    for region in regions:
        kw = {"region_name": region}
        if endpoint_url:
            kw["endpoint_url"] = endpoint_url
        try:
            ct = session.client("cloudtrail", **kw)
            pages = ct.get_paginator("lookup_events").paginate(
                LookupAttributes=[{"AttributeKey": "ReadOnly", "AttributeValue": "false"}],
                StartTime=since, EndTime=until)
            for page in pages:
                for e in page.get("Events", []):
                    try:
                        detail = json.loads(e.get("CloudTrailEvent") or "{}")
                    except ValueError:
                        detail = {}
                    who = _principal(detail)
                    if not any(principal_matches(p, who) for p in principals):
                        continue
                    source = detail.get("eventSource", e.get("EventSource", ""))
                    if not include_housekeeping and _housekeeping(source, e.get("EventName", "")):
                        skipped["housekeeping"] += 1
                        continue
                    found.append({
                        "region": region,
                        "time": str(e.get("EventTime", "")),
                        "event": f"{source}:{e.get('EventName', '')}",
                        "principal": who,
                        "resources": [r.get("ResourceName", "") for r in e.get("Resources", [])[:3]],
                    })
        except Exception as ex:  # noqa: BLE001
            errors.append(f"{region}: {ex}")
    return sorted(found, key=lambda f: f["time"], reverse=True), errors


def render(found: list[dict], errors: list[str], principals: list[str], hours: float,
           housekeeping: int = 0) -> str:
    who = ", ".join(principals)
    lines = [f"Read-only proof for {who}, last {hours:g}h (CloudTrail management events)"]
    if found:
        lines.append(f"FAIL: {len(found)} write event(s) by a read-only identity")
        lines += [f"  {f['time']}  {f['region']}  {f['event']}  {', '.join(r for r in f['resources'] if r)}"
                  for f in found]
    elif errors:
        lines.append("UNKNOWN: CloudTrail could not be read in every region")
    else:
        lines.append("PASS: no write events")
    if housekeeping:
        lines.append(f"  ({housekeeping} sign-in/STS/CloudShell housekeeping event(s) skipped; "
                     "--include-housekeeping shows them)")
    lines += [f"  error: {e}" for e in errors]
    return "\n".join(lines)
