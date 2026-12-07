"""Read-only proof: check what infralens actually did, not what its tool descriptions say.

A tool marked "read-only" is only as read-only as the identity behind it. Two checks back that up:

1. In CI, every AWS API call a full scan makes is recorded and must be a read operation
   (see tests/test_readonly_proof.py). A new check that calls a write API fails the build.
2. On a live account, `infralens prove-readonly` asks CloudTrail for write events made by the
   identities infralens runs as (the read-only role) and exits 1 if there are any.

CloudTrail LookupEvents covers management events only (not S3 object or other data events), keeps
90 days, and can lag by up to about 15 minutes. Writes made through the separate remediation role
used by approved fixes are expected and are not counted, because that role is a different principal.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

# Operation name prefixes that only read. Anything else counts as a write.
READ_PREFIXES = ("Describe", "Get", "List", "Lookup", "Filter", "Search", "BatchGet")


def is_read_operation(name: str) -> bool:
    return name.startswith(READ_PREFIXES)


def record_calls(session: Any) -> list[tuple[str, str]]:
    """Record (service, operation) for every API call made through this boto3 session from now on."""
    calls: list[tuple[str, str]] = []

    def _hook(model, **_kw):
        calls.append((model.service_model.service_name, model.name))

    session._session.register("before-call", _hook)  # botocore session behind boto3
    return calls


def writes_in(calls: list[tuple[str, str]]) -> list[str]:
    return sorted({f"{svc}:{op}" for svc, op in calls if not is_read_operation(op)})


def _principal(detail: dict) -> str:
    ident = detail.get("userIdentity") or {}
    issuer = ((ident.get("sessionContext") or {}).get("sessionIssuer") or {}).get("arn", "")
    return issuer or ident.get("arn", "")


def cloudtrail_writes(session: Any, regions: list[str], principals: list[str], since: datetime,
                      until: datetime, endpoint_url: str | None = None) -> tuple[list[dict], list[str]]:
    """Write (ReadOnly=false) management events made by any of `principals` (substring of the role ARN)."""
    found: list[dict] = []
    errors: list[str] = []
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
                    if not any(p in who for p in principals):
                        continue
                    found.append({
                        "region": region,
                        "time": str(e.get("EventTime", "")),
                        "event": f"{detail.get('eventSource', e.get('EventSource', ''))}:{e.get('EventName', '')}",
                        "principal": who,
                        "resources": [r.get("ResourceName", "") for r in e.get("Resources", [])[:3]],
                    })
        except Exception as ex:  # noqa: BLE001
            errors.append(f"{region}: {ex}")
    return sorted(found, key=lambda f: f["time"], reverse=True), errors


def render(found: list[dict], errors: list[str], principals: list[str], hours: float) -> str:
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
    lines += [f"  error: {e}" for e in errors]
    return "\n".join(lines)
