"""Billed costs from AWS Cost Explorer, opt-in and cached.

Cost Explorer charges about $0.01 per API request, so infralens never calls it per tool call:

* it is off unless INFRALENS_COST_EXPLORER=1 (or policy `costs.cost_explorer: true`);
* results are cached in the infralens store with their `fetched_at` and refreshed at most once per 24 hours
  per account; only an explicit `infralens costs --refresh` forces a new fetch (MCP tools never do);
* a failure (no permission, resource-level data not enabled, throttling) is recorded as a note and cached for the
  same 24 hours. It never fails a scan.

Service level: UnblendedCost, last 30 days, DAILY, grouped by SERVICE (one paginated call).
Resource level (same opt-in, last 14 days, only for services we have findings for): only when the account has
resource-level data enabled in Cost Explorer; otherwise we fall back to service level and say so.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import Any

REGION = "us-east-1"          # the Cost Explorer endpoint lives here
SOURCE = "AWS Cost Explorer"
TTL = timedelta(hours=24)     # refresh at most this often
STALE_AFTER = timedelta(hours=48)
SERVICE_DAYS = 30
KIND_BY_ACCOUNT = "service_by_account"   # multi-account: one fetch, grouped by SERVICE and LINKED_ACCOUNT
RESOURCE_DAYS = 14            # GetCostAndUsageWithResources only reaches back 14 days
COST_PER_REQUEST_USD = 0.01
BASIS_ESTIMATE = "list-price estimate"
BASIS_BILLED = "billed"
DISABLED_MESSAGE = (
    "Cost Explorer is off. Set INFRALENS_COST_EXPLORER=1 (or `costs: {cost_explorer: true}` in the policy), "
    "grant ce:GetCostAndUsage (aws-readonly-role module: allow_cost_explorer = true) and run "
    "`infralens costs --refresh`. Each Cost Explorer API request costs about $0.01.")
NOT_FETCHED_MESSAGE = (
    "Cost Explorer is on but nothing has been fetched yet. A person can run `infralens costs --refresh` "
    "(about $0.01 per API request); infralens refreshes at most once per 24 hours after that.")

# Cost Explorer service names for the resource types our findings use (EBS, snapshots and Elastic IPs bill
# under "EC2 - Other"; public IPv4 addresses under VPC).
SERVICES_BY_RESOURCE_TYPE = {
    "ec2_instance": ["Amazon Elastic Compute Cloud - Compute"],
    "ebs_volume": ["EC2 - Other"],
    "ebs_snapshot": ["EC2 - Other"],
    "elastic_ip": ["EC2 - Other", "Amazon Virtual Private Cloud"],
    "rds_instance": ["Amazon Relational Database Service"],
}


def enabled(policy: Any = None) -> bool:
    if os.environ.get("INFRALENS_COST_EXPLORER", "").strip().lower() in ("1", "true", "yes", "on"):
        return True
    return bool(getattr(getattr(policy, "costs", None), "cost_explorer", False))


def services_for(resource_types: list[str]) -> list[str]:
    return sorted({s for t in resource_types for s in SERVICES_BY_RESOURCE_TYPE.get(t, [])})


def _parse(ts: str | None) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(ts))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def is_fresh(fetched_at: str | None, now: datetime) -> bool:
    t = _parse(fetched_at)
    return t is not None and now - t < TTL


def is_stale(fetched_at: str | None, now: datetime) -> bool:
    t = _parse(fetched_at)
    return t is None or now - t > STALE_AFTER


# --- Cost Explorer calls ---------------------------------------------------------------------------
REQUESTS = 0  # Cost Explorer API requests made by this process (each costs about $0.01)


def _paged(call, **kw) -> list[dict]:
    """Every ResultsByTime entry across NextPageToken pages."""
    global REQUESTS
    out: list[dict] = []
    token = None
    while True:
        REQUESTS += 1
        resp = call(**kw, **({"NextPageToken": token} if token else {}))
        out += resp.get("ResultsByTime", [])
        token = resp.get("NextPageToken")
        if not token:
            return out


def fetch_service_costs(ce: Any, now: datetime, days: int = SERVICE_DAYS) -> dict:
    """Billed UnblendedCost per day per SERVICE for the last `days` days (today's partial day included)."""
    end = (now + timedelta(days=1)).date()
    start = (now - timedelta(days=days - 1)).date()
    results = _paged(
        ce.get_cost_and_usage,
        TimePeriod={"Start": start.isoformat(), "End": end.isoformat()},
        Granularity="DAILY", Metrics=["UnblendedCost"],
        GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}])
    currency = "USD"
    daily: list[dict] = []
    for day in results:
        date = day["TimePeriod"]["Start"]
        for g in day.get("Groups", []):
            m = g["Metrics"]["UnblendedCost"]
            currency = m.get("Unit") or currency
            amount = round(float(m["Amount"]), 4)
            if amount:
                daily.append({"date": date, "service": g["Keys"][0], "usd": amount})
    return {"currency": currency, "start": start.isoformat(), "end": now.date().isoformat(), "daily": daily}


def fetch_account_costs(ce: Any, now: datetime, days: int = SERVICE_DAYS) -> dict:
    """Billed UnblendedCost per day per SERVICE and LINKED_ACCOUNT for the last `days` days, in one paginated
    call from the management (or delegated-admin) account."""
    end = (now + timedelta(days=1)).date()
    start = (now - timedelta(days=days - 1)).date()
    results = _paged(
        ce.get_cost_and_usage,
        TimePeriod={"Start": start.isoformat(), "End": end.isoformat()},
        Granularity="DAILY", Metrics=["UnblendedCost"],
        GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}, {"Type": "DIMENSION", "Key": "LINKED_ACCOUNT"}])
    currency = "USD"
    daily: list[dict] = []
    for day in results:
        date = day["TimePeriod"]["Start"]
        for g in day.get("Groups", []):
            m = g["Metrics"]["UnblendedCost"]
            currency = m.get("Unit") or currency
            amount = round(float(m["Amount"]), 4)
            if amount:
                daily.append({"date": date, "service": g["Keys"][0], "account": g["Keys"][1], "usd": amount})
    return {"currency": currency, "start": start.isoformat(), "end": now.date().isoformat(), "daily": daily}


def fetch_resource_costs(ce: Any, now: datetime, services: list[str], days: int = RESOURCE_DAYS) -> dict:
    """Billed cost per RESOURCE_ID over `days` days, scaled to 30 days, for the given services."""
    end = (now + timedelta(days=1)).date()
    start = (now - timedelta(days=days - 1)).date()
    results = _paged(
        ce.get_cost_and_usage_with_resources,
        TimePeriod={"Start": start.isoformat(), "End": end.isoformat()},
        Granularity="DAILY", Metrics=["UnblendedCost"],
        GroupBy=[{"Type": "DIMENSION", "Key": "RESOURCE_ID"}],
        Filter={"Dimensions": {"Key": "SERVICE", "Values": list(services)}})
    totals: dict[str, float] = {}
    for day in results:
        for g in day.get("Groups", []):
            rid = g["Keys"][0]
            if rid and rid != "NoResourceId":
                totals[rid] = totals.get(rid, 0.0) + float(g["Metrics"]["UnblendedCost"]["Amount"])
    scale = 30 / days
    return {"days": days, "services": sorted(services),
            "resource_monthly_usd": {r: round(v * scale, 2) for r, v in totals.items() if v}}


def _config():
    from botocore.config import Config

    return Config(retries={"mode": "adaptive", "max_attempts": 10})


def _code(exc: Exception) -> str:
    return str(getattr(exc, "response", {}).get("Error", {}).get("Code", type(exc).__name__))


def fetch(session: Any, now: datetime, services: list[str], want_service: bool, want_resource: bool
          ) -> tuple[dict | None, dict | None, list[str], list[str]]:
    """Run the needed Cost Explorer calls. Never raises: problems come back as notes
    (service-level notes, resource-level notes)."""
    notes: list[str] = []
    rnotes: list[str] = []
    svc = res = None
    try:
        ce = session.client("ce", region_name=REGION, config=_config())
    except Exception as exc:  # noqa: BLE001
        return None, None, [f"Cost Explorer client could not be created: {type(exc).__name__}: {exc}"], []
    if want_service:
        try:
            svc = fetch_service_costs(ce, now)
        except Exception as exc:  # noqa: BLE001
            notes.append(f"Cost Explorer service-level costs unavailable ({_code(exc)}): {exc}")
    if want_resource and services:
        try:
            res = fetch_resource_costs(ce, now, services)
        except Exception as exc:  # noqa: BLE001
            code = _code(exc)
            if code in ("DataUnavailableException", "ValidationException"):
                rnotes.append(f"Resource-level billed costs are not enabled in this account ({code}); using "
                             "service-level costs and list-price estimates for resources. Enable them in "
                             "Billing > Cost Explorer > Preferences.")
            else:
                rnotes.append(f"Resource-level billed costs unavailable ({code}): {exc}")
    return svc, res, notes, rnotes


# --- cache-aware access (used by the AWS provider) -------------------------------------------------
def load(store: Any, cloud: str, account: str, now: datetime, services: list[str], refresh: bool,
         fetch_allowed: bool, session_factory: Any) -> dict | None:
    """Return the cached record for this account, fetching only when allowed and the cache is older than 24 h
    (or `refresh`). A record is {fetched_at, currency, start, end, daily, resource_monthly_usd, notes, ...}."""
    key = f"{cloud}:{account}"
    cached_svc = store.cost_cache_get(key, "service")
    cached_res = store.cost_cache_get(key, "resource")
    need_svc = fetch_allowed and (refresh or cached_svc is None or not is_fresh(cached_svc["fetched_at"], now))
    need_res = bool(services) and fetch_allowed and (
        refresh or cached_res is None or not is_fresh(cached_res["fetched_at"], now))
    if need_svc or need_res:
        svc, res, notes, rnotes = fetch(session_factory(), now, services, need_svc, need_res)
        stamp = now.isoformat()
        if need_svc:
            cached_svc = {**(svc or {"currency": "USD", "start": None, "end": None, "daily": []}),
                          "fetched_at": stamp, "notes": notes}
            store.cost_cache_put(key, "service", stamp, cached_svc)
        if need_res:
            cached_res = {**(res or {"days": RESOURCE_DAYS, "services": sorted(services),
                                     "resource_monthly_usd": {}}),
                          "fetched_at": stamp, "notes": rnotes}
            store.cost_cache_put(key, "resource", stamp, cached_res)
    if cached_svc is None and cached_res is None:
        return None
    s = cached_svc or {}
    r = cached_res or {}
    return {"cloud": cloud, "account": account, "source": SOURCE,
            "fetched_at": s.get("fetched_at") or r.get("fetched_at"),
            "currency": s.get("currency", "USD"), "start": s.get("start"), "end": s.get("end"),
            "daily": s.get("daily", []), "resource_monthly_usd": r.get("resource_monthly_usd", {}),
            "resource_fetched_at": r.get("fetched_at"),
            "notes": list(s.get("notes", [])) + list(r.get("notes", []))}


def _split_by_account(cloud: str, payload: dict, names: dict[str, str], payer: str = "unknown") -> list[dict]:
    """One record per linked account (same shape as `load`), from a cached by-account payload."""
    per: dict[str, list[dict]] = {}
    for row in payload.get("daily", []):
        per.setdefault(row["account"], []).append({k: v for k, v in row.items() if k != "account"})
    names = {**payload.get("account_names", {}), **names}
    if not per:  # nothing billed or the fetch failed: keep one record so its notes are shown
        per = {payer: []}
    return [{"cloud": cloud, "account": acct, "account_name": names.get(acct, acct), "source": SOURCE,
             "fetched_at": payload["fetched_at"], "currency": payload.get("currency", "USD"),
             "start": payload.get("start"), "end": payload.get("end"), "daily": rows,
             "resource_monthly_usd": {}, "resource_fetched_at": None, "notes": list(payload.get("notes", []))}
            for acct, rows in sorted(per.items())]


def load_by_account(store: Any, cloud: str, payer: str, now: datetime, refresh: bool, fetch_allowed: bool,
                    session_factory: Any, names_factory: Any) -> list[dict]:
    """Multi-account Cost Explorer: one record per linked account, from a single fetch made with the calling
    (management) credentials, grouped by SERVICE and LINKED_ACCOUNT. Same rules as `load`: cached with its
    fetched_at, refreshed at most once per 24 h (or on `refresh`), failures cached and noted, never raises.
    Resource-level data is not fetched in this mode (service-level only)."""
    key = f"{cloud}:{payer}"
    cached = store.cost_cache_get(key, KIND_BY_ACCOUNT)
    if fetch_allowed and (refresh or cached is None or not is_fresh(cached["fetched_at"], now)):
        stamp = now.isoformat()
        notes: list[str] = []
        data: dict | None = None
        try:
            ce = session_factory().client("ce", region_name=REGION, config=_config())
            data = fetch_account_costs(ce, now)
        except Exception as exc:  # noqa: BLE001
            notes.append(f"Cost Explorer costs by account unavailable ({_code(exc)}): {exc}")
        try:
            account_names = dict(names_factory())
        except Exception:  # noqa: BLE001
            account_names = {}
        cached = {**(data or {"currency": "USD", "start": None, "end": None, "daily": []}),
                  "fetched_at": stamp, "notes": notes, "account_names": account_names}
        store.cost_cache_put(key, KIND_BY_ACCOUNT, stamp, cached)
    if cached is None:
        return []
    return _split_by_account(cloud, cached, {}, payer)


def apply_billed(findings: list[Any], resource_monthly_usd: dict[str, float]) -> int:
    """Set billed_monthly_usd and cost_basis on findings whose resource has a billed figure. Existing
    fields (est_monthly_cost_usd, ...) are untouched. Returns how many findings got a billed figure."""
    n = 0
    for f in findings:
        rid = f.resource_id
        usd = resource_monthly_usd.get(rid)
        if usd is None:
            usd = next((v for k, v in resource_monthly_usd.items()
                        if k.endswith((":" + rid, "/" + rid))), None)
        if usd is not None:
            f.billed_monthly_usd = usd
            f.cost_basis = BASIS_BILLED
            n += 1
    return n


# --- reporting ---------------------------------------------------------------------------------------
def summarize(record: dict, days: int, now: datetime) -> dict:
    """One account's billed cost per service over the last `days` days."""
    days = max(1, min(int(days), SERVICE_DAYS))
    end = _parse(record.get("end") or "") or now
    cutoff = (end - timedelta(days=days - 1)).date().isoformat()
    per: dict[str, float] = {}
    for row in record.get("daily", []):
        if row["date"] >= cutoff:
            per[row["service"]] = per.get(row["service"], 0.0) + row["usd"]
    total = round(sum(per.values()), 2)
    services = [{"service": s, "usd": round(v, 2), "share_percent": round(100 * v / total, 1) if total else 0.0}
                for s, v in sorted(per.items(), key=lambda kv: -kv[1]) if round(v, 2) != 0]
    return {"cloud": record["cloud"], "account": record["account"], "account_name": record.get("account_name"),
            "as_of": record["fetched_at"],
            "stale": is_stale(record["fetched_at"], now), "currency": record.get("currency", "USD"),
            "period": {"start": cutoff, "end": end.date().isoformat(), "days": days},
            "total": total, "services": services, "notes": record.get("notes", []),
            "mock": bool(record.get("mock"))}


def report(records: list[dict], disabled: list[str], not_fetched: list[str], days: int, now: datetime,
           group_by: str = "service") -> dict:
    """Combine accounts into the `cloud_costs` answer, with provenance. `group_by="account"` adds `by_account`
    (billed total per account, largest first); the per-service view is always included."""
    accounts = [summarize(r, days, now) for r in records]
    merged: dict[str, float] = {}
    for a in accounts:
        for s in a["services"]:
            merged[s["service"]] = merged.get(s["service"], 0.0) + s["usd"]
    total = round(sum(merged.values()), 2)
    out: dict[str, Any] = {
        "group_by": group_by,
        "source": SOURCE + (" (mock data)" if accounts and all(a["mock"] for a in accounts) else ""),
        "as_of": min((a["as_of"] for a in accounts), default=None),
        "stale": any(a["stale"] for a in accounts) if accounts else None,
        "currency": accounts[0]["currency"] if accounts else None,
        "period": accounts[0]["period"] if accounts else None,
        "total": total if accounts else None,
        "services": [{"service": s, "usd": round(v, 2),
                      "share_percent": round(100 * v / total, 1) if total else 0.0}
                     for s, v in sorted(merged.items(), key=lambda kv: -kv[1])],
        "accounts": accounts,
        "notes": sorted({n for a in accounts for n in a["notes"]}),
        "basis": "billed (AWS UnblendedCost); not a list-price estimate",
        "cost_per_api_request_usd": COST_PER_REQUEST_USD,
    }
    if group_by == "account":
        out["by_account"] = [{"account": a["account"], "account_name": a.get("account_name") or a["account"],
                              "usd": a["total"],
                              "share_percent": round(100 * a["total"] / total, 1) if total else 0.0}
                             for a in sorted(accounts, key=lambda a: -a["total"])]
    msgs = []
    if disabled and not accounts:
        msgs.append(DISABLED_MESSAGE)
    if not_fetched and not accounts:
        msgs.append(NOT_FETCHED_MESSAGE)
    if any(a["stale"] for a in accounts):
        msgs.append("The cached billed costs are older than 48 hours. A person can run "
                    "`infralens costs --refresh`.")
    if any(a["mock"] for a in accounts):
        msgs.append("These figures are mock data, not a real bill.")
    out["message"] = " ".join(msgs) or None
    out["enabled"] = bool(accounts or not_fetched)
    return out
