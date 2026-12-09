"""MCP server: exposes infralens to any MCP client (Claude, ChatGPT, Cursor, Ollama via ollmcp, ...).

Local:  infralens serve                      (stdio, for Claude Desktop / Claude Code / ollmcp)
Cloud:  infralens serve --http --port 8080   (Streamable HTTP at /mcp, named keys or a bearer token)
"""

from __future__ import annotations

import os
from typing import Annotated, Any, Literal

try:  # MCP Python SDK v2
    from mcp.server.mcpserver import Context, MCPServer
except ImportError:  # pragma: no cover - SDK v1
    from mcp.server.fastmcp import Context  # type: ignore[no-redef]
    from mcp.server.fastmcp import FastMCP as MCPServer  # type: ignore[no-redef]
from mcp.types import ToolAnnotations
from pydantic import Field

from . import __version__, safety
from .engine import Engine
from .keys import auth_configured, resolve
from .models import utcnow
from .policy import load_policy
from .providers import available
from .safety import audited, mask
from .schemas import (  # noqa: F401 - the return types are read by the SDK
    AcknowledgeOutput,
    ChangesOutput,
    CloudCostsOutput,
    ExitReportOutput,
    FindingsListOutput,
    FixesOutput,
    IncidentsOutput,
    LogSearchOutput,
    ProposeFixOutput,
    ProvidersOutput,
    SavingsOutput,
    SavingsReportOutput,
    ScanOutput,
    ServiceContextOutput,
    ServicesOutput,
    SuppressOutput,
    WhoOwnsOutput,
)

INSTRUCTIONS = """infralens gives you READ-ONLY visibility into the user's cloud accounts (AWS, Azure, ...).
Use it to (1) discover cost savings opportunities: idle and unused resources you can reclaim, and
(2) raise reliability alerts early: firing alarms, log error spikes, capacity risks, and what changed
right before them.
Typical flow: run `scan` first for the full picture; for an incident, call `what_changed` and
`search_logs` to dig in. Use positive, action-oriented language ("cost savings available",
"reliability alert", "ownership gap"). Always quote estimated $/month, name the owner/team, and give the
suggested fix as a command for a HUMAN to run. infralens never changes infrastructure, so do not claim you fixed
anything. Costs are list-price estimates unless a finding says cost_basis "billed"; `cloud_costs` returns real
billed costs from AWS Cost Explorer when the operator has turned it on, and always say which basis a number uses.
If the operator has turned on approved fixes, you may call `propose_fix` for a savings finding: it only asks a
person to approve (in Slack or the CLI). Say that it is waiting for approval; never say it was fixed."""

RO = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=True)
STATE = ToolAnnotations(read_only_hint=False, destructive_hint=False, idempotent_hint=True,
                        open_world_hint=False)

# Read-only, answered from infralens's own store or local files (never reaches a cloud).
LOCAL_RO = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True,
                           open_world_hint=False)
# Creates a proposal a person must approve; not idempotent (each call may create a new record).
PROPOSE = ToolAnnotations(read_only_hint=False, destructive_hint=False, idempotent_hint=False,
                          open_world_hint=False)

_engine: Engine | None = None


def engine() -> Engine:
    global _engine
    if _engine is None:
        _engine = Engine(load_policy(os.environ.get("INFRALENS_POLICY")))
    return _engine


def _slim(f: Any) -> dict:
    d = f.model_dump(mode="json") if hasattr(f, "model_dump") else dict(f)
    d.pop("tags", None)
    return d


mcp = MCPServer("infralens", instructions=INSTRUCTIONS, version=__version__)


def _rule_for(actor: str):
    return engine().policy.agent_rule(actor)


def _finding(fid: str) -> dict | None:
    return next((f for f in engine().store.list() if f["id"] == fid), None)


safety.agent_rules = _rule_for
safety.finding_lookup = _finding


Providers = Annotated[list[str] | None, Field(
    description="Clouds to include, as a list of names (known: aws, azure, kubernetes, mock). "
                "Omit to use every provider enabled by policy.",
    examples=[["aws"], ["aws", "azure"]])]
FindingId = Annotated[str, Field(
    description="Finding id exactly as returned by scan, find_cost_savings or list_findings.",
    min_length=1, examples=["aws:ebs-unattached:vol-0abc123"])]
ServiceName = Annotated[str, Field(
    description="Service name as in the catalog or its `service` tag, e.g. payment-api.",
    min_length=1, examples=["payment-api"])]


@mcp.tool(title="Scan for discoveries", annotations=RO)
@audited("scan")
def scan(providers: Providers = None, ctx: Context | None = None) -> ScanOutput:
    """Runs a full discovery scan: reliability alerts, cost savings opportunities and ownership gaps.
    Use it first for the whole picture; use find_cost_savings or find_incidents to focus on one kind.
    Returns totals, what is new or resolved since the last scan, and each discovery with evidence and a
    suggested action. Read-only, never changes your cloud. Next: find_cost_savings, what_changed or
    list_findings."""
    r = engine().scan(providers=providers)
    return mask({
        "clouds": r.providers,
        "summary": {"discoveries": len(r.findings), "reliability_alerts": len(r.incidents),
                    "savings_opportunities": len(r.savings), "monthly_savings_usd": r.monthly_savings_usd,
                    "annual_savings_usd": round(r.monthly_savings_usd * 12),
                    "ownership_gaps": len(r.ownership), "new_since_last_scan": len(r.new_ids),
                    "resolved_since_last_scan": len(r.resolved_ids)},
        "incidents": [_slim(f) for f in r.incidents],
        "savings": [_slim(f) for f in r.savings],
        "ownership": [{"resource_id": f.resource_id, "cloud": f.cloud, "account": f.account,
                       "account_name": f.account_name, "env": f.env, "missing": f.evidence.get("missing")}
                      for f in r.ownership],
        "errors": r.errors,
    })


@mcp.tool(title="Find cost savings", annotations=RO)
@audited("find_cost_savings")
def find_cost_savings(
    min_monthly_usd: Annotated[float, Field(
        description="Only return opportunities worth at least this many US dollars per month (list-price "
                    "estimate). 0 returns all.", ge=0, examples=[50])] = 0.0,
    providers: Providers = None,
    ctx: Context | None = None,
) -> SavingsOutput:
    """Finds idle and unused resources you can reclaim: unattached disks, idle VMs and databases, unused IPs,
    old snapshots. Use it for a savings-only view; use scan for everything. Returns findings sorted by
    estimated monthly savings, with totals and a split by team. Read-only, never changes your cloud. Next:
    propose_fix to ask a person to approve a fix, or acknowledge_finding."""
    r = engine().scan(categories=("savings",), providers=providers)
    items = [f for f in r.savings if f.est_monthly_cost_usd >= min_monthly_usd]
    total = round(sum(f.est_monthly_cost_usd for f in items), 2)
    by_team: dict[str, float] = {}
    for f in items:
        by_team[f.team or "unowned"] = round(by_team.get(f.team or "unowned", 0) + f.est_monthly_cost_usd, 2)
    billed = [f for f in items if f.billed_monthly_usd is not None]
    return mask({"monthly_savings_usd": total, "annual_savings_usd": round(total * 12), "by_team": by_team,
                 "cost_basis": {
                     "billed_findings": len(billed), "estimate_findings": len(items) - len(billed),
                     "billed_monthly_usd": round(sum(f.billed_monthly_usd for f in billed), 2),
                     "note": "monthly_savings_usd sums est_monthly_cost_usd (list-price estimates). Findings "
                             "with cost_basis \"billed\" also carry billed_monthly_usd, the resource's "
                             "30-day billed cost from AWS Cost Explorer."},
                 "findings": [_slim(f) for f in items], "errors": r.errors})


@mcp.tool(title="Find reliability alerts", annotations=RO)
@audited("find_incidents")
def find_incidents(providers: Providers = None, ctx: Context | None = None) -> IncidentsOutput:
    """Finds reliability alerts: firing alarms, log error spikes and capacity risks. Use it when something is
    unhealthy; use scan for a full picture. Returns each alert with the deploys and config or API writes that
    happened shortly before it started. Read-only, never changes your cloud. Next: search_logs for evidence,
    or service_context for the owner and runbooks."""
    r = engine().scan(categories=("incident",), providers=providers)
    return mask({"incidents": [_slim(f) for f in r.incidents], "errors": r.errors})


@mcp.tool(title="Show recent changes", annotations=RO)
@audited("what_changed")
def what_changed(
    hours: Annotated[int, Field(description="How many hours back to look.", ge=1, le=720, examples=[6, 24])] = 24,
    providers: Providers = None,
    ctx: Context | None = None,
) -> ChangesOutput:
    """Lists write and deploy events from the audit trails (CloudTrail, Azure Activity Log), newest first.
    Use it to see what changed before a problem; use find_incidents for alerts. Returns up to 100 events
    with time, actor, action and resource. Read-only, never changes your cloud. Next: search_logs around
    the same time."""
    hours = max(1, min(hours, 720))
    changes = engine().what_changed(hours=hours, providers=providers)
    return mask({"hours": hours, "count": len(changes),
                 "changes": [c.model_dump(mode="json") for c in changes[:100]]})


@mcp.tool(title="Search logs", annotations=RO)
@audited("search_logs")
def search_logs(
    query: Annotated[str, Field(description="Text to look for, e.g. 'timeout' or 'pool exhausted'. Use '*' "
                                            "to sample everything.", min_length=1, examples=["timeout", "*"])],
    minutes: Annotated[int, Field(description="How many minutes back to search.", ge=1, le=1440,
                                  examples=[30, 60])] = 60,
    source: Annotated[str | None, Field(description="Narrow the search to one log group or source, e.g. "
                                                    "/demo/payment-api. Omit to search all.")] = None,
    providers: Providers = None,
    ctx: Context | None = None,
) -> LogSearchOutput:
    """Searches recent logs for a term, with secrets masked before results are returned. Use it to confirm
    the cause of an alert; use what_changed for deploys instead. Returns the matching lines with source and
    time. Read-only, never changes your cloud. Next: what_changed or service_context."""
    minutes = max(1, min(minutes, 24 * 60))
    rows = engine().search_logs(query, minutes=minutes, source=source, providers=providers)
    return {"query": query, "minutes": minutes, "count": len(rows), "lines": rows}


@mcp.tool(title="List tracked findings", annotations=LOCAL_RO)
@audited("list_findings")
def list_findings(
    status: Annotated[Literal["new", "open", "acknowledged", "suppressed", "resolved"] | None, Field(
        description="Only findings in this lifecycle status. Omit for all.")] = None,
    category: Annotated[Literal["savings", "incident", "ownership"] | None, Field(
        description="Only this kind: savings (cost savings), incident (reliability alert) or ownership "
                    "(ownership gap). Omit for all.")] = None,
    ctx: Context | None = None,
) -> FindingsListOutput:
    """Lists findings tracked from previous scans, with status and first and last seen times. Use it to pick
    a finding id or review triage; use scan to refresh the data first. Returns up to 200 findings. Read-only
    and answered from infralens's own store, never changes your cloud. Next: acknowledge_finding,
    suppress_finding or propose_fix."""
    rows = engine().store.list(status=status, category=category)
    for r in rows:
        r.pop("tags", None)
    return mask({"count": len(rows), "findings": rows[:200]})


@mcp.tool(title="Acknowledge a finding", annotations=STATE)
@audited("acknowledge_finding", writes=True)
def acknowledge_finding(
    finding_id: FindingId,
    note: Annotated[str, Field(description="Optional note on who is handling it or why.",
                               examples=["Alex is on it, ticket OPS-42"])] = "",
    ctx: Context | None = None,
) -> AcknowledgeOutput:
    """Marks a finding as acknowledged, meaning someone is working on it. Use it to track ownership; use
    suppress_finding to hide a finding for good. Returns whether the finding was found and updated. Changes
    infralens state only, never the cloud. Next: propose_fix if a person should approve a fix."""
    return {"finding_id": finding_id, "acknowledged": engine().acknowledge(finding_id, note)}


@mcp.tool(title="Suppress a finding", annotations=STATE)
@audited("suppress_finding", writes=True)
def suppress_finding(
    finding_id: FindingId,
    reason: Annotated[str, Field(description="Why this finding is expected, e.g. 'intentional DR standby'. "
                                             "Required and kept in the audit trail.", min_length=1,
                                 examples=["intentional DR standby"])],
    ctx: Context | None = None,
) -> SuppressOutput:
    """Hides a finding from future reports because it is expected, such as a DR standby. Use it for accepted
    findings; use acknowledge_finding when work is still planned. A reason is required. Returns whether it
    was suppressed. Changes infralens state only, never the cloud. Next: list_findings to confirm."""
    if not reason.strip():
        return {"error": "A reason is required to suppress a finding."}
    return {"finding_id": finding_id, "suppressed": engine().suppress(finding_id, reason)}


@mcp.tool(title="Savings report", annotations=LOCAL_RO)
@audited("savings_report")
def savings_report(ctx: Context | None = None) -> SavingsReportOutput:
    """Shows the proof of value: cost savings captured, cost savings still available and reliability alerts
    raised. Use it for a status or progress summary; use find_cost_savings for the individual items. Takes no
    arguments. Read-only and answered from infralens's own store, never changes your cloud. Next:
    find_cost_savings."""
    return engine().store.savings()


@mcp.tool(title="Billed cloud costs", annotations=LOCAL_RO)
@audited("cloud_costs")
def cloud_costs(
    days: Annotated[int, Field(description="How many of the most recent days to total, 1 to 30.", ge=1, le=30,
                               examples=[30])] = 30,
    group_by: Annotated[Literal["service", "account"], Field(
        description="How to group the billed cost: \"service\" (default), or \"account\" to add the billed "
                    "total per AWS account (multi-account setups; a single account gives one entry).")] = "service",
    ctx: Context | None = None,
) -> CloudCostsOutput:
    """Shows what the cloud actually billed, per service or per account, from AWS Cost Explorer. Use it to size a
    finding against the real bill; scan and find_cost_savings give list-price estimates. Returns total, currency,
    period, source and as_of time, a stale flag, or a message if Cost Explorer is off or not fetched yet.
    Read-only, answered from a cache refreshed daily by a person, never calls the cloud. Next: find_cost_savings."""
    rule = _rule_for(safety.caller(ctx)["actor"])
    only = rule.providers if rule is not None else None
    report = engine().cost_report(days=days, providers=[p for p in engine().provider_names
                                                       if only is None or p in only], fetch=False,
                                  group_by=group_by,
                                  account_ok=rule.allows_account if rule is not None else None)
    return mask(report)


@mcp.tool(title="List cloud providers", annotations=LOCAL_RO)
@audited("list_providers")
def list_providers(ctx: Context | None = None) -> ProvidersOutput:
    """Lists which cloud provider plugins are installed and which are enabled by policy. Use it to learn
    which names the providers argument of other tools accepts. Takes no arguments. Returns `installed` and
    `enabled` lists. Read-only, never changes your cloud. Next: scan."""
    return {"installed": available(), "enabled": engine().provider_names}


@mcp.tool(title="Cloud exit report", annotations=RO)
@audited("exit_report")
def exit_report(providers: Providers = None, ctx: Context | None = None) -> ExitReportOutput:
    """Estimates how locked in an account is and what leaving would cost. Use it for exit planning,
    sovereignty or multi-cloud questions. Returns a 0-100 lock-in score, each service as portable, moderate
    or provider-specific, the data volume and a one-time egress estimate at list price. Read-only, never
    changes your cloud. Next: scan for current cost savings."""
    return engine().exit_report(providers)


@mcp.tool(title="Propose a fix for approval", annotations=PROPOSE)
@audited("propose_fix", writes=True)
def propose_fix(finding_id: FindingId, ctx: Context | None = None) -> ProposeFixOutput:
    """Asks a person to approve a fix for one cost savings finding, such as releasing an unused IP or
    stopping an idle instance. Creates a proposal a person must approve; nothing changes until then. Only
    works when the operator turned approved fixes on, otherwise it explains how to proceed. Returns the
    proposal and how to approve it. Next: list_fixes to follow its status."""
    from .fixes import FixError, Fixes, enabled, notify_slack
    from .safety import caller

    if not enabled():
        return {"error": "Approved fixes are off (INFRALENS_FIXES=1 turns them on). "
                         "Give the person the recommended command instead."}
    finding = next((f for f in engine().store.list() if f["id"] == finding_id), None)
    if finding is None:
        return {"error": f"No finding {finding_id}. Run scan first."}
    try:
        fix = Fixes(engine().store.path).propose(finding, proposed_by=caller(ctx)["actor"])
    except FixError as exc:
        return {"error": str(exc)}
    notified = False
    try:
        notified = notify_slack(fix)
    except Exception:  # noqa: BLE001 - the proposal stands even if Slack is down
        notified = False
    return {"fix": fix, "status": "waiting for a person to approve",
            "approve_with": "Slack" if notified else f"infralens fixes approve {fix['id']}"}


@mcp.tool(title="List fix proposals", annotations=LOCAL_RO)
@audited("list_fixes")
def list_fixes(
    status: Annotated[Literal["pending", "running", "executed", "rejected", "failed", "expired"] | None, Field(
        description="Only proposals in this status. Omit for all.")] = None,
    ctx: Context | None = None,
) -> FixesOutput:
    """Lists fix proposals and what happened to each: pending, executed, rejected, failed or expired. Use it
    after propose_fix to follow a proposal. Returns count and the proposals with finding, status and who
    decided. Read-only and answered from infralens's own store, never changes your cloud. Next:
    list_findings."""
    from .fixes import Fixes

    rows = Fixes(engine().store.path).list(status)
    return {"count": len(rows), "fixes": rows}


def _visible_findings(ctx: Context | None) -> list[dict]:
    """Findings this caller may see: the agent rules are applied before anything is totalled, so counts,
    resources and savings never reveal what the list hides."""
    rule = _rule_for(safety.caller(ctx)["actor"])
    return [f for f in engine().store.list() if rule is None or rule.allows_finding(f)]


@mcp.tool(title="Service context", annotations=LOCAL_RO)
@audited("service_context")
def service_context(service: ServiceName, ctx: Context | None = None) -> ServiceContextOutput:
    """Gathers everything known about one service in a single call. Use it at the start of an investigation;
    use who_owns when you only have a resource id. Returns owner, resources, open findings, savings, alerts
    from the last 30 days and matching runbooks, each with its source and as-of time (cite them, and mention
    anything stale). Read-only, never changes your cloud. Next: find_incidents or search_logs."""
    from . import context as _ctx

    return mask(_ctx.service_context(service, engine().policy, _visible_findings(ctx), utcnow()))


@mcp.tool(title="List services", annotations=LOCAL_RO)
@audited("list_services")
def list_services(ctx: Context | None = None) -> ServicesOutput:
    """Lists known services from the catalog plus any `service` tag seen on discoveries. Use it to find the
    exact service name before service_context. Takes no arguments. Returns each service with its owner and
    number of open findings. Read-only, never changes your cloud. Next: service_context."""
    from . import context as _ctx

    rows = _ctx.list_services(engine().policy, _visible_findings(ctx))
    return mask({"count": len(rows), "services": rows})


@mcp.tool(title="Who owns a resource", annotations=LOCAL_RO)
@audited("who_owns")
def who_owns(
    resource_id: Annotated[str, Field(description="Cloud resource id or name, as shown in a finding.",
                                      min_length=1, examples=["vol-0abc123"])],
    ctx: Context | None = None,
) -> WhoOwnsOutput:
    """Finds who owns a cloud resource, from its tags and any catalog service it belongs to. Use it when you
    have a resource id from a finding; use service_context when you have a service name. Returns owner and
    team, each with source and as-of time, and says so when the resource is unknown. Read-only, never
    changes your cloud. Next: acknowledge_finding or service_context."""
    from . import context as _ctx

    return mask(_ctx.who_owns(resource_id, engine().policy, _visible_findings(ctx)))


@mcp.custom_route("/.well-known/oauth-protected-resource", methods=["GET"])
async def oauth_metadata(request):  # noqa: ANN001
    from starlette.responses import JSONResponse

    from . import oauth

    if not oauth.configured():
        return JSONResponse({"error": "OAuth is not configured"}, status_code=404)
    return JSONResponse(oauth.protected_resource_metadata())


@mcp.custom_route("/.well-known/oauth-protected-resource/mcp", methods=["GET"])
async def oauth_metadata_mcp(request):  # noqa: ANN001
    return await oauth_metadata(request)


@mcp.custom_route("/slack/actions", methods=["POST"])
async def slack_actions(request):  # noqa: ANN001
    """Slack interactivity endpoint for Approve/Reject buttons. Authenticated by Slack's request signature
    (SLACK_SIGNING_SECRET), not the bearer key; only users in INFRALENS_FIX_APPROVERS can decide."""
    import json as _json
    from urllib.parse import parse_qs

    from starlette.responses import JSONResponse

    from .fixes import Fixes, _post, handle_slack_action, verify_slack

    body = await request.body()
    if not verify_slack({k.lower(): v for k, v in request.headers.items()}, body):
        return JSONResponse({"error": "bad signature"}, status_code=401)
    payload = _json.loads(parse_qs(body.decode()).get("payload", ["{}"])[0])
    text = handle_slack_action(payload, Fixes(engine().store.path))
    if payload.get("response_url"):
        try:
            _post(payload["response_url"], {"replace_original": True, "text": text})
        except Exception:  # noqa: BLE001
            pass
    return JSONResponse({"text": text})


@mcp.resource("infralens://policy")
def policy_resource() -> str:
    """The active infralens policy (thresholds, ignore rules, required tags)."""
    return engine().policy.model_dump_json(indent=2)


@mcp.prompt()
def morning_check() -> str:
    """Daily discoveries check."""
    return ("Run an infralens scan. Start with reliability alerts (most severe first) and their likely cause, "
            "then the top 5 cost savings opportunities with owner and suggested action, "
            "then total cost savings available. "
            "Keep it under 250 words.")


@mcp.prompt()
def investigate(service: str) -> str:
    """Investigate an incident for one service."""
    return (f"Investigate why '{service}' is unhealthy. Start with service_context for '{service}' (owner, "
            "resources, open findings, runbooks, each with its source and age). "
            "Then use find_incidents, what_changed (last 6 hours) and "
            f"search_logs for errors in {service}. Give: what is broken, since when, the most likely cause "
            "with evidence, and the exact command a human should run to fix or roll back.")


# --- HTTP hosting with bearer-token auth ------------------------------------------------------------
class BearerAuth:
    """Minimal ASGI middleware: every request except /healthz needs a valid key, either a named key
    (`infralens keys create`) or the shared INFRALENS_API_TOKEN. Which key it was is recorded per tool call
    in the audit log, and its scope decides whether state-changing tools are allowed."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        from . import oauth

        open_paths = {"/healthz"} | ({"/slack/actions"} if os.environ.get("SLACK_SIGNING_SECRET") else set())
        if oauth.configured():
            open_paths |= {"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"}
        if scope["type"] == "http" and scope.get("path") not in open_paths:
            headers = dict(scope.get("headers") or [])
            got = headers.get(b"authorization", b"").decode("latin-1")
            ident = resolve(got[7:]) if got.startswith("Bearer ") else None
            if ident is None and os.environ.get("INFRALENS_ALLOW_QUERY_TOKEN") == "1":
                # For MCP clients whose connector UI can't send headers. Demo use only: URLs get logged.
                from urllib.parse import parse_qs

                q = parse_qs((scope.get("query_string") or b"").decode())
                token = q.get("token", [""])[0]
                ident = resolve(token)
                if ident is not None:  # pass it on as a header so the audit log can name the key
                    scope = {**scope, "headers": [*(scope.get("headers") or []),
                                                  (b"authorization", f"Bearer {token}".encode())]}
            if ident is None:
                challenge = (f'Bearer resource_metadata="{oauth.metadata_url()}"' if oauth.configured()
                             else "Bearer")
                await send({"type": "http.response.start", "status": 401,
                            "headers": [(b"content-type", b"application/json"),
                                        (b"www-authenticate", challenge.encode())]})
                await send({"type": "http.response.body", "body": b'{"error":"unauthorized"}'})
                return
        await self.app(scope, receive, send)


@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(_request):  # noqa: ANN001
    from starlette.responses import JSONResponse

    return JSONResponse({"ok": True, "version": __version__})


def http_app(bind_host: str = "127.0.0.1"):
    try:
        # Bound to all interfaces only inside containers; the bearer token guards every request.
        app = mcp.streamable_http_app(host=bind_host)
    except TypeError:  # pragma: no cover - SDK v1
        app = mcp.streamable_http_app()
    if not auth_configured():
        if os.environ.get("INFRALENS_ALLOW_NO_AUTH") != "1":
            raise SystemExit("Refusing to serve HTTP without a key: run `infralens keys create <name>`, set "
                             "INFRALENS_API_TOKEN, or configure OAuth (INFRALENS_OAUTH_ISSUER + "
                             "INFRALENS_OAUTH_AUDIENCE). INFRALENS_ALLOW_NO_AUTH=1 is for local testing only.")
        return app
    return BearerAuth(app)


def serve(http: bool = False, host: str = "127.0.0.1", port: int = 8080) -> None:
    if not http:
        mcp.run()
        return
    import uvicorn

    uvicorn.run(http_app(host), host=host, port=port, log_level="info")
