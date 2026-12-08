"""MCP server: exposes infralens to any MCP client (Claude, ChatGPT, Cursor, Ollama via ollmcp, ...).

Local:  infralens serve                      (stdio, for Claude Desktop / Claude Code / ollmcp)
Cloud:  infralens serve --http --port 8080   (Streamable HTTP at /mcp, named keys or a bearer token)
"""

from __future__ import annotations

import os
from typing import Any

try:  # MCP Python SDK v2
    from mcp.server.mcpserver import Context, MCPServer
except ImportError:  # pragma: no cover - SDK v1
    from mcp.server.fastmcp import Context  # type: ignore[no-redef]
    from mcp.server.fastmcp import FastMCP as MCPServer  # type: ignore[no-redef]
from mcp.types import ToolAnnotations

from . import __version__, safety
from .engine import Engine
from .keys import auth_configured, resolve
from .models import utcnow
from .policy import load_policy
from .providers import available
from .safety import audited, mask

INSTRUCTIONS = """infralens gives you READ-ONLY visibility into the user's cloud accounts (AWS, Azure, ...).
Use it to (1) discover cost savings opportunities: idle and unused resources you can reclaim, and
(2) raise reliability alerts early: firing alarms, log error spikes, capacity risks, and what changed
right before them.
Typical flow: run `scan` first for the full picture; for an incident, call `what_changed` and
`search_logs` to dig in. Use positive, action-oriented language ("cost savings available",
"reliability alert", "ownership gap"). Always quote estimated $/month, name the owner/team, and give the
suggested fix as a command for a HUMAN to run. infralens never changes infrastructure, so do not claim you fixed
anything. Costs are list-price estimates.
If the operator has turned on approved fixes, you may call `propose_fix` for a savings finding: it only asks a
person to approve (in Slack or the CLI). Say that it is waiting for approval; never say it was fixed."""

RO = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=True)
STATE = ToolAnnotations(read_only_hint=False, destructive_hint=False, idempotent_hint=True,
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


@mcp.tool(annotations=RO)
@audited("scan")
def scan(providers: list[str] | None = None, ctx: Context | None = None) -> dict:
    """Full discovery scan across the configured clouds: reliability alerts, cost savings opportunities
    and ownership gaps. Returns totals, what is new or resolved since the last scan, and every discovery
    with evidence and a suggested action."""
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
        "ownership": [{"resource_id": f.resource_id, "cloud": f.cloud, "missing": f.evidence.get("missing")}
                    for f in r.ownership],
        "errors": r.errors,
    })


@mcp.tool(annotations=RO)
@audited("find_cost_savings")
def find_cost_savings(min_monthly_usd: float = 0.0, providers: list[str] | None = None,
                      ctx: Context | None = None) -> dict:
    """Cost savings opportunities: idle and unused resources you can reclaim (unattached disks,
    idle VMs/DBs, unused IPs, old snapshots), sorted by estimated monthly savings, totals by team."""
    r = engine().scan(categories=("savings",), providers=providers)
    items = [f for f in r.savings if f.est_monthly_cost_usd >= min_monthly_usd]
    total = round(sum(f.est_monthly_cost_usd for f in items), 2)
    by_team: dict[str, float] = {}
    for f in items:
        by_team[f.team or "unowned"] = round(by_team.get(f.team or "unowned", 0) + f.est_monthly_cost_usd, 2)
    return mask({"monthly_savings_usd": total, "annual_savings_usd": round(total * 12), "by_team": by_team,
                 "findings": [_slim(f) for f in items], "errors": r.errors})


@mcp.tool(annotations=RO)
@audited("find_incidents")
def find_incidents(providers: list[str] | None = None, ctx: Context | None = None) -> dict:
    """Reliability alerts: firing alarms, log error spikes and capacity risks, each correlated with the changes
    (deploys, config/API writes) that happened shortly before it started."""
    r = engine().scan(categories=("incident",), providers=providers)
    return mask({"incidents": [_slim(f) for f in r.incidents], "errors": r.errors})


@mcp.tool(annotations=RO)
@audited("what_changed")
def what_changed(hours: int = 24, providers: list[str] | None = None, ctx: Context | None = None) -> dict:
    """Write/deploy events in the last N hours (CloudTrail, Azure Activity Log, ...), newest first."""
    hours = max(1, min(hours, 24 * 7))
    changes = engine().what_changed(hours=hours, providers=providers)
    return mask({"hours": hours, "count": len(changes),
                 "changes": [c.model_dump(mode="json") for c in changes[:100]]})


@mcp.tool(annotations=RO)
@audited("search_logs")
def search_logs(query: str, minutes: int = 60, source: str | None = None,
                providers: list[str] | None = None, ctx: Context | None = None) -> dict:
    """Search recent logs for a term (e.g. 'timeout', 'pool exhausted'); `source` narrows to one log
    group. Use '*' to sample everything. Secrets are masked before results are returned."""
    minutes = max(1, min(minutes, 24 * 60))
    rows = engine().search_logs(query, minutes=minutes, source=source, providers=providers)
    return {"query": query, "minutes": minutes, "count": len(rows), "lines": rows}


@mcp.tool(annotations=RO)
@audited("list_findings")
def list_findings(status: str | None = None, category: str | None = None, ctx: Context | None = None) -> dict:
    """Tracked findings from previous scans with lifecycle status
    (new | open | acknowledged | suppressed | resolved) and first/last seen times."""
    rows = engine().store.list(status=status, category=category)
    for r in rows:
        r.pop("tags", None)
    return mask({"count": len(rows), "findings": rows[:200]})


@mcp.tool(annotations=STATE)
@audited("acknowledge_finding", writes=True)
def acknowledge_finding(finding_id: str, note: str = "", ctx: Context | None = None) -> dict:
    """Mark a finding as acknowledged (someone is on it). Changes infralens state only, never the cloud."""
    return {"finding_id": finding_id, "acknowledged": engine().acknowledge(finding_id, note)}


@mcp.tool(annotations=STATE)
@audited("suppress_finding", writes=True)
def suppress_finding(finding_id: str, reason: str, ctx: Context | None = None) -> dict:
    """Hide a finding from future reports (e.g. 'intentional DR standby'). A reason is required.
    Changes infralens state only, never the cloud."""
    if not reason.strip():
        return {"error": "A reason is required to suppress a finding."}
    return {"finding_id": finding_id, "suppressed": engine().suppress(finding_id, reason)}


@mcp.tool(annotations=RO)
@audited("savings_report")
def savings_report(ctx: Context | None = None) -> dict:
    """Proof of value: cost savings captured, cost savings still available, reliability alerts raised."""
    return engine().store.savings()


@mcp.tool(annotations=RO)
@audited("list_providers")
def list_providers(ctx: Context | None = None) -> dict:
    """Which cloud plugins are installed and which are enabled by policy."""
    return {"installed": available(), "enabled": engine().provider_names}


@mcp.tool(annotations=RO)
@audited("exit_report")
def exit_report(providers: list[str] | None = None, ctx: Context | None = None) -> dict:
    """How locked in is this account, and what would leaving cost? A 0-100 lock-in score, every service placed
    as portable / moderate / provider-specific with what it would become elsewhere, the data volume, and a
    one-time egress estimate at list price. Use it for exit planning, sovereignty or multi-cloud questions."""
    return engine().exit_report(providers)


@mcp.tool(annotations=STATE)
@audited("propose_fix", writes=True)
def propose_fix(finding_id: str, ctx: Context | None = None) -> dict:
    """Ask a person to approve a fix for one savings finding (release an unused IP, snapshot and delete an
    unattached volume, stop an idle instance). Nothing changes until a person approves it in Slack or with
    `infralens fixes approve`. Only available when the operator turned approved fixes on."""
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


@mcp.tool(annotations=RO)
@audited("list_fixes")
def list_fixes(status: str | None = None, ctx: Context | None = None) -> dict:
    """Fix proposals and what happened to them: pending, executed, rejected, failed or expired."""
    from .fixes import Fixes

    rows = Fixes(engine().store.path).list(status)
    return {"count": len(rows), "fixes": rows}


def _visible_findings(ctx: Context | None) -> list[dict]:
    """Findings this caller may see: the agent rules are applied before anything is totalled, so counts,
    resources and savings never reveal what the list hides."""
    rule = _rule_for(safety.caller(ctx)["actor"])
    return [f for f in engine().store.list() if rule is None or rule.allows_finding(f)]


@mcp.tool(annotations=RO)
@audited("service_context")
def service_context(service: str, ctx: Context | None = None) -> dict:
    """Everything known about one service in a single call: owner, resources, open findings, cost savings
    captured and available, reliability alerts in the last 30 days, and matching runbooks. Every item carries
    its `source` (file path or "infralens store") and `as_of` time, so cite them and mention anything marked
    stale. Read-only."""
    from . import context as _ctx

    return mask(_ctx.service_context(service, engine().policy, _visible_findings(ctx), utcnow()))


@mcp.tool(annotations=RO)
@audited("list_services")
def list_services(ctx: Context | None = None) -> dict:
    """Services from the catalog plus any `service` tag seen on discoveries, with owner and open findings."""
    from . import context as _ctx

    rows = _ctx.list_services(engine().policy, _visible_findings(ctx))
    return mask({"count": len(rows), "services": rows})


@mcp.tool(annotations=RO)
@audited("who_owns")
def who_owns(resource_id: str, ctx: Context | None = None) -> dict:
    """Who owns a cloud resource: owner and team from its tags and any catalog service it belongs to, each
    with its source and as-of time. Says so when the resource is unknown."""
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
