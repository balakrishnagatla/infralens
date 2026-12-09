"""infralens command line."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .engine import Engine
from .policy import load_policy
from .readonly_proof import DEFAULT_READONLY_PRINCIPALS
from .report import render_markdown


def _engine(args) -> Engine:
    policy = load_policy(args.policy)
    if args.provider:
        policy.providers = args.provider
    return Engine(policy)


def _costs(args, eng: Engine) -> int:
    from . import costs

    before = costs.REQUESTS
    r = eng.cost_report(days=max(1, min(args.days, 30)), refresh=args.refresh, fetch=True,
                        group_by=getattr(args, "group_by", "service"))
    made = costs.REQUESTS - before
    if args.json:
        print(json.dumps({**r, "api_requests_made": made}, indent=2))
        return 0
    if r["total"] is None:
        print(r["message"] or "No billed costs available.")
        return 0
    p = r["period"]
    print(f"Billed cost per service, {p['start']} to {p['end']} ({p['days']} days), source: {r['source']}")
    if r["group_by"] == "account":
        for a in r["by_account"]:
            label = a["account"] if a["account_name"] == a["account"] else f"{a['account']} {a['account_name']}"
            print(f"  {label:<45} {r['currency']} {a['usd']:>10,.2f}  {a['share_percent']:>5.1f}%")
    else:
        for s in r["services"]:
            print(f"  {s['service']:<45} {r['currency']} {s['usd']:>10,.2f}  {s['share_percent']:>5.1f}%")
    print(f"  {'Total':<45} {r['currency']} {r['total']:>10,.2f}")
    if made:
        print(f"as of {r['as_of']}: fetched from Cost Explorer now ({made} API request(s), about "
              f"${made * costs.COST_PER_REQUEST_USD:.2f})")
    else:
        print(f"as of {r['as_of']}: served from cache, no Cost Explorer API request made")
    for n in r["notes"]:
        print(f"note: {n}")
    if r["message"]:
        print(r["message"])
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser("infralens", description="Discover cloud cost savings and catch "
                                                          "reliability issues early, "
                                                          "across any cloud, through any AI.")
    p.add_argument("--version", action="version", version=f"infralens {__version__}")
    p.add_argument("--policy", default=os.environ.get("INFRALENS_POLICY"), help="path to infralens.yaml")
    p.add_argument("-p", "--provider", action="append",
                   help="override providers (repeatable): mock, aws, azure, kubernetes")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="run a scan and print a report")
    s.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    s.add_argument("--fail-on", choices=["incident", "savings", "any"], help="exit 1 if findings exist (for CI)")

    d = sub.add_parser("daily", help="watch mode: scan + optional AI summary + publish")
    d.add_argument("--model", default=os.environ.get("INFRALENS_MODEL"),
                   help="any LiteLLM model, e.g. anthropic/claude-sonnet-5-5, openai/gpt-4o-mini, ollama/llama3.1")
    d.add_argument("--out", help="write Markdown report to this file")
    d.add_argument("--github-repo", default=os.environ.get("INFRALENS_GITHUB_REPO"),
                   help="owner/repo to open a report issue in (needs GITHUB_TOKEN)")
    d.add_argument("--slack", action="store_true", help="post to SLACK_WEBHOOK_URL")

    v = sub.add_parser("serve", help="run the MCP server")
    v.add_argument("--http", action="store_true", help="Streamable HTTP instead of stdio")
    v.add_argument("--host", default=os.environ.get("INFRALENS_HOST", "127.0.0.1"),
                   help="bind address (default 127.0.0.1; containers pass 0.0.0.0)")
    v.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8080)))

    c = sub.add_parser("costs", help="billed cost per service from AWS Cost Explorer (opt-in, cached 24 h)")
    c.add_argument("--days", type=int, default=30, help="last N days to total, 1-30 (default 30)")
    c.add_argument("--refresh", action="store_true",
                   help="fetch from Cost Explorer now even if cached (each API request costs about $0.01)")
    c.add_argument("--group-by", choices=["service", "account"], default="service",
                   help="also total per AWS account (multi-account setups)")
    c.add_argument("--json", action="store_true")

    sub.add_parser("savings", help="show cost savings captured and still available")
    f = sub.add_parser("findings", help="list tracked findings")
    f.add_argument("--status")
    f.add_argument("--category", choices=["savings", "incident", "ownership"])

    a = sub.add_parser("audit", help="show, filter, verify or export the audit log of AI tool calls")
    a.add_argument("action", nargs="?", choices=["list", "verify", "export"], default="list")
    a.add_argument("--actor", help="only calls made with this key (\"local\" for stdio)")
    a.add_argument("--tool", help="only this tool")
    a.add_argument("--since", help="e.g. 24h, 7d, 30m or an ISO date")
    a.add_argument("--denied", action="store_true", help="only calls refused for lack of scope")

    k = sub.add_parser("keys", help="manage named API keys for the HTTP server (one per agent or team)")
    k.add_argument("action", choices=["create", "list", "revoke"])
    k.add_argument("name", nargs="?", help="key name, e.g. claude-desktop or sre-team")
    k.add_argument("--scope", choices=["read", "state"], default="read",
                   help="read: read-only tools; state: also acknowledge/suppress findings (default: read)")

    g = sub.add_parser("guard", help="review an OpenTofu/Terraform plan (stricter for AI-agent changes)")
    g.add_argument("--plan", action="append", required=True, help="plan JSON from `tofu show -json` (repeatable)")
    g.add_argument("--event", default=os.environ.get("GITHUB_EVENT_PATH"), help="GitHub event JSON")
    g.add_argument("--base-ref", help="git ref to diff against for module/provider source changes")
    g.add_argument("--agent", choices=["auto", "yes", "no"], default="auto")
    g.add_argument("--agent-label", default="ai-generated")
    g.add_argument("--approved-label", default="agent-guard-approved")
    g.add_argument("--required-tags", default="owner,team", help="any one of these tags satisfies the rule ('' = off)")
    g.add_argument("--max-monthly-increase", type=float, default=500.0)
    g.add_argument("--checkov-json", help="Checkov JSON report to fold in")
    g.add_argument("--infracost-json", help="Infracost JSON (breakdown or diff) to use for the cost change")
    g.add_argument("--format", choices=["markdown", "json"], default="markdown")
    g.add_argument("--out", help="also write the report to this file")
    g.add_argument("--fail-on", choices=["block", "warn", "never"], default="block")

    ex = sub.add_parser("exit-report", help="lock-in score and the cost of moving off this cloud")
    ex.add_argument("--json", action="store_true")

    fx = sub.add_parser("fixes", help="review and approve fixes that agents proposed (needs INFRALENS_FIXES=1)")
    fx.add_argument("action", choices=["list", "show", "approve", "reject"])
    fx.add_argument("id", nargs="?")
    fx.add_argument("--status", choices=["pending", "executed", "rejected", "failed", "expired", "running"])
    fx.add_argument("--yes", action="store_true", help="approve without the confirmation prompt")

    pr = sub.add_parser("prove-readonly",
                        help="check CloudTrail for write events by infralens's read-only identities (exit 1 if any)")
    pr.add_argument("--principal", action="append",
                    help="substring of the role ARN infralens runs as (repeatable; default: env "
                         "INFRALENS_READONLY_PRINCIPALS or the roles infralens-server-, infralens-agent- and "
                         "infralens-readonly)")
    pr.add_argument("--hours", type=float, default=24.0, help="how far back to look (default 24, max 2160)")
    pr.add_argument("--include-housekeeping", action="store_true",
                    help="also count sign-in, STS and CloudShell session events (skipped by default)")
    pr.add_argument("--json", action="store_true")

    pv = sub.add_parser("prove", help="write a proof file (JSON + HTML + SHA-256 manifest) for your security reviewer")
    pv.add_argument("--out", help="output folder (default ./infralens-proof-<UTC timestamp>)")
    pv.add_argument("--hours", type=float, default=24.0, help="CloudTrail look-back in hours (default 24, max 2160)")
    pv.add_argument("--no-scan", action="store_true", help="skip the scan (no API call list)")
    pv.add_argument("--no-cloudtrail", action="store_true", help="skip the CloudTrail check")
    pv.add_argument("--json", action="store_true", help="print proof.json to stdout")
    pv.add_argument("--verify", metavar="DIR", help="verify an existing proof folder against its manifest")

    sub.add_parser("services", help="list services (catalog and tags) with owner and open findings")
    cx = sub.add_parser("context", help="owner, resources, findings, savings and runbooks for one service")
    cx.add_argument("service")
    cx.add_argument("--json", action="store_true")
    ow = sub.add_parser("owner", help="who owns a resource, with the source of the answer")
    ow.add_argument("resource_id")
    ow.add_argument("--json", action="store_true")

    args = p.parse_args(argv)

    if args.cmd == "guard":
        return _guard(args)
    if args.cmd == "fixes":
        return _fixes(args)
    if args.cmd == "prove-readonly":
        return _prove_readonly(args)
    if args.cmd == "prove":
        return _prove(args)
    if args.cmd == "exit-report":
        from .exit_report import render_markdown as render_exit

        report = _engine(args).exit_report()
        print(json.dumps(report, indent=2) if args.json else render_exit(report))
        return 0

    if args.cmd == "audit":
        return _audit(args)
    if args.cmd == "keys":
        return _keys(args)

    if args.cmd == "serve":
        if args.policy:
            os.environ["INFRALENS_POLICY"] = args.policy
        from .mcp_server import serve

        serve(http=args.http, host=args.host, port=args.port)
        return 0

    eng = _engine(args)
    if args.cmd == "scan":
        r = eng.scan()
        if args.json:
            print(r.model_dump_json(indent=2))
        else:
            print(render_markdown(r, savings=eng.store.savings()))
        if args.fail_on:
            hit = {"incident": r.incidents, "savings": r.savings, "any": r.findings}[args.fail_on]
            return 1 if hit else 0
        return 0
    if args.cmd == "daily":
        from .agent import run_daily

        md = run_daily(eng, model=args.model, out=args.out, github_repo=args.github_repo, slack=args.slack)
        if not args.out:
            print(md)
        return 0
    if args.cmd == "costs":
        return _costs(args, eng)
    if args.cmd == "savings":
        print(json.dumps(eng.store.savings(), indent=2))
        return 0
    if args.cmd in ("services", "context", "owner"):
        return _context_cmd(args, eng)
    if args.cmd == "findings":
        rows = eng.store.list(status=args.status, category=args.category)
        for r in rows:
            print(f"{r['id']}  {r['status']:<12} {r['category']:<9} ${r['est_monthly_cost_usd']:>8.2f}  {r['title']}")
        return 0
    return 2


def _who(o: dict | None) -> str:
    if not o or not o.get("value"):
        return "unknown"
    return f"{o['value']} (from {o['source']}, as of {(o.get('as_of') or '?')[:10]})"


def _context_cmd(args, eng: Engine) -> int:
    from . import context as ctx
    from .models import utcnow

    findings = eng.store.list()
    if not findings:  # first run: scan so there is something to show
        eng.scan()
        findings = eng.store.list()
    if args.cmd == "services":
        rows = ctx.list_services(eng.policy, findings)
        for r in rows:
            cat = "catalog" if r["in_catalog"] else "tags"
            print(f"{r['service']:<24} {r['owner'] or 'no owner':<20} {r['open_findings']:>3} open  [{cat}]")
        return 0
    if args.cmd == "owner":
        r = ctx.who_owns(args.resource_id, eng.policy, findings)
        if args.json:
            print(json.dumps(r, indent=2))
        elif not r["found"]:
            print(r["message"])
        else:
            print(f"{r['resource_id']}: owner {_who(r['owner'])}; team {_who(r['team'])}; env {r['env'] or 'unknown'}")
            for s in r["services"]:
                print(f"  service {s['service']} owned by {s['owner']} (from {s['source']})")
        return 0
    c = ctx.service_context(args.service, eng.policy, findings, utcnow())
    if args.json:
        print(json.dumps(c, indent=2))
        return 0
    sv = c["savings"]
    print(f"{c['service']}" + (f" - {c['description']}" if c["description"] else ""))
    print(f"  owner: {_who(c['owner'])}")
    print(f"  resources: {len(c['resources'])}   open findings: {len(c['findings'])}   "
          f"reliability alerts (30d): {c['incidents_last_30d']}")
    print(f"  cost savings: ${sv['available_monthly_usd']:.2f}/mo available, "
          f"${sv['captured_monthly_usd']:.2f}/mo captured ({sv['resolved_count']} resolved)")
    for r in c["runbooks"]:
        print(f"  runbook: {r['title']} ({r['path']})")
    for s in c["sources"]:
        print(f"  source: {s['source']} as of {(s['as_of'] or '?')[:10]}" + (" [stale]" if s["stale"] else ""))
    for n in c["notes"]:
        print(f"  note: {n}")
    return 0




def _prove(args) -> int:
    from . import prove

    if args.verify:
        return prove.cli_verify(args.verify, as_json=args.json)
    if not 0 < args.hours:
        print("--hours must be greater than 0", file=sys.stderr)
        return 2
    policy = load_policy(args.policy)
    if args.provider:
        policy.providers = args.provider
    return prove.cli_prove(policy, out=args.out, hours=args.hours, scan=not args.no_scan,
                           cloudtrail=not args.no_cloudtrail, as_json=args.json)


def _prove_readonly(args, session=None) -> int:
    """0 = no writes, 1 = writes found, 2 = CloudTrail unreadable somewhere."""
    from datetime import timedelta

    from .models import utcnow
    from .readonly_proof import cloudtrail_writes, render

    env = os.environ.get("INFRALENS_READONLY_PRINCIPALS", "")
    principals = args.principal or [x.strip() for x in env.split(",") if x.strip()] or DEFAULT_READONLY_PRINCIPALS
    hours = min(max(args.hours, 0.1), 2160.0)  # CloudTrail keeps 90 days
    policy = load_policy(args.policy)
    aws_opts = policy.provider_options.get("aws", {})
    if session is None:
        import boto3

        session = boto3.session.Session(profile_name=aws_opts.get("profile"))
    now = utcnow()
    skipped: dict = {}
    found, errors = cloudtrail_writes(session, aws_opts.get("regions") or policy.regions, principals,
                                      now - timedelta(hours=hours), now,
                                      endpoint_url=aws_opts.get("endpoint_url") or os.environ.get("AWS_ENDPOINT_URL"),
                                      include_housekeeping=getattr(args, "include_housekeeping", False),
                                      skipped=skipped)
    if args.json:
        print(json.dumps({"principals": principals, "hours": hours, "writes": found, "errors": errors,
                          "housekeeping_skipped": skipped["housekeeping"]}, indent=2))
    else:
        print(render(found, errors, principals, hours, housekeeping=skipped["housekeeping"]))
    return 1 if found else (2 if errors else 0)


def _fixes(args) -> int:
    import getpass

    from .fixes import FixError, Fixes

    fx = Fixes()
    if args.action == "list":
        rows = fx.list(args.status)
        for f in rows:
            print(f"{f['id']}  {f['status']:<9} ${f['monthly_savings_usd']:>7.2f}/mo  {f['description']}"
                  f"  (by {f.get('proposed_by') or '?'})")
        if not rows:
            print("No fix proposals.")
        return 0
    if not args.id:
        print("A fix id is required, e.g. infralens fixes approve fix-1a2b3c4d5e", file=sys.stderr)
        return 2
    try:
        if args.action == "show":
            print(json.dumps(fx.get(args.id), indent=2))
            return 0
        fix = fx.get(args.id)
        if args.action == "approve" and not args.yes:
            answer = input(f"{fix['description']} in {fix['region']}. Run it now? [y/N] ")
            if answer.strip().lower() not in ("y", "yes"):
                print("Not approved.")
                return 1
        who = os.environ.get("INFRALENS_ACTOR") or getpass.getuser()
        out = fx.decide(args.id, args.action == "approve", by=f"cli:{who}", via="cli")
    except FixError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"{out['status']}: {out['description']}  {json.dumps(out['result'])}")
    return 0 if out["status"] in ("executed", "rejected") else 1


def _read_json(path):
    with open(path) as fh:
        return json.load(fh)


def _guard(args) -> int:
    from . import guard

    plans = [_read_json(p) for p in args.plan]
    event = _read_json(args.event) if args.event and os.path.exists(args.event) else None
    commits = guard.git_commit_messages(args.base_ref) if args.base_ref else []
    agent = guard.detect_agent(event, commits, mode=args.agent, agent_label=args.agent_label)
    opts = guard.Options(required_tags=tuple(t.strip() for t in args.required_tags.split(",") if t.strip()),
                         max_monthly_increase=args.max_monthly_increase, agent_label=args.agent_label,
                         approved_label=args.approved_label)
    result = guard.evaluate(
        plans, agent, opts, diff=guard.git_diff(args.base_ref) if args.base_ref else "",
        labels=guard.pr_labels(event),
        checkov=_read_json(args.checkov_json) if args.checkov_json else None,
        infracost=_read_json(args.infracost_json) if args.infracost_json else None)
    text = (json.dumps(result.to_dict(), indent=2) if args.format == "json" else guard.render_markdown(result))
    print(text)
    if args.out:
        with open(args.out, "w") as fh:
            fh.write(text + "\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary and args.format == "markdown":
        with open(summary, "a") as fh:
            fh.write(text + "\n")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as fh:
            fh.write(f"verdict={result.verdict}\nagent={str(result.agent.is_agent).lower()}\n"
                     f"monthly-cost-delta={result.monthly_cost_delta}\n")
    if args.fail_on == "never":
        return 0
    if result.verdict == "block":
        return 1
    return 1 if args.fail_on == "warn" and result.verdict == "warn" else 0


def _audit(args) -> int:
    from .audit import query, verify

    if args.action == "verify":
        r = verify()
        if r["ok"]:
            note = f" ({r['unchained']} older records from before v0.3 are not chained)" if r["unchained"] else ""
            print(f"OK: {r['checked']} records, chain intact{note}. Last hash: {r['last_hash'] or '-'}")
            return 0
        print(f"TAMPERED at line {r['line']}: {r['problem']} ({r['checked']} records checked before it)")
        return 1
    rows = query(actor=args.actor, tool=args.tool, since=args.since, denied=args.denied)
    if args.action == "export":
        for r in rows:
            print(json.dumps(r, default=str))
        return 0
    for r in rows:
        client = r.get("client") or {}
        who = r.get("actor", "local") + (f" via {client.get('name')}" if client.get("name") else "")
        status = "DENIED" if r.get("denied") else ("ok" if r.get("ok") else "error")
        print(f"{r.get('ts', '')[:19]}  {who:<32} {r.get('tool', ''):<20} {status:<6} {r.get('ms', 0)}ms")
    print(f"{len(rows)} record(s)")
    return 0


def _keys(args) -> int:
    from .keys import create_key, list_keys, revoke_key

    if args.action == "list":
        rows = list_keys()
        for r in rows:
            print(f"{r['name']:<24} {r['scope']:<6} created {str(r.get('created') or '')[:10]}")
        if os.environ.get("INFRALENS_API_TOKEN"):
            print(f"{'default':<24} state  (INFRALENS_API_TOKEN)")
        if not rows and not os.environ.get("INFRALENS_API_TOKEN"):
            print("No keys yet: infralens keys create <name> --scope read")
        return 0
    if not args.name:
        print("A key name is required, e.g. infralens keys create claude-desktop", file=sys.stderr)
        return 2
    if args.action == "create":
        try:
            token = create_key(args.name, args.scope)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"Created key '{args.name}' (scope: {args.scope}). Copy it now; it is not shown again:\n\n{token}\n")
        print("Clients send it as:  Authorization: Bearer <key>")
        return 0
    if revoke_key(args.name):
        print(f"Revoked key '{args.name}'.")
        return 0
    print(f"No key named '{args.name}'.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
