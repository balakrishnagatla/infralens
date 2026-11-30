"""infralens command line."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .engine import Engine
from .policy import load_policy
from .report import render_markdown


def _engine(args) -> Engine:
    policy = load_policy(args.policy)
    if args.provider:
        policy.providers = args.provider
    return Engine(policy)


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

    args = p.parse_args(argv)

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
    if args.cmd == "savings":
        print(json.dumps(eng.store.savings(), indent=2))
        return 0
    if args.cmd == "findings":
        rows = eng.store.list(status=args.status, category=args.category)
        for r in rows:
            print(f"{r['id']}  {r['status']:<12} {r['category']:<9} ${r['est_monthly_cost_usd']:>8.2f}  {r['title']}")
        return 0
    return 2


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
