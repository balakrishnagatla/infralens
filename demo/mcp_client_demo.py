"""Talk to a running infralens MCP server exactly like Claude/ChatGPT would (over Streamable HTTP).

    python demo/mcp_client_demo.py http://localhost:8080/mcp  $INFRALENS_API_TOKEN
"""

import json
import sys

import anyio
import httpx2 as httpx  # the HTTP client the MCP SDK itself uses
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client


def payload(res):
    return res.structured_content or json.loads(res.content[0].text)


async def main(url: str, token: str) -> None:
    async with httpx.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=60) as hc, \
            Client(streamable_http_client(url, http_client=hc)) as c:
        tools = (await c.list_tools()).tools
        print(f"Connected. {len(tools)} tools: {', '.join(t.name for t in tools)}\n")

        scan = payload(await c.call_tool("scan", {}))
        s = scan["summary"]
        print(f"DISCOVERIES {s['discoveries']}:  cost savings available=${s['monthly_savings_usd']}/mo "
              f"(${s['annual_savings_usd']}/yr)  reliability alerts={s['reliability_alerts']}  "
              f"ownership gaps={s['ownership_gaps']}  new={s['new_since_last_scan']}")
        for f in scan["incidents"]:
            print(f"  RELIABILITY ALERT [{f['severity']}] {f['title']}")
            for m in f["evidence"].get("top_messages", [])[:2]:
                print(f"     log: {m}")
        for f in scan["savings"]:
            print(f"  COST SAVINGS OPPORTUNITY ${f['est_monthly_cost_usd']:>7.2f}/mo  {f['title']}  "
                  f"({'owner: ' + f['owner'] if f.get('owner') else 'owner needed'})")

        logs = payload(await c.call_tool("search_logs", {"query": "pool exhausted", "source": "/ecs/payment-api"}))
        print(f"\nsearch_logs('pool exhausted') -> {logs['count']} lines, e.g. {logs['lines'][0]['message']!r}")
        leaked = [ln for ln in logs["lines"] if "DemoOnly-Pass1" in ln["message"]]
        print(f"secret leak check: {'FAILED' if leaked else 'ok, passwords masked'}")
        print("\nsavings_report ->", payload(await c.call_tool("savings_report", {})))


if __name__ == "__main__":
    anyio.run(main, sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080/mcp",
              sys.argv[2] if len(sys.argv) > 2 else "change-me-local-demo")
