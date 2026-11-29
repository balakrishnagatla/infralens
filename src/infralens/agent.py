"""Watch mode: the proactive daily scan.

Runs a scan, optionally asks ANY LLM (Claude, OpenAI, Ollama, ... via LiteLLM) for a short triage
summary, and publishes a Markdown report to a file, stdout, a GitHub Issue or a Slack webhook.
Schedule it with cron, EventBridge, GitHub Actions or Azure Container Apps jobs.
"""

from __future__ import annotations

import json
import os
import urllib.request

from .engine import Engine
from .models import ScanResult
from .report import render_markdown
from .safety import mask, write_audit

SYSTEM = ("You are an SRE + FinOps assistant. You receive a JSON cloud scan. Write a triage summary in "
          "<=150 words, positive and action-oriented: 1) reliability alerts that need attention now and their "
          "likely cause, 2) the biggest cost savings opportunities with owner, 3) one-line overall verdict. "
          "Only use facts in the JSON. Never claim anything was fixed.")


def ai_summary(r: ScanResult, model: str) -> str | None:
    """model examples: 'anthropic/claude-sonnet-5-5', 'openai/gpt-4o-mini', 'ollama/llama3.1'."""
    try:
        from litellm import completion
    except ImportError:
        return None
    payload = mask({
        "monthly_savings_usd": r.monthly_savings_usd,
        "incidents": [{k: f.model_dump(mode="json")[k] for k in
                       ("title", "severity", "resource_id", "evidence", "team", "owner")} for f in r.incidents],
        "savings": [{"title": f.title, "usd_month": f.est_monthly_cost_usd, "team": f.team, "owner": f.owner,
                   "resource": f.resource_id} for f in r.savings[:15]],
        "ownership_gap_count": len(r.ownership),
    })
    try:
        resp = completion(model=model, messages=[{"role": "system", "content": SYSTEM},
                                                 {"role": "user", "content": json.dumps(payload, default=str)}],
                          max_tokens=400, temperature=0.2)
        write_audit({"tool": "agent.ai_summary", "model": model, "ok": True})
        return resp.choices[0].message.content
    except Exception as exc:  # noqa: BLE001 - the report must still ship without AI
        write_audit({"tool": "agent.ai_summary", "model": model, "ok": False, "error": str(exc)})
        return None


def _post(url: str, body: dict, headers: dict) -> int:
    if not url.startswith("https://"):
        raise ValueError("refusing to publish to a non-HTTPS URL")
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=30) as resp:  # https-only (checked above)  # nosec B310
        return resp.status


def publish_github_issue(repo: str, title: str, body: str, token: str) -> int:
    return _post(f"https://api.github.com/repos/{repo}/issues",
                 {"title": title, "body": body[:65000], "labels": ["infralens"]},
                 {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                  "Content-Type": "application/json"})


def publish_slack(webhook: str, text: str) -> int:
    return _post(webhook, {"text": text[:39000]}, {"Content-Type": "application/json"})


def run_daily(engine: Engine, model: str | None = None, out: str | None = None,
              github_repo: str | None = None, slack: bool = False) -> str:
    r = engine.scan()
    summary = ai_summary(r, model) if model else None
    md = render_markdown(r, savings=engine.store.savings(), ai_summary=summary)
    if out:
        with open(out, "w") as fh:
            fh.write(md)
    if github_repo and os.environ.get("GITHUB_TOKEN"):
        title = (f"infralens discoveries: ${r.monthly_savings_usd:,.0f}/mo cost savings available, "
                 f"{len(r.incidents)} reliability alerts "
                 f"({r.started_at:%Y-%m-%d})")
        publish_github_issue(github_repo, title, md, os.environ["GITHUB_TOKEN"])
    if slack and os.environ.get("SLACK_WEBHOOK_URL"):
        publish_slack(os.environ["SLACK_WEBHOOK_URL"], md)
    write_audit({"tool": "agent.run_daily", "ok": True, "findings": len(r.findings),
                 "new": len(r.new_ids), "resolved": len(r.resolved_ids)})
    return md
