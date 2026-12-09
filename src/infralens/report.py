"""Human-readable Markdown report (used for GitHub Issues, Slack, the CLI and the daily agent)."""

from __future__ import annotations

from .models import ScanResult, Severity

ICON = {Severity.CRITICAL: "🔴", Severity.HIGH: "🟠", Severity.MEDIUM: "🟡", Severity.LOW: "⚪"}


def _who(f) -> str:
    who = " / ".join(x for x in (f.team, f.owner) if x)
    return who or "_owner needed_"


def _when(minutes_before: float) -> str:
    if minutes_before < 0:
        return f"{abs(minutes_before)} min after it started"
    return f"{minutes_before} min before it started"


def render_markdown(r: ScanResult, savings: dict | None = None, ai_summary: str | None = None) -> str:
    new = set(r.new_ids)
    lines = [
        f"# infralens daily discoveries: {r.started_at:%Y-%m-%d %H:%M} UTC",
        "",
        f"**Clouds scanned:** {', '.join(r.providers)} · "
        f"**Discoveries:** {len(r.findings)} · "
        f"**Cost savings available:** ${r.monthly_savings_usd:,.2f}/mo (${r.monthly_savings_usd * 12:,.0f}/yr) "
        f"across {len(r.savings)} resources · **Reliability alerts:** {len(r.incidents)} · "
        f"**Ownership gaps:** {len(r.ownership)} · "
        f"**New today:** {len(new)} · **Resolved since last scan:** {len(r.resolved_ids)}"
        f"{' 🎉' if r.resolved_ids else ''}",
        "",
    ]
    if ai_summary:
        lines += ["## AI summary", "", ai_summary.strip(), ""]
    if r.incidents:
        lines += ["## 🛡️ Reliability alerts: catch it before customers do", ""]
        for f in r.incidents:
            tag = " `NEW`" if f.id in new else ""
            lines.append(f"### {ICON[f.severity]} {f.title}{tag}")
            lines.append(f"- **Where:** {f.cloud} / {f.account} / {f.region} · `{f.resource_id}` · "
                         f"owner: {_who(f)}")
            for msg in f.evidence.get("top_messages", [])[:3]:
                lines.append(f"- Log: `{msg}`")
            for s in f.evidence.get("suspected_changes", [])[:2]:
                mark = " ⬅ same service" if s.get("matches_service") else ""
                lines.append(f"- **Likely cause:** `{s['action']}` on `{s['resource']}` by `{s['actor']}`, "
                             f"{_when(s['minutes_before_incident'])}{mark}")
            if f.recommendation:
                lines.append(f"- **Suggested next step:** {f.recommendation}")
            lines.append(f"- id: `{f.id}`")
            lines.append("")
    if r.savings:
        lines += ["## 💰 Cost savings opportunities: money you can get back", "",
                  "| | Resource | What we discovered | $/mo | Owner | Suggested action |", "|---|---|---|---:|---|---|"]
        for f in r.savings:
            tag = " 🆕" if f.id in new else ""
            fix = f.recommendation.replace("|", "\\|")
            billed = (f" (billed ${f.billed_monthly_usd:,.2f} over 30 days)"
                      if f.billed_monthly_usd is not None else "")
            lines.append(f"| {ICON[f.severity]}{tag} | `{f.resource_id}` ({f.cloud}/{f.region}) | {f.title}{billed} | "
                         f"{f.est_monthly_cost_usd:,.2f} | {_who(f)} | {fix} |")
        lines.append(f"| | | **Total cost savings available** | **{r.monthly_savings_usd:,.2f}** | | |")
        lines.append("")
    if r.ownership:
        lines += [f"## 🏷️ Ownership gaps: {len(r.ownership)} resources waiting for an owner", ""]
        for f in r.ownership[:15]:
            lines.append(f"- `{f.resource_id}` ({f.cloud}): add {', '.join(f.evidence.get('missing', []))}")
        if len(r.ownership) > 15:
            lines.append(f"- …and {len(r.ownership) - 15} more")
        lines.append("")
    if savings:
        lines += ["## 🏆 Impact so far", "",
                  f"- Cost savings captured: **${savings['realised_monthly_savings_usd']:,.2f}/mo** "
                  f"(${savings['realised_annual_savings_usd']:,.0f}/yr) from "
                  f"{savings['captured_savings_findings']} resolved resources",
                  f"- Cost savings still available: ${savings['open_monthly_savings_usd']:,.2f}/mo",
                  f"- Reliability alerts raised early: {savings['incidents_detected_total']} · "
                  f"Scans run: {savings['scans_run']}",
                  ""]
    if r.errors:
        lines += ["## ⚠️ Scan notes", ""] + [f"- {e}" for e in r.errors] + [""]
    footer = ("_infralens is read-only: it changes nothing unless a person approves a fix. "
              "Costs are list-price estimates unless marked billed (AWS Cost Explorer)._")
    lines += ["---", footer]
    return "\n".join(lines)
