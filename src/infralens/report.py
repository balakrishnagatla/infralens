"""Human-readable Markdown report (used for GitHub Issues, Slack, the CLI and the daily agent)."""

from __future__ import annotations

from .models import ScanResult, Severity

ICON = {Severity.CRITICAL: "🔴", Severity.HIGH: "🟠", Severity.MEDIUM: "🟡", Severity.LOW: "⚪"}


def _who(f) -> str:
    who = " / ".join(x for x in (f.team, f.owner) if x)
    return who or "**unowned**"


def render_markdown(r: ScanResult, savings: dict | None = None, ai_summary: str | None = None) -> str:
    new = set(r.new_ids)
    lines = [
        f"# infralens daily cloud health report: {r.started_at:%Y-%m-%d %H:%M} UTC",
        "",
        f"**Clouds scanned:** {', '.join(r.providers)} · "
        f"**Incidents:** {len(r.incidents)} · "
        f"**Waste:** ${r.monthly_waste_usd:,.2f}/mo (${r.monthly_waste_usd * 12:,.0f}/yr) in "
        f"{len(r.waste)} resources · **Hygiene:** {len(r.hygiene)} · "
        f"**New since last scan:** {len(new)} · **Fixed since last scan:** {len(r.resolved_ids)}",
        "",
    ]
    if ai_summary:
        lines += ["## AI summary", "", ai_summary.strip(), ""]
    if r.incidents:
        lines += ["## 🚨 Incidents and early warnings", ""]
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
                             f"{s['minutes_before_incident']} min before it started{mark}")
            if f.recommendation:
                lines.append(f"- **Suggested next step:** {f.recommendation}")
            lines.append(f"- id: `{f.id}`")
            lines.append("")
    if r.waste:
        lines += ["## 💸 Waste: money spent on nothing", "",
                  "| | Resource | What | $/mo | Owner | Suggested fix |", "|---|---|---|---:|---|---|"]
        for f in r.waste:
            tag = " 🆕" if f.id in new else ""
            fix = f.recommendation.replace("|", "\\|")
            lines.append(f"| {ICON[f.severity]}{tag} | `{f.resource_id}` ({f.cloud}/{f.region}) | {f.title} | "
                         f"{f.est_monthly_cost_usd:,.2f} | {_who(f)} | {fix} |")
        lines.append(f"| | | **Total** | **{r.monthly_waste_usd:,.2f}** | | |")
        lines.append("")
    if r.hygiene:
        lines += [f"## 🏷️ Hygiene ({len(r.hygiene)} resources missing ownership tags)", ""]
        for f in r.hygiene[:15]:
            lines.append(f"- `{f.resource_id}` ({f.cloud}): missing {', '.join(f.evidence.get('missing', []))}")
        if len(r.hygiene) > 15:
            lines.append(f"- …and {len(r.hygiene) - 15} more")
        lines.append("")
    if savings:
        lines += ["## 📈 Impact so far", "",
                  f"- Realised savings: **${savings['realised_monthly_savings_usd']:,.2f}/mo** "
                  f"(${savings['realised_annual_savings_usd']:,.0f}/yr) from "
                  f"{savings['resolved_waste_findings']} fixed resources",
                  f"- Waste still open: ${savings['open_monthly_waste_usd']:,.2f}/mo",
                  f"- Incidents detected: {savings['incidents_detected_total']} · Scans run: {savings['scans_run']}",
                  ""]
    if r.errors:
        lines += ["## ⚠️ Scan errors", ""] + [f"- {e}" for e in r.errors] + [""]
    lines += ["---", "_infralens is read-only: it never changes your cloud. Costs are list-price estimates._"]
    return "\n".join(lines)
