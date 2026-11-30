"""Render the README / launch visuals from real infralens output.

    python docs/images/render.py <client_output.txt> <report.md>

client_output.txt: output of demo/mcp_client_demo.py against the docker-compose demo
report.md:         output of `infralens -p mock daily --out report.md`

    python docs/images/render.py --brand     # just architecture.png and social-preview.png
Needs: pip install playwright markdown  (uses a local Chrome/Chromium)
"""

import html
import os
import shutil
import sys
from pathlib import Path

import markdown
from playwright.sync_api import sync_playwright

OUT = Path(__file__).parent
FONT = "-apple-system, 'Segoe UI', Inter, Helvetica, Arial, sans-serif"
MONO = "'JetBrains Mono', 'SF Mono', Menlo, Consolas, monospace"
NAVY, TEAL, AMBER, INK = "#0b1f3a", "#14b8a6", "#f59e0b", "#e2e8f0"

ARCH = """
<div class="arch">
  <div class="col">
    <div class="h">Any cloud</div>
    <div class="chip">AWS</div><div class="chip">Kubernetes</div>
    <div class="chip">Azure <span>beta</span></div><div class="chip dim">GCP · …</div>
  </div>
  <div class="arrow">➜</div>
  <div class="core">
    <div class="logo">infralens</div>
    <div class="row"><b>Provider plugins</b> → one <b>Discovery</b> schema</div>
    <div class="row">Policy as code · ownership · <b>"what changed?"</b> correlation</div>
    <div class="row">Lifecycle + dedupe · <b>cost savings tracking</b></div>
    <div class="row safe">Read-only IAM · secret masking · audit log</div>
    <div class="modes"><span>Ask mode · chat with your cloud</span><span>Watch mode · daily discoveries</span></div>
  </div>
  <div class="arrow">➜<small>MCP</small></div>
  <div class="col">
    <div class="h">Any AI</div>
    <div class="chip">Claude</div><div class="chip">ChatGPT</div>
    <div class="chip">Cursor / VS Code</div><div class="chip">Ollama (local)</div>
  </div>
</div>"""

ARCH_CSS = f"""
.arch{{display:flex;align-items:center;gap:18px}}
.col{{display:flex;flex-direction:column;gap:10px;width:190px}}
.h{{color:{TEAL};font-weight:700;letter-spacing:.08em;text-transform:uppercase;font-size:13px}}
.chip{{background:#12305a;border:1px solid #1e4a80;border-radius:10px;padding:10px 12px;font-weight:600}}
.chip span{{color:{AMBER};font-size:12px;margin-left:4px}} .chip.dim{{opacity:.6;font-weight:500}}
.arrow{{color:{TEAL};font-size:30px;display:flex;flex-direction:column;align-items:center}}
.arrow small{{font-size:12px;font-weight:700;letter-spacing:.1em}}
.core{{flex:1;background:linear-gradient(160deg,#103a63,#0d2a4a);border:2px solid {TEAL};border-radius:16px;padding:20px 22px}}
.logo{{font-size:28px;font-weight:800;margin-bottom:10px}}
.row{{padding:7px 0;border-bottom:1px solid #1e4a80;font-size:15px}} .row b{{color:#fff}}
.row.safe{{color:{TEAL};font-weight:600;border-bottom:none}}
.modes{{display:flex;gap:8px;margin-top:10px}}
.modes span{{flex:1;background:{AMBER};color:{NAVY};border-radius:8px;padding:7px 8px;font-size:12.5px;font-weight:700;text-align:center}}
"""


def page(body: str, css: str, width: int) -> str:
    return (f"<html><head><meta charset='utf-8'><style>*{{box-sizing:border-box}}"
            f"body{{margin:0;font-family:{FONT};color:{INK};width:{width}px}}{css}</style></head>"
            f"<body>{body}</body></html>")


def architecture() -> str:
    css = f"body{{background:{NAVY};padding:34px}}" + ARCH_CSS
    return page(ARCH, css, 1200)


def terminal(text: str) -> str:
    lines = []
    for ln in text.rstrip().splitlines():
        e = html.escape(ln)
        if ln.startswith("DISCOVERIES"):
            e = f"<b style='color:#fff'>{e}</b>"
        elif "RELIABILITY ALERT" in ln:
            e = e.replace("RELIABILITY ALERT", "<span style='color:#f87171;font-weight:700'>RELIABILITY ALERT</span>")
        elif "COST SAVINGS OPPORTUNITY" in ln:
            e = e.replace("COST SAVINGS OPPORTUNITY", f"<span style='color:{TEAL};font-weight:700'>COST SAVINGS</span>")
        elif ln.strip().startswith("log:"):
            e = f"<span style='color:#94a3b8'>{e}</span>"
        elif "secret leak check" in ln:
            e = f"<span style='color:{TEAL}'>{e}</span>"
        lines.append(e)
    cmd = ("<span style='color:#94a3b8'>$</span> python demo/mcp_client_demo.py "
           "http://localhost:8080/mcp $INFRALENS_API_TOKEN")
    body = (f"<div class='win'><div class='bar'><i style='background:#ff5f57'></i><i style='background:#febc2e'></i>"
            f"<i style='background:#28c840'></i><span>infralens · MCP over HTTP · simulated AWS account</span></div>"
            f"<pre>{cmd}\n" + "\n".join(lines) + "</pre></div>")
    css = (f"body{{background:#e2e8f0;padding:28px}} .win{{background:#0f172a;border-radius:12px;overflow:hidden;"
           f"box-shadow:0 20px 50px rgba(15,23,42,.35)}} .bar{{background:#1e293b;padding:11px 14px;display:flex;"
           f"gap:8px;align-items:center}} .bar i{{width:12px;height:12px;border-radius:50%;display:inline-block}}"
           f" .bar span{{color:#94a3b8;font-size:13px;margin-left:10px}} pre{{margin:0;padding:18px 20px;"
           f"font-family:{MONO};font-size:13.5px;line-height:1.55;color:#cbd5e1;white-space:pre-wrap}}")
    return page(body, css, 1240)


def report(md_text: str) -> str:
    md_text = md_text.split("## 🏆 Impact so far")[0]
    body = "<div class='doc'>" + markdown.markdown(md_text, extensions=["tables"]) + "</div>"
    css = ("body{background:#f6f8fa;padding:28px;color:#1f2328} .doc{background:#fff;border:1px solid #d0d7de;"
           "border-radius:12px;padding:26px 32px} h1{font-size:24px;border-bottom:1px solid #d8dee4;"
           "padding-bottom:10px;margin-top:0} h2{font-size:19px;margin-top:26px} h3{font-size:15.5px;"
           "margin:16px 0 6px} li{margin:3px 0;font-size:14px} p{font-size:14px} code{background:#eff1f3;"
           "padding:1px 5px;border-radius:5px;font-size:12.5px} table{border-collapse:collapse;font-size:13px;"
           "width:100%} th,td{border:1px solid #d0d7de;padding:6px 8px;text-align:left;vertical-align:top}"
           " th{background:#f6f8fa}")
    return page(body, css, 1240)


def hero(monthly: str, annual: str, alerts: str, gaps: str) -> str:
    body = f"""
<div class="top"><div class="tag">Open source · MCP · Platform engineering</div>
<h1>infralens</h1>
<p class="sub">Discover <b>cloud cost savings</b> and catch <b>reliability issues early</b><br>across any cloud, through any AI.</p></div>
<div class="stats">
  <div class="s"><div class="n">{monthly}</div><div class="l">cost savings available / month<br><small>{annual} per year</small></div></div>
  <div class="s"><div class="n">{alerts}</div><div class="l">reliability alerts<br><small>each with "what changed?"</small></div></div>
  <div class="s"><div class="n">{gaps}</div><div class="l">ownership gaps<br><small>routed to the right team</small></div></div>
</div>
<div class="archwrap">{ARCH}</div>
<div class="how">
  <div class="c"><div class="k">01 · Discover</div>Idle VMs, unattached disks, quiet databases and unused IPs, each with an owner, a $/month estimate and a ready-to-run action.</div>
  <div class="c"><div class="k">02 · Explain</div>Error spikes and alarms are matched to the deploy or config change that happened just before them.</div>
  <div class="c"><div class="k">03 · Prove</div>A daily discoveries report tracks what is new, what got resolved and the cost savings captured.</div>
</div>
<div class="foot"><span>Read-only by design · secrets masked · every AI action audited</span>
<span>github.com/balakrishnagatla/infralens</span></div>"""
    css = (f"body{{background:radial-gradient(1200px 600px at 10% -10%,#16467a,{NAVY});padding:56px 56px 40px;"
           f"height:1200px;display:flex;flex-direction:column;gap:34px}} .tag{{color:{TEAL};font-weight:700;"
           f"letter-spacing:.12em;text-transform:uppercase;font-size:15px}} h1{{font-size:84px;margin:8px 0 6px;"
           f"color:#fff;letter-spacing:-.02em}} .sub{{font-size:30px;line-height:1.35;margin:0;color:#cbd5e1}}"
           f" .sub b{{color:#fff}} .stats{{display:flex;gap:18px}} .s{{flex:1;background:rgba(255,255,255,.06);"
           f"border:1px solid #1e4a80;border-radius:16px;padding:22px}} .n{{font-size:46px;font-weight:800;"
           f"color:{TEAL}}} .s:nth-child(2) .n{{color:{AMBER}}} .s:nth-child(3) .n{{color:#93c5fd}}"
           f" .l{{font-size:18px;color:#e2e8f0;margin-top:4px}} .l small{{color:#94a3b8;font-size:14.5px}}"
           f" .how{{display:flex;gap:18px}} .c{{flex:1;background:rgba(20,184,166,.08);border-left:4px solid {TEAL};"
           f"border-radius:10px;padding:18px 20px;font-size:18px;line-height:1.45;color:#cbd5e1}}"
           f" .k{{color:#fff;font-weight:800;font-size:19px;margin-bottom:6px}}"
           f" .archwrap{{transform:scale(.97);transform-origin:left top}} .foot{{margin-top:auto;display:flex;"
           f"justify-content:space-between;font-size:17px;color:#94a3b8;border-top:1px solid #1e4a80;padding-top:18px}}"
           f" .foot span:last-child{{color:#fff;font-weight:700}}" + ARCH_CSS)
    return page(body, css, 1200)


# Facts from real runs (wiki: Real Infrastructure Testing), not the simulated demo.
REAL_RESULTS = [("5 / 5", "found on a real AWS account"),
                ("7 / 7", "found on a real Kubernetes cluster"),
                ("0", "write permissions needed")]


def social() -> str:
    stats = "".join(f'<div class="s"><div class="n">{n}</div><div class="l">{lbl}</div></div>'
                    for n, lbl in REAL_RESULTS)
    body = f"""
<div class="tag">Open source · MCP server · Platform engineering</div>
<h1>infralens</h1>
<p class="sub">Discover <b>cloud cost savings</b> and catch <b>reliability issues early</b>,<br>
across any cloud, through any AI.</p>
<div class="row">{stats}</div>
<div class="flow"><span>AWS · Kubernetes · Azure</span><b>→ infralens →</b><span>Claude · ChatGPT · Cursor · local models</span></div>
<div class="foot">Read-only · secrets masked · audited &nbsp;&nbsp;|&nbsp;&nbsp; <b>github.com/balakrishnagatla/infralens</b></div>"""
    css = (f"body{{background:radial-gradient(900px 500px at 0% 0%,#16467a,{NAVY});padding:44px 56px;height:640px;"
           f"display:flex;flex-direction:column;gap:18px}} .tag{{color:{TEAL};font-weight:700;letter-spacing:.12em;"
           f"text-transform:uppercase;font-size:15px}} h1{{font-size:76px;margin:0;color:#fff;letter-spacing:-.02em;"
           f"line-height:1}} .sub{{font-size:27px;line-height:1.35;margin:0;color:#cbd5e1}} .sub b{{color:#fff}}"
           f" .row{{display:flex;gap:16px}} .s{{flex:1;background:rgba(255,255,255,.06);border:1px solid #1e4a80;"
           f"border-radius:14px;padding:14px 20px}} .n{{font-size:38px;font-weight:800;color:{TEAL}}}"
           f" .s:nth-child(2) .n{{color:{AMBER}}} .s:nth-child(3) .n{{color:#93c5fd}} .l{{font-size:17px}}"
           f" .flow{{display:flex;gap:14px;align-items:center;font-size:19px}} .flow span{{background:#12305a;"
           f"border:1px solid #1e4a80;border-radius:10px;padding:8px 14px}} .flow b{{color:{TEAL};font-size:21px}}"
           f" .foot{{margin-top:auto;font-size:16px;color:#94a3b8}} .foot b{{color:#fff}}")
    return page(body, css, 1280)


def shoot(pw, html_doc: str, name: str, width: int, height: int | None = None) -> None:
    exe = shutil.which("google-chrome") or shutil.which("chromium") or os.environ.get("CHROME")
    browser = pw.chromium.launch(executable_path=exe) if exe else pw.chromium.launch()
    pg = browser.new_page(viewport={"width": width, "height": height or 100}, device_scale_factor=2)
    pg.set_content(html_doc)
    pg.screenshot(path=str(OUT / name), full_page=height is None)
    browser.close()
    print("wrote", OUT / name)


if __name__ == "__main__":
    if sys.argv[1:] == ["--brand"]:  # images that need no demo output
        with sync_playwright() as pw:
            shoot(pw, architecture(), "architecture.png", 1200)
            shoot(pw, social(), "social-preview.png", 1280, 640)
        sys.exit(0)
    client, rep = Path(sys.argv[1]).read_text(), Path(sys.argv[2]).read_text()
    first = next(ln for ln in client.splitlines() if ln.startswith("DISCOVERIES"))
    monthly = f"${float(first.split('available=$')[1].split('/mo')[0]):,.2f}"
    annual = "$" + f"{int(first.split('($')[1].split('/yr')[0]):,}"
    alerts = first.split("reliability alerts=")[1].split()[0]
    gaps = first.split("ownership gaps=")[1].split()[0]
    with sync_playwright() as pw:
        shoot(pw, architecture(), "architecture.png", 1200)
        shoot(pw, terminal("\n".join(client.splitlines()[:16])), "mcp-scan.png", 1240)
        shoot(pw, report(rep), "daily-discoveries.png", 1240)
        shoot(pw, hero(monthly, annual, alerts, gaps), "linkedin-hero.png", 1200, 1200)
        shoot(pw, social(), "social-preview.png", 1280, 640)
