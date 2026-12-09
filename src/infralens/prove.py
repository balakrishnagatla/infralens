"""`infralens prove`: one proof file a team can hand to its security reviewer.

A scan runs with a recorder on every AWS session (including the sessions created for assumed roles), so the
proof lists each API call actually made (service, operation, region, account, count) and classifies it as a read
or not. Next to that it carries the CloudTrail check from `prove-readonly`, the audit-log hash-chain check, the
per-agent policies in force, and who infralens runs as.

Output folder: proof.json (machine readable), proof.html (one self-contained page, no external assets) and
MANIFEST.sha256 (sha256sum-compatible). `infralens prove --verify DIR` recomputes the hashes and re-derives the
verdict from the data, so an edited file or a verdict that does not follow from the data is reported.

Limits (also in the README): the manifest is not signed, so someone who can rewrite all three files can forge a
consistent proof; keep the manifest hash somewhere else if that matters. A chain check cannot see records cut off
the end of the audit log, so the proof records the last record's hash to compare against later.
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import platform
import re
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .readonly_proof import (
    DEFAULT_READONLY_PRINCIPALS,
    cloudtrail_writes,
    is_read_operation,
)
from .safety import mask

SCHEMA_VERSION = 1
PROOF_FILES = ("proof.json", "proof.html")
MANIFEST = "MANIFEST.sha256"
_CALLER = ""  # account of calls made with the caller's own credentials (resolved when the proof is built)


# ---------------------------------------------------------------- call recorder
class CallRecorder:
    """Counts every AWS API call made through the sessions it is attached to, by account, service, operation, region.

    Attach the caller's session (`attach(session)`) and pass `recorder.attach` as the AWS provider's
    `session_hook` so sessions for assumed roles are recorded too. Safe to use from the provider's worker threads.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counts: dict[tuple[str, str, str, str], int] = {}

    def attach(self, session: Any, account: str | None = None) -> None:
        def _hook(model, context=None, **_kw):
            acct = account or getattr(session, "_infralens_account", None) or _CALLER
            key = (acct, model.service_model.service_name, model.name, (context or {}).get("client_region") or "")
            with self._lock:
                self._counts[key] = self._counts.get(key, 0) + 1

        session._session.register("before-call", _hook)  # the botocore session behind boto3

    def calls(self, caller_account: str) -> list[dict]:
        with self._lock:
            items = list(self._counts.items())
        merged: dict[tuple[str, str, str, str], int] = {}
        for (acct, svc, op, region), n in items:
            k = (acct or caller_account, svc, op, region)
            merged[k] = merged.get(k, 0) + n
        return [{"account": a, "service": s, "operation": o, "region": r, "count": n,
                 "read": is_read_operation(o, s)} for (a, s, o, r), n in sorted(merged.items())]


# ---------------------------------------------------------------- building the proof
def _role_name(arn: str) -> str | None:
    """Role name from a role ARN (`:role/<path>/<name>`) or an assumed-role ARN (`:assumed-role/<name>/<session>`)."""
    tail = (arn or "").split(":", 5)[-1]
    if tail.startswith("assumed-role/"):
        parts = tail.split("/")
        return parts[1] if len(parts) > 1 else None
    if tail.startswith("role/"):
        return tail.split("/")[-1]
    return None


def _non_reads(api_calls: list[dict]) -> list[dict]:
    return [c for c in api_calls if not is_read_operation(c["operation"], c["service"])]


def _totals(api_calls: list[dict]) -> dict:
    bad = _non_reads(api_calls)
    return {"calls": sum(c["count"] for c in api_calls),
            "distinct_operations": len({(c["service"], c["operation"]) for c in api_calls}),
            "read_calls": sum(c["count"] for c in api_calls) - sum(c["count"] for c in bad),
            "non_read_calls": sum(c["count"] for c in bad),
            "accounts": len({c["account"] for c in api_calls}),
            "regions": len({c["region"] for c in api_calls if c["region"]})}


def compute_verdict(proof: dict) -> tuple[str, list[str]]:
    """The verdict follows from the data alone (calls are re-classified here), so it can be re-derived later."""
    reasons: list[str] = []
    bad = _non_reads((proof.get("scan") or {}).get("api_calls") or [])
    if bad:
        ops = sorted({f"{c['service']}:{c['operation']}" for c in bad})
        reasons.append(f"the scan made {sum(c['count'] for c in bad)} non-read AWS call(s): {', '.join(ops)}")
    ct = proof.get("cloudtrail") or {}
    if ct.get("write_events_found") or ct.get("details"):
        reasons.append(f"CloudTrail shows {ct.get('write_events_found') or len(ct.get('details'))} write "
                       "event(s) by infralens's read-only identities")
    audit = proof.get("audit_log") or {}
    if not audit.get("chain_ok", False):
        reasons.append(f"audit log chain is broken at record {audit.get('first_bad_record')}: "
                       f"{audit.get('problem') or 'unknown problem'}")
    return ("FAIL" if reasons else "PASS"), reasons


def _caller_arn(prov: Any) -> str:
    try:
        return str(prov._identity().get("Arn") or "unknown")
    except Exception:  # noqa: BLE001
        return "unknown"


def _aws_targets(prov: Any) -> list[tuple[str, str, Any, str]]:
    """(account id, name, provider for that account, how it is reached) for each account the scan used."""
    children = dict(getattr(prov, "_children", {}) or {})
    if prov.multi and children:
        out = []
        for acct, (child, _exp) in sorted(children.items()):
            out.append((acct, child.account_name or acct, child, "current credentials" if child.session is prov.session
                        else "assumed role"))
        return out
    return [(prov.account, prov.account_name or prov.account, prov, "current credentials")]


def _principals(prov: Any | None) -> list[str]:
    env = os.environ.get("INFRALENS_READONLY_PRINCIPALS", "")
    found = [x.strip() for x in env.split(",") if x.strip()] or list(DEFAULT_READONLY_PRINCIPALS)
    if prov is not None and prov.multi:
        extra = f"role/{prov.multi.role_name}"
        if extra not in found:
            found.append(extra)
    return found


def _audit_section() -> dict:
    from .audit import verify

    r = verify()
    out: dict[str, Any] = {"records": r["checked"] + r["unchained"], "chained_records": r["checked"],
                           "unchained_records": r["unchained"], "chain_ok": bool(r["ok"]),
                           "last_hash": r.get("last_hash")}
    if not r["ok"]:
        out["first_bad_record"] = r.get("line")
        out["problem"] = r.get("problem")
    return out


def _cloudtrail_section(prov: Any | None, hours: float, now: datetime) -> dict:
    sec: dict[str, Any] = {"checked": False, "window_hours": hours, "write_events_found": 0, "details": []}
    if prov is None:
        sec["error"] = "not checked: the AWS provider is not part of this run"
        return sec
    principals = _principals(prov)
    sec["principals"] = principals
    details: list[dict] = []
    errors: list[str] = []
    skipped = 0
    try:
        for acct, _name, child, _how in _aws_targets(prov):
            counted: dict = {}
            found, errs = cloudtrail_writes(child.session, list(prov.regions), principals,
                                            now - timedelta(hours=hours), now, endpoint_url=prov.endpoint,
                                            skipped=counted)
            details += [{"account": acct, **f} for f in found]
            errors += [f"{acct}: {e}" for e in errs]
            skipped += counted.get("housekeeping", 0)
    except Exception as exc:  # noqa: BLE001  CloudTrail being unavailable must never crash the proof
        errors.append(f"{type(exc).__name__}: {exc}")
    sec.update({"checked": not errors, "write_events_found": len(details), "details": details,
                "housekeeping_skipped": skipped})
    if errors:
        sec["error"] = "; ".join(errors)
    return sec


def build_proof(policy: Any, *, session: Any = None, scan: bool = True, cloudtrail: bool = True,
                hours: float = 24.0, now: datetime | None = None) -> dict:
    """Run a full scan under the recorder and assemble the proof. `session` is for tests (a boto3 session)."""
    from . import fixes
    from .engine import Engine
    from .models import utcnow
    from .store import Store

    now = now or utcnow()
    hours = min(max(hours, 0.1), 2160.0)  # CloudTrail keeps 90 days
    names = list(policy.providers)
    rec = CallRecorder()
    warnings: list[str] = []
    prov = None
    if "aws" in names:
        from .providers.aws import AWSProvider

        prov = AWSProvider(policy, session=session, session_hook=rec.attach)
        rec.attach(prov.session)
    eng = Engine(policy, store=Store(), providers={"aws": prov} if prov else None)

    errors: list[str] = []
    findings_total: int | None = None
    if scan:
        try:
            result = eng.scan(providers=names)
            findings_total = len(result.findings)
            errors += list(result.errors)
            eng.exit_report(providers=names)  # the inventory path (exit report tool) reads more services
        except Exception as exc:  # noqa: BLE001
            errors.append(f"scan did not complete: {type(exc).__name__}: {exc}")
        if prov is None:
            warnings.append("the AWS provider is not enabled, so no AWS API calls were recorded")
        non_aws = [n for n in names if n != "aws"]
        if non_aws:
            warnings.append(f"calls made by {', '.join(non_aws)} are not recorded (only AWS is)")
        if errors:
            warnings.append(f"the scan reported {len(errors)} error(s); see scan.errors")
    else:
        warnings.append("scan skipped (--no-scan): no API calls were recorded")

    # Snapshot before the proof's own identity and CloudTrail lookups, which are not part of the scan.
    api_calls = rec.calls(prov.account if prov is not None else "") if scan else []

    accounts: list[dict] = []
    if prov is not None:
        for acct, name, child, how in _aws_targets(prov):
            arn = _caller_arn(child)
            accounts.append({"account": acct, "name": name, "caller_arn": arn, "access": how})
    ro_role = None
    if prov is not None:
        ro_role = prov.multi.role_name if prov.multi else next(
            (r for r in (_role_name(a["caller_arn"]) for a in accounts) if r), None)
    fix_arn = os.environ.get("INFRALENS_FIX_ROLE_ARN", "")
    identities = {
        "accounts": accounts,
        "read_only_role_name": ro_role,
        "remediation_role_name": _role_name(fix_arn) if fix_arn else None,
        "remediation_profile": "set" if os.environ.get("INFRALENS_FIX_PROFILE") else "unset",
        "fixes_enabled": fixes.enabled(),
        "external_id": "set" if (prov is not None and prov.multi and prov.multi.external_id) else "unset",
    }

    ct = (_cloudtrail_section(prov, hours, now) if cloudtrail
          else {"checked": False, "window_hours": hours, "write_events_found": 0, "details": [],
                "error": "skipped (--no-cloudtrail)"})
    if cloudtrail and ct.get("error"):
        warnings.append("CloudTrail could not be checked everywhere: " + ct["error"])
    elif not cloudtrail:
        warnings.append("CloudTrail check skipped (--no-cloudtrail)")

    proof: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": now.astimezone(timezone.utc).isoformat(timespec="seconds"),
        "infralens_version": __version__,
        "python_version": platform.python_version(),
        "identities": identities,
        "scan": {
            "performed": scan,
            "providers": names,
            "accounts": [a["account"] for a in accounts],
            "regions": list(prov.regions) if prov is not None else [],
            "findings_total": findings_total,
            "errors": errors,
            "api_calls": api_calls,
            "totals": _totals(api_calls),
            "all_reads": not _non_reads(api_calls),
            "non_read_calls": [{k: c[k] for k in ("account", "service", "operation", "region", "count")}
                               for c in _non_reads(api_calls)],
        },
        "cloudtrail": ct,
        "audit_log": _audit_section(),
        "agent_policies": [r.model_dump() for r in policy.agents],
        "warnings": warnings,
    }
    proof["verdict"], proof["reasons"] = compute_verdict(proof)
    return mask(proof)


# ---------------------------------------------------------------- HTML
def _e(v: Any) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def _table(headers: list[str], rows: list[list[Any]], empty: str) -> str:
    if not rows:
        return f"<p class='muted'>{_e(empty)}</p>"
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{_e(c)}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def render_html(proof: dict) -> str:
    scan, ct, audit, ident = proof["scan"], proof["cloudtrail"], proof["audit_log"], proof["identities"]
    ok = proof["verdict"] == "PASS"
    totals = scan["totals"]
    calls = _table(
        ["Account", "Service", "Operation", "Region", "Count", "Read"],
        [[c["account"], c["service"], c["operation"], c["region"], c["count"], "yes" if c["read"] else "NO"]
         for c in scan["api_calls"]], "No API calls were recorded.")
    idents = _table(["Account", "Name", "Caller ARN", "Reached by"],
                    [[a["account"], a["name"], a["caller_arn"], a["access"]] for a in ident["accounts"]],
                    "No AWS identity was resolved.")
    policies = _table(
        ["Match", "Allowed tools", "Denied tools", "Max scope", "Providers", "Envs", "Denied envs", "Accounts",
         "Denied accounts"],
        [[p["match"], "all" if p["allow_tools"] is None else ", ".join(p["allow_tools"]),
          ", ".join(p["deny_tools"]), p["max_scope"], "all" if p["providers"] is None else ", ".join(p["providers"]),
          "all" if p["envs"] is None else ", ".join(p["envs"]), ", ".join(p["deny_envs"]),
          "all" if p["accounts"] is None else ", ".join(p["accounts"]), ", ".join(p["deny_accounts"])]
         for p in proof["agent_policies"]],
        "No per-agent rules: every agent gets the default access.")
    ct_rows = _table(["Account", "Time", "Region", "Event", "Principal"],
                     [[d.get("account"), d["time"], d["region"], d["event"], d["principal"]] for d in ct["details"]],
                     "No write events by infralens's read-only identities.")
    reasons = "".join(f"<li>{_e(r)}</li>" for r in proof["reasons"])
    warns = "".join(f"<li>{_e(w)}</li>" for w in proof["warnings"])
    summary = (f"<ul>{reasons}</ul>" if reasons else
               "<p>Every AWS call in the scan was a read, CloudTrail shows no writes by the read-only "
               "identities, and the audit log chain is intact.</p>")
    chain = ("intact" if audit["chain_ok"] else
             f"BROKEN at record {audit.get('first_bad_record')}: {audit.get('problem')}")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>infralens proof: {_e(proof['verdict'])}</title>
<style>
body{{font:15px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:70rem;padding:0 1rem;color:#1b1f24}}
h1{{margin-bottom:.2rem}} h2{{margin-top:2rem;border-bottom:1px solid #d0d7de;padding-bottom:.2rem}}
.verdict{{display:inline-block;padding:.3rem 1rem;border-radius:.4rem;font-size:1.6rem;font-weight:700;color:#fff;
background:{'#1a7f37' if ok else '#cf222e'}}}
table{{border-collapse:collapse;width:100%;font-size:13px}} th,td{{border:1px solid #d0d7de;padding:.25rem .5rem;
text-align:left;vertical-align:top;word-break:break-all}} th{{background:#f6f8fa}}
.muted{{color:#57606a}} code{{background:#f6f8fa;padding:0 .25rem}}
</style></head><body>
<h1>infralens proof file</h1>
<p class="muted">Generated {_e(proof['generated_at'])} by infralens {_e(proof['infralens_version'])}
(Python {_e(proof['python_version'])}), schema {_e(proof['schema_version'])}</p>
<p><span class="verdict">{_e(proof['verdict'])}</span></p>
{summary}
{'<h3>Caveats</h3><ul>' + warns + '</ul>' if warns else ''}
<h2>Who infralens runs as</h2>
{idents}
<p>Read-only role: <code>{_e(ident['read_only_role_name'] or 'not determined')}</code>.
Remediation role: <code>{_e(ident['remediation_role_name'] or 'not configured')}</code>.
Fixes enabled: <code>{_e('yes' if ident['fixes_enabled'] else 'no')}</code>.
External ID: <code>{_e(ident['external_id'])}</code>.</p>
<h2>AWS API calls made by the scan</h2>
<p>{_e(totals['calls'])} call(s), {_e(totals['distinct_operations'])} distinct operation(s),
{_e(totals['accounts'])} account(s), {_e(totals['regions'])} region(s).
All reads: <b>{_e('yes' if scan['all_reads'] else 'NO')}</b>
({_e(totals['non_read_calls'])} non-read call(s)). Providers: {_e(', '.join(scan['providers']))}.</p>
{calls}
<h2>CloudTrail check</h2>
<p>Checked: {_e('yes' if ct['checked'] else 'no')}. Window: last {_e(ct['window_hours'])} hour(s).
Write events found: <b>{_e(ct['write_events_found'])}</b>.
{('Error: ' + _e(ct['error'])) if ct.get('error') else ''}</p>
{ct_rows}
<h2>Audit log</h2>
<p>{_e(audit['records'])} record(s); hash chain {_e(chain)}. Last record hash:
<code>{_e(audit.get('last_hash') or 'none')}</code></p>
<h2>Agent policies in force</h2>
{policies}
<h2>Integrity</h2>
<p class="muted">MANIFEST.sha256 holds the SHA-256 of proof.json and proof.html. Check with
<code>sha256sum -c MANIFEST.sha256</code> or <code>infralens prove --verify DIR</code>.</p>
</body></html>
"""


# ---------------------------------------------------------------- files, manifest, verify
def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_proof(proof: dict, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "proof.json").write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
    (out_dir / "proof.html").write_text(render_html(proof), encoding="utf-8")
    (out_dir / MANIFEST).write_text("".join(f"{_sha256(out_dir / n)}  {n}\n" for n in PROOF_FILES), encoding="utf-8")
    return [out_dir / n for n in (*PROOF_FILES, MANIFEST)]


def verify_dir(directory: str | Path) -> list[str]:
    """Problems found in a proof folder (empty list = intact)."""
    d = Path(directory)
    problems: list[str] = []
    manifest = d / MANIFEST
    if not manifest.is_file():
        return [f"{MANIFEST} is missing"]
    listed: dict[str, str] = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        m = re.fullmatch(r"([0-9a-f]{64}) [ *](\S.*)", line.strip())
        if m:
            listed[m.group(2)] = m.group(1)
        elif line.strip():
            problems.append(f"{MANIFEST} has an unreadable line")
    for name in PROOF_FILES:
        f = d / name
        if name not in listed:
            problems.append(f"{name} is not listed in {MANIFEST}")
        elif not f.is_file():
            problems.append(f"{name} is missing")
        elif _sha256(f) != listed[name]:
            problems.append(f"{name} was changed (SHA-256 does not match {MANIFEST})")
    pj = d / "proof.json"
    if pj.is_file():
        try:
            proof = json.loads(pj.read_text(encoding="utf-8"))
            verdict, _ = compute_verdict(proof)
            scan = proof["scan"]
            if verdict != proof.get("verdict"):
                problems.append(f"proof.json says {proof.get('verdict')} but its data gives {verdict}")
            if scan.get("all_reads") != (not _non_reads(scan["api_calls"])):
                problems.append("proof.json all_reads does not match its API call list")
            if scan.get("totals") != _totals(scan["api_calls"]):
                problems.append("proof.json totals do not match its API call list")
            for c in scan["api_calls"]:
                if c.get("read") != is_read_operation(c["operation"], c["service"]):
                    problems.append(f"{c['service']}:{c['operation']} is classified wrongly in proof.json")
                    break
        except (ValueError, KeyError, TypeError) as exc:
            problems.append(f"proof.json is not a valid proof ({type(exc).__name__}: {exc})")
    return problems


# ---------------------------------------------------------------- CLI entry points
def cli_prove(policy: Any, *, out: str | None, hours: float, scan: bool, cloudtrail: bool, as_json: bool) -> int:
    proof = build_proof(policy, scan=scan, cloudtrail=cloudtrail, hours=hours)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = Path(out) if out else Path(f"infralens-proof-{stamp}")
    files = write_proof(proof, out_dir)
    if as_json:
        print(json.dumps(proof, indent=2))
    else:
        t, ct, au = proof["scan"]["totals"], proof["cloudtrail"], proof["audit_log"]
        print(f"infralens proof: {proof['verdict']}")
        for r in proof["reasons"]:
            print(f"  FAIL: {r}")
        print(f"  AWS API calls: {t['calls']} across {t['accounts']} account(s), "
              f"{t['non_read_calls']} non-read")
        print(f"  CloudTrail: {'checked' if ct['checked'] else 'not checked'}, "
              f"{ct['write_events_found']} write event(s)")
        print(f"  Audit log: {au['records']} record(s), chain {'intact' if au['chain_ok'] else 'BROKEN'}")
        for w in proof["warnings"]:
            print(f"  note: {w}")
        print(f"  Written: {', '.join(str(f) for f in files)}")
    return 0 if proof["verdict"] == "PASS" else 1


def cli_verify(directory: str, as_json: bool = False) -> int:
    if not Path(directory).is_dir():
        print(f"not a folder: {directory}", file=sys.stderr)
        return 2
    problems = verify_dir(directory)
    if as_json:
        print(json.dumps({"ok": not problems, "problems": problems}, indent=2))
    elif problems:
        print("TAMPERED or incomplete proof:")
        for p in problems:
            print(f"  {p}")
    else:
        print("OK: files match MANIFEST.sha256 and the verdict follows from the data")
    return 1 if problems else 0
