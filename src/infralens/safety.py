"""Safety layer: secret masking and a hash-chained, append-only audit log of every AI tool call."""

from __future__ import annotations

import functools
import hashlib
import json
import os
import re
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .identity import Identity
from .keys import resolve
from .models import utcnow

_SECRET_KEY = re.compile(r"(pass(word)?|secret|token|api[_-]?key|private[_-]?key|credential|conn(ection)?_?str)", re.I)
_SECRET_VALUE_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),                                   # AWS access key id
    re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*\S+"),
    re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key)\s*[=:]\s*[^\s,;\"']+"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),  # JWT
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),                         # GitHub tokens
    re.compile(r"(?i)AccountKey=[^;]+"),                               # Azure storage conn strings
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
]
MASK = "***REDACTED***"


def mask_text(text: str) -> str:
    for pat in _SECRET_VALUE_PATTERNS:
        text = pat.sub(MASK, text)
    return text


def mask(obj: Any) -> Any:
    """Recursively redact secrets from any JSON-like structure before an AI sees it."""
    if isinstance(obj, str):
        return mask_text(obj)
    if isinstance(obj, dict):
        return {k: (MASK if isinstance(k, str) and _SECRET_KEY.search(k) and isinstance(v, (str, int))
                    else mask(v)) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [mask(v) for v in obj]
    return obj


def audit_path() -> Path:
    p = Path(os.environ.get("INFRALENS_AUDIT_LOG", Path.home() / ".infralens" / "audit.jsonl"))
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


GENESIS = "0" * 64
_lock = threading.Lock()


def record_hash(record: dict[str, Any]) -> str:
    """Hash of a record (without its own `hash`), chained through its `prev` field."""
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()


def _last_hash(path: Path) -> str:
    """The `hash` of the last chained record, read from the end of the file."""
    if not path.exists() or path.stat().st_size == 0:
        return GENESIS
    with path.open("rb") as fh:
        fh.seek(0, os.SEEK_END)
        size, block, data = fh.tell(), 4096, b""
        while size > 0 and data.count(b"\n") < 2:
            step = min(block, size)
            size -= step
            fh.seek(size)
            data = fh.read(step) + data
    for line in reversed(data.splitlines()):
        if line.strip():
            try:
                return json.loads(line).get("hash") or GENESIS
            except ValueError:
                return GENESIS
    return GENESIS


def write_audit(event: dict[str, Any]) -> dict[str, Any]:
    """Append one record. Each record carries the previous record's hash, so any edit, deletion or
    reordering breaks the chain and `infralens audit verify` points at the first bad line."""
    with _lock:
        path = audit_path()
        record = mask({"ts": utcnow().isoformat(), **event})
        record["prev"] = _last_hash(path)
        record["hash"] = record_hash(record)
        with path.open("a") as fh:
            fh.write(json.dumps(record, default=str) + "\n")
        return record


_CLIENT_INFO = "io.modelcontextprotocol/clientInfo"


def caller(ctx: Any) -> dict[str, Any]:
    """Who is calling: the key's name and scope, the MCP client, and an optional on-behalf-of person.

    stdio and direct calls are the local user ("local", scope "state"; override the name with
    INFRALENS_ACTOR). Over HTTP the bearer token's named key decides the actor and scope."""
    who: dict[str, Any] = {"actor": os.environ.get("INFRALENS_ACTOR", "local"), "scope": "state",
                           "transport": "local"}
    if ctx is None:
        return who
    rc = None
    try:
        rc = ctx.request_context
    except Exception:  # noqa: BLE001 - outside an active request
        return who
    meta = getattr(rc, "meta", None) or {}
    info = meta.get(_CLIENT_INFO) if isinstance(meta, dict) else None
    if info is None:  # clients on protocol versions before 2026-07-28 send it once, at initialize
        params = getattr(getattr(rc, "session", None), "client_params", None)
        ci = getattr(params, "client_info", None)
        info = {"name": ci.name, "version": ci.version} if ci is not None else None
    if isinstance(info, dict):
        who["client"] = {"name": str(info.get("name", ""))[:80], "version": str(info.get("version", ""))[:40]}
    headers = None
    try:
        headers = ctx.headers
    except Exception:  # noqa: BLE001
        headers = None
    if headers:
        h = {k.lower(): v for k, v in headers.items()}
        who["transport"] = "http"
        auth = h.get("authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        ident = resolve(token) if token else None
        if ident is None:
            who.update(actor="anonymous", scope="read")
        else:
            who.update(actor=ident.name, scope=ident.scope)
        obo = h.get("x-infralens-on-behalf-of")
        if ident is not None and ident.on_behalf_of:
            who["on_behalf_of"] = ident.on_behalf_of[:120]  # from a signed token
            who["on_behalf_of_verified"] = True
        elif obo:
            who["on_behalf_of"] = obo[:120]  # claimed by the client, recorded as given
    return who


# Set by the MCP server: how to read the agent rules and look up a finding (for finding_id arguments).
def _no_rule(actor: str) -> Any:
    return None


def _no_finding(fid: str) -> dict | None:
    return None


agent_rules: Callable[[str], Any] = _no_rule
finding_lookup: Callable[[str], dict | None] = _no_finding


FINDING_LISTS = ("findings", "incidents", "savings", "ownership")


def _apply_rule(rule: Any, result: Any) -> Any:
    """Hide findings an agent rule doesn't allow, wherever a tool returns finding lists, and keep the
    totals that describe those lists consistent."""
    if rule is None or not isinstance(result, dict):
        return result
    out, hidden = dict(result), 0
    if rule.accounts is not None or rule.deny_accounts:  # events and log lines carry the account they came from
        for key in ("changes", "lines"):
            items = out.get(key)
            if isinstance(items, list):
                kept = [c for c in items if not isinstance(c, dict) or rule.allows_account(c.get("account"))]
                hidden += len(items) - len(kept)
                out[key] = kept
                if "count" in out:
                    out["count"] = len(kept)
    for key in FINDING_LISTS:
        items = out.get(key)
        if isinstance(items, list):
            kept = [f for f in items if not isinstance(f, dict) or rule.allows_finding(f)]
            hidden += len(items) - len(kept)
            out[key] = kept
    if not hidden:
        return result
    out["hidden_by_agent_policy"] = hidden
    if "count" in out and isinstance(out.get("findings"), list):
        out["count"] = len(out["findings"])
    if "monthly_savings_usd" in out and isinstance(out.get("findings"), list):  # find_cost_savings totals
        monthly = round(sum(float(f.get("est_monthly_cost_usd") or 0) for f in out["findings"]
                            if isinstance(f, dict)), 2)
        out.update(monthly_savings_usd=monthly, annual_savings_usd=round(monthly * 12))
        by_team: dict[str, float] = {}
        for f in out["findings"]:
            if isinstance(f, dict):
                t = f.get("team") or "unowned"
                by_team[t] = round(by_team.get(t, 0) + float(f.get("est_monthly_cost_usd") or 0), 2)
        if "by_team" in out:
            out["by_team"] = by_team
    if isinstance(out.get("summary"), dict):
        sm = dict(out["summary"])
        inc, sav = out.get("incidents") or [], out.get("savings") or []
        monthly = round(sum(float(f.get("est_monthly_cost_usd") or 0) for f in sav), 2)
        sm.update(reliability_alerts=len(inc), savings_opportunities=len(sav), monthly_savings_usd=monthly,
                  annual_savings_usd=round(monthly * 12),
                  discoveries=len(inc) + len(sav) + (len(out["ownership"]) if isinstance(out.get("ownership"), list)
                                                     else int(sm.get("ownership_gaps") or 0)))
        if isinstance(out.get("ownership"), list):
            sm["ownership_gaps"] = len(out["ownership"])
        out["summary"] = sm
    return out


def audited(tool_name: str, writes: bool = False) -> Callable:
    """Decorator: log every tool call (who, which client, args, outcome, duration) to the audit log.

    Tools that change infralens state pass `writes=True`; a key with the "read" scope is refused. Agent rules from
    the policy (`agents:`) can further deny tools, cap the scope, and hide findings by cloud or environment. Every
    refusal is logged."""

    def deco(fn: Callable) -> Callable:
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            ctx = kwargs.get("ctx")
            who = caller(ctx)
            rule = agent_rules(who["actor"])
            if rule is not None:
                who["rule"] = rule.match
                if rule.max_scope == "read":
                    who["scope"] = "read"
            logged_args = {k: v for k, v in kwargs.items() if k != "ctx"}
            base = {"tool": tool_name, **who, "args": logged_args}

            def refuse(reason: str, message: str) -> dict:
                write_audit({**base, "ok": False, "denied": True, "error": reason, "ms": 0})
                return {"error": message}

            if rule is not None and not rule.allows_tool(tool_name):
                return refuse(f"agent rule {rule.match!r} denies {tool_name}",
                              f"{tool_name} isn't allowed for '{who['actor']}' by the infralens agent policy.")
            if not Identity(who["actor"], who["scope"]).allows(writes):
                return refuse(f"scope '{who['scope']}' cannot change state",
                              f"Key '{who['actor']}' has the read scope; {tool_name} needs the state scope.")
            if rule is not None and kwargs.get("finding_id"):
                f = finding_lookup(kwargs["finding_id"])
                if f is not None and not rule.allows_finding(f):
                    return refuse(f"agent rule {rule.match!r} hides this finding",
                                  "That finding is outside what this agent may see or act on.")
            if rule is not None and rule.providers is not None and "providers" in kwargs:
                allowed = [p for p in (kwargs.get("providers") or rule.providers) if p in rule.providers]
                if not allowed:
                    return refuse(f"agent rule {rule.match!r} limits providers to {rule.providers}",
                                  f"This agent may only use: {', '.join(rule.providers)}.")
                kwargs["providers"] = allowed
            t0 = time.monotonic()
            try:
                result = _apply_rule(rule, fn(*args, **kwargs))
                write_audit({**base, "ok": True, "ms": round((time.monotonic() - t0) * 1000)})
                return result
            except Exception as exc:  # noqa: BLE001
                write_audit({**base, "ok": False, "error": str(exc),
                             "ms": round((time.monotonic() - t0) * 1000)})
                raise

        return wrapper

    return deco
