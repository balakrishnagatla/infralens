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

from .keys import Identity, resolve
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
        if obo:
            who["on_behalf_of"] = obo[:120]  # claimed by the client, recorded as given
    return who


def audited(tool_name: str, writes: bool = False) -> Callable:
    """Decorator: log every tool call (who, which client, args, outcome, duration) to the audit log.

    Tools that change infralens state pass `writes=True`; a key with the "read" scope is refused (and the
    refusal is logged)."""

    def deco(fn: Callable) -> Callable:
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            ctx = kwargs.get("ctx")
            who = caller(ctx)
            logged_args = {k: v for k, v in kwargs.items() if k != "ctx"}
            base = {"tool": tool_name, **who, "args": logged_args}
            if not Identity(who["actor"], who["scope"]).allows(writes):
                write_audit({**base, "ok": False, "denied": True, "error": "scope 'read' cannot change state",
                             "ms": 0})
                return {"error": f"Key '{who['actor']}' has the read scope; {tool_name} needs the state scope."}
            t0 = time.monotonic()
            try:
                result = fn(*args, **kwargs)
                write_audit({**base, "ok": True, "ms": round((time.monotonic() - t0) * 1000)})
                return result
            except Exception as exc:  # noqa: BLE001
                write_audit({**base, "ok": False, "error": str(exc),
                             "ms": round((time.monotonic() - t0) * 1000)})
                raise

        return wrapper

    return deco
