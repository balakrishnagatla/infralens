"""Safety layer: secret masking and an append-only audit log of every AI tool call."""

from __future__ import annotations

import functools
import json
import os
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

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


def write_audit(event: dict[str, Any]) -> None:
    event = {"ts": utcnow().isoformat(), **event}
    with audit_path().open("a") as fh:
        fh.write(json.dumps(mask(event), default=str) + "\n")


def audited(tool_name: str) -> Callable:
    """Decorator: log every tool call (name, args, outcome, duration) to the audit log."""

    def deco(fn: Callable) -> Callable:
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            t0 = time.monotonic()
            try:
                result = fn(*args, **kwargs)
                write_audit({"tool": tool_name, "args": kwargs, "ok": True,
                             "ms": round((time.monotonic() - t0) * 1000)})
                return result
            except Exception as exc:  # noqa: BLE001
                write_audit({"tool": tool_name, "args": kwargs, "ok": False, "error": str(exc),
                             "ms": round((time.monotonic() - t0) * 1000)})
                raise

        return wrapper

    return deco
