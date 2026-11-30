"""Read side of the audit log: verify the hash chain, filter records, export."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .safety import GENESIS, audit_path, record_hash


def read_records(path: Path | None = None) -> Iterator[tuple[int, dict[str, Any] | None]]:
    """Yield (line number, record) for every non-empty line; record is None if the line isn't valid JSON."""
    path = path or audit_path()
    if not path.exists():
        return
    with path.open() as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                yield n, json.loads(line)
            except ValueError:
                yield n, None


def verify(path: Path | None = None) -> dict[str, Any]:
    """Check the chain. Records written before v0.3 (no `hash`) are counted as unchained; once the chain
    starts, every line must link to the one before it and match its own hash."""
    checked = unchained = 0
    prev: str | None = None
    for n, rec in read_records(path):
        if rec is None:
            return {"ok": False, "line": n, "problem": "not valid JSON", "checked": checked,
                    "unchained": unchained}
        if "hash" not in rec:
            if prev is not None:
                return {"ok": False, "line": n, "problem": "record without a hash after the chain started",
                        "checked": checked, "unchained": unchained}
            unchained += 1
            continue
        expected_prev = GENESIS if prev is None else prev
        if rec.get("prev") != expected_prev:
            problem = ("first record does not start the chain (earlier records removed?)" if prev is None
                       else "previous record is missing or was changed")
            return {"ok": False, "line": n, "problem": problem, "checked": checked, "unchained": unchained}
        if record_hash(rec) != rec["hash"]:
            return {"ok": False, "line": n, "problem": "record was edited", "checked": checked,
                    "unchained": unchained}
        prev = rec["hash"]
        checked += 1
    return {"ok": True, "checked": checked, "unchained": unchained, "last_hash": prev}


def _since(spec: str | None) -> datetime | None:
    if not spec:
        return None
    unit = spec[-1]
    if unit in "hdm" and spec[:-1].isdigit():
        delta = {"h": timedelta(hours=1), "d": timedelta(days=1), "m": timedelta(minutes=1)}[unit]
        return datetime.now(timezone.utc) - int(spec[:-1]) * delta
    return datetime.fromisoformat(spec).replace(tzinfo=timezone.utc)


def query(actor: str | None = None, tool: str | None = None, since: str | None = None,
          denied: bool = False, path: Path | None = None) -> list[dict[str, Any]]:
    start = _since(since)
    out = []
    for _, rec in read_records(path):
        if rec is None:
            continue
        if actor and rec.get("actor", "local") != actor:
            continue
        if tool and rec.get("tool") != tool:
            continue
        if denied and not rec.get("denied"):
            continue
        if start is not None:
            try:
                ts = datetime.fromisoformat(rec["ts"])
            except (KeyError, ValueError):
                continue
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            if ts < start:
                continue
        out.append(rec)
    return out
