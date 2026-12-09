"""Finding lifecycle + savings tracking, in a single SQLite file.

new -> open -> (acknowledged | suppressed) -> resolved
A savings finding that disappears between scans is counted as realised savings.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime
from pathlib import Path

from .models import Category, Finding, Status, utcnow

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  status TEXT NOT NULL,
  category TEXT NOT NULL,
  cloud TEXT NOT NULL,
  title TEXT NOT NULL,
  est_monthly_cost_usd REAL NOT NULL DEFAULT 0,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  resolved_at TEXT,
  note TEXT,
  payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cost_cache (
  account_key TEXT NOT NULL,          -- "<cloud>:<account>"
  kind TEXT NOT NULL,                 -- service | resource
  fetched_at TEXT NOT NULL,
  payload TEXT NOT NULL,
  PRIMARY KEY (account_key, kind)
);
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL,
  findings INTEGER, new INTEGER, resolved INTEGER, monthly_savings_usd REAL
);
"""


def default_db() -> Path:
    p = Path(os.environ.get("INFRALENS_DB", Path.home() / ".infralens" / "state.db"))
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


class Store:
    """SQLite state. The MCP server runs tools on worker threads, so each thread gets its own connection
    (an in-memory database keeps one shared connection, since a second one would be a different database)."""

    def __init__(self, path: str | Path | None = None):
        self.path = str(path or default_db())
        self._local = threading.local()
        self._write = threading.RLock()  # one writer at a time; reconcile is read-then-write
        self._shared: sqlite3.Connection | None = None
        if self.path == ":memory:":
            self._shared = self._connect(check_same_thread=False)
        self.db.executescript(SCHEMA)

    def _connect(self, check_same_thread: bool = True) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30, check_same_thread=check_same_thread)
        conn.row_factory = sqlite3.Row
        return conn

    @property
    def db(self) -> sqlite3.Connection:
        if self._shared is not None:
            return self._shared
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._local.conn = self._connect()
        return conn

    # -- scan reconciliation -------------------------------------------------
    def reconcile(self, findings: list[Finding], scanned_clouds: list[str],
                  skip_accounts: set[tuple[str, str]] | None = None) -> tuple[list[str], list[str]]:
        """Upsert current findings; mark vanished ones resolved. Returns (new_ids, resolved_ids).

        `skip_accounts` holds (cloud, account) pairs that could not be read this scan: their findings are kept
        as they are, not resolved, because "not seen" does not mean "gone"."""
        with self._write:
            now = utcnow().isoformat()
            current = {f.id: f for f in findings}
            new_ids: list[str] = []
            for fid, f in current.items():
                row = self.db.execute("SELECT status FROM findings WHERE id=?", (fid,)).fetchone()
                payload = f.model_dump_json()
                if row is None:
                    self.db.execute(
                        "INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (fid, Status.NEW.value, f.category.value, f.cloud, f.title,
                         f.est_monthly_cost_usd, now, now, None, None, payload),
                    )
                    new_ids.append(fid)
                else:
                    status = row["status"]
                    if status in (Status.NEW.value, Status.RESOLVED.value):
                        status = Status.OPEN.value if status == Status.NEW.value else Status.NEW.value
                        if row["status"] == Status.RESOLVED.value:
                            new_ids.append(fid)  # regression: it came back
                    self.db.execute(
                        "UPDATE findings SET status=?, last_seen=?, resolved_at=NULL, payload=?, "
                        "est_monthly_cost_usd=?, title=? WHERE id=?",
                        (status, now, payload, f.est_monthly_cost_usd, f.title, fid),
                    )
            resolved_ids: list[str] = []
            if scanned_clouds:
                q = ",".join("?" * len(scanned_clouds))  # only "?" placeholders; values are bound below
                rows = self.db.execute(
                    f"SELECT id, cloud, payload FROM findings WHERE status != ? AND cloud IN ({q})",  # nosec B608
                    (Status.RESOLVED.value, *scanned_clouds),
                ).fetchall()
                for r in rows:
                    if skip_accounts and (r["cloud"], json.loads(r["payload"]).get("account")) in skip_accounts:
                        continue
                    if r["id"] not in current:
                        self.db.execute(
                            "UPDATE findings SET status=?, resolved_at=? WHERE id=?",
                            (Status.RESOLVED.value, now, r["id"]),
                        )
                        resolved_ids.append(r["id"])
            self.db.commit()
            return new_ids, resolved_ids
    def record_scan(self, findings: int, new: int, resolved: int, savings: float) -> None:
        with self._write:
            self.db.execute("INSERT INTO scans(at,findings,new,resolved,monthly_savings_usd) VALUES (?,?,?,?,?)",
                            (utcnow().isoformat(), findings, new, resolved, savings))
            self.db.commit()
    # -- billed-cost cache (Cost Explorer) ----------------------------------
    def cost_cache_get(self, account_key: str, kind: str) -> dict | None:
        row = self.db.execute("SELECT fetched_at, payload FROM cost_cache WHERE account_key=? AND kind=?",
                              (account_key, kind)).fetchone()
        return {**json.loads(row["payload"]), "fetched_at": row["fetched_at"]} if row else None

    def cost_cache_all(self, cloud: str, kind: str = "service") -> list[tuple[str, dict]]:
        """(account, payload) for every cached account of one cloud; never needs a cloud call."""
        rows = self.db.execute("SELECT account_key, fetched_at, payload FROM cost_cache WHERE kind=? "
                               "AND account_key LIKE ? ORDER BY account_key", (kind, f"{cloud}:%")).fetchall()
        return [(r["account_key"].split(":", 1)[1], {**json.loads(r["payload"]), "fetched_at": r["fetched_at"]})
                for r in rows]

    def cost_cache_put(self, account_key: str, kind: str, fetched_at: str, payload: dict) -> None:
        with self._write:
            self.db.execute("INSERT OR REPLACE INTO cost_cache VALUES (?,?,?,?)",
                            (account_key, kind, fetched_at, json.dumps(payload)))
            self.db.commit()

    # -- queries -------------------------------------------------------------
    def status_of(self, fid: str) -> str | None:
        row = self.db.execute("SELECT status FROM findings WHERE id=?", (fid,)).fetchone()
        return row["status"] if row else None

    def list(self, status: str | None = None, category: str | None = None) -> list[dict]:
        sql, args = "SELECT * FROM findings WHERE 1=1", []
        if status:
            sql += " AND status=?"
            args.append(status)
        if category:
            sql += " AND category=?"
            args.append(category)
        sql += " ORDER BY est_monthly_cost_usd DESC, last_seen DESC"
        out = []
        for r in self.db.execute(sql, args).fetchall():
            d = json.loads(r["payload"])
            d.update(status=r["status"], first_seen=r["first_seen"], last_seen=r["last_seen"],
                     resolved_at=r["resolved_at"], note=r["note"])
            out.append(d)
        return out

    def set_status(self, fid: str, status: Status, note: str = "") -> bool:
        with self._write:
            cur = self.db.execute("UPDATE findings SET status=?, note=? WHERE id=?", (status.value, note, fid))
            self.db.commit()
            return cur.rowcount > 0
    def suppressed_ids(self) -> set[str]:
        rows = self.db.execute("SELECT id FROM findings WHERE status=?", (Status.SUPPRESSED.value,))
        return {r["id"] for r in rows}

    def savings(self) -> dict:
        """Realised savings = monthly cost of savings findings that got resolved."""
        rows = self.db.execute(
            "SELECT est_monthly_cost_usd, resolved_at FROM findings WHERE category=? AND status=?",
            (Category.SAVINGS.value, Status.RESOLVED.value),
        ).fetchall()
        open_rows = self.db.execute(
            "SELECT est_monthly_cost_usd, payload FROM findings WHERE category=? AND status IN (?,?,?)",
            (Category.SAVINGS.value, Status.NEW.value, Status.OPEN.value, Status.ACKNOWLEDGED.value),
        ).fetchall()
        caught = self.db.execute(
            "SELECT COUNT(*) c FROM findings WHERE category=?", (Category.INCIDENT.value,)
        ).fetchone()["c"]
        scans = self.db.execute("SELECT COUNT(*) c FROM scans").fetchone()["c"]
        realised = round(sum(r["est_monthly_cost_usd"] for r in rows), 2)
        billed_n, billed_usd, est_n, est_usd = 0, 0.0, 0, 0.0
        for r in open_rows:
            b = json.loads(r["payload"]).get("billed_monthly_usd")
            if b is not None:
                billed_n, billed_usd = billed_n + 1, billed_usd + b
            else:
                est_n, est_usd = est_n + 1, est_usd + r["est_monthly_cost_usd"]
        return {
            "realised_monthly_savings_usd": realised,
            "realised_annual_savings_usd": round(realised * 12, 2),
            "captured_savings_findings": len(rows),
            "open_monthly_savings_usd": round(sum(r["est_monthly_cost_usd"] for r in open_rows), 2),
            "open_monthly_savings_by_basis": {
                "billed": {"findings": billed_n, "monthly_usd": round(billed_usd, 2)},
                "list-price estimate": {"findings": est_n, "monthly_usd": round(est_usd, 2)},
                "total_monthly_usd": round(billed_usd + est_usd, 2),
                "note": "Billed dollars (AWS Cost Explorer, 30 days) are used where a resource has them; "
                        "every other finding is a list-price estimate. open_monthly_savings_usd above is "
                        "estimates only."},
            "incidents_detected_total": caught,
            "scans_run": scans,
            "as_of": datetime.now().isoformat(timespec="seconds"),
        }
