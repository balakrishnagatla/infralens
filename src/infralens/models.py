"""The infralens standard: one Finding format for every cloud."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, computed_field


class Category(str, Enum):
    SAVINGS = "savings"          # cost savings opportunity: idle/unused spend you can reclaim
    INCIDENT = "incident"    # reliability alert: broken now, or about to be
    OWNERSHIP = "ownership"      # ownership gap: resource needs owner/team/env tags


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ["low", "medium", "high", "critical"].index(self.value)


class Status(str, Enum):
    NEW = "new"
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    SUPPRESSED = "suppressed"
    RESOLVED = "resolved"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Finding(BaseModel):
    """A discovery: one cloud-neutral observation. Every provider emits exactly this shape."""

    cloud: str                                   # aws | azure | gcp | mock | ...
    account: str = "default"                     # account / subscription / project (id)
    account_name: str | None = None              # friendly name when known (AWS Organizations), else None
    region: str = "global"
    category: Category
    check: str                                   # e.g. "unattached_volume", "log_error_spike"
    resource_type: str                           # e.g. "ebs_volume", "managed_disk"
    resource_id: str
    title: str
    severity: Severity = Severity.MEDIUM
    est_monthly_cost_usd: float = 0.0            # cost savings opportunities: what you get back per month
    cost_basis: str = "list-price estimate"      # or "billed" when billed_monthly_usd came from Cost Explorer
    billed_monthly_usd: float | None = None      # 30-day billed cost of this resource, when known
    evidence: dict[str, Any] = Field(default_factory=dict)
    recommendation: str = ""                     # suggested fix; infralens never applies it
    owner: str | None = None
    team: str | None = None
    env: str | None = None
    tags: dict[str, str] = Field(default_factory=dict)
    detected_at: datetime = Field(default_factory=utcnow)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def id(self) -> str:
        """Stable fingerprint so the same problem is tracked across scans (dedupe)."""
        raw = f"{self.cloud}|{self.account}|{self.region}|{self.check}|{self.resource_id}"
        return "fnd_" + hashlib.sha256(raw.encode()).hexdigest()[:12]


class Change(BaseModel):
    """Something that changed in the environment (deploy, config change, API write)."""

    cloud: str
    account: str = "default"
    account_name: str | None = None
    region: str = "global"
    at: datetime
    actor: str
    action: str
    resource: str = ""
    source: str = ""                             # cloudtrail | activity_log | ci | mock


class ScanResult(BaseModel):
    started_at: datetime
    finished_at: datetime
    providers: list[str]
    findings: list[Finding]
    new_ids: list[str] = Field(default_factory=list)
    resolved_ids: list[str] = Field(default_factory=list)
    changes: list[Change] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)

    @property
    def savings(self) -> list[Finding]:
        return [f for f in self.findings if f.category == Category.SAVINGS]

    @property
    def incidents(self) -> list[Finding]:
        return [f for f in self.findings if f.category == Category.INCIDENT]

    @property
    def ownership(self) -> list[Finding]:
        return [f for f in self.findings if f.category == Category.OWNERSHIP]

    @property
    def monthly_savings_usd(self) -> float:
        return round(sum(f.est_monthly_cost_usd for f in self.savings), 2)
