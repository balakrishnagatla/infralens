"""The infralens standard: one Finding format for every cloud."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, computed_field


class Category(str, Enum):
    WASTE = "waste"          # money being spent on nothing
    INCIDENT = "incident"    # something is broken or about to break
    HYGIENE = "hygiene"      # missing ownership/tags, etc.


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
    """A single, cloud-neutral observation. Every provider emits exactly this shape."""

    cloud: str                                   # aws | azure | gcp | mock | ...
    account: str = "default"                     # account / subscription / project
    region: str = "global"
    category: Category
    check: str                                   # e.g. "unattached_volume", "log_error_spike"
    resource_type: str                           # e.g. "ebs_volume", "managed_disk"
    resource_id: str
    title: str
    severity: Severity = Severity.MEDIUM
    est_monthly_cost_usd: float = 0.0            # waste findings: what it costs per month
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
    def waste(self) -> list[Finding]:
        return [f for f in self.findings if f.category == Category.WASTE]

    @property
    def incidents(self) -> list[Finding]:
        return [f for f in self.findings if f.category == Category.INCIDENT]

    @property
    def hygiene(self) -> list[Finding]:
        return [f for f in self.findings if f.category == Category.HYGIENE]

    @property
    def monthly_waste_usd(self) -> float:
        return round(sum(f.est_monthly_cost_usd for f in self.waste), 2)
