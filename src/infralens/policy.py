"""Policy as code: teams tune thresholds and scope in YAML, not in Python."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


class SavingsPolicy(BaseModel):
    idle_cpu_percent: float = 5.0          # below this average CPU = idle
    idle_lookback_days: int = 7
    stopped_instance_days: int = 14        # stopped longer than this = cost savings opportunity
    snapshot_max_age_days: int = 90
    min_monthly_cost_usd: float = 1.0      # ignore findings cheaper than this


class IncidentPolicy(BaseModel):
    log_window_minutes: int = 60           # "recent" window
    log_baseline_hours: int = 24           # compared against this baseline
    error_spike_ratio: float = 3.0         # recent rate >= 3x baseline rate = spike
    min_errors: int = 10                   # and at least this many errors
    error_pattern: str = "?ERROR ?Error ?Exception ?FATAL ?Traceback"
    change_lookback_hours: int = 24        # how far back "what changed?" looks
    correlation_minutes: int = 120         # change within N min before incident = suspect


class OwnershipPolicy(BaseModel):
    required_tags: list[str] = Field(default_factory=lambda: ["owner", "team", "env"])


class Policy(BaseModel):
    providers: list[str] = Field(default_factory=lambda: ["mock"])
    regions: list[str] = Field(default_factory=lambda: ["us-east-1"])
    ignore_tags: dict[str, list[str]] = Field(
        default_factory=lambda: {"env": ["sandbox"], "infralens": ["ignore"]}
    )
    owner_tag_keys: list[str] = Field(default_factory=lambda: ["owner", "Owner", "created-by"])
    team_tag_keys: list[str] = Field(default_factory=lambda: ["team", "Team"])
    env_tag_keys: list[str] = Field(default_factory=lambda: ["env", "Environment", "environment"])
    savings: SavingsPolicy = Field(default_factory=SavingsPolicy)
    incidents: IncidentPolicy = Field(default_factory=IncidentPolicy)
    ownership: OwnershipPolicy = Field(default_factory=OwnershipPolicy)
    provider_options: dict[str, dict[str, Any]] = Field(default_factory=dict)

    def is_ignored(self, tags: dict[str, str]) -> bool:
        for key, values in self.ignore_tags.items():
            if tags.get(key) in values:
                return True
        return False

    def pick(self, tags: dict[str, str], keys: list[str]) -> str | None:
        for k in keys:
            if tags.get(k):
                return tags[k]
        return None


def load_policy(path: str | Path | None = None) -> Policy:
    """Load policy from a YAML file; missing file or keys fall back to safe defaults."""
    if path is None:
        for candidate in ("infralens.yaml", "infralens.yml"):
            if Path(candidate).exists():
                path = candidate
                break
    data: dict[str, Any] = {}
    if path is not None and Path(path).exists():
        data = yaml.safe_load(Path(path).read_text()) or {}
    # 12-factor overrides for containers / Lambda
    if os.environ.get("INFRALENS_PROVIDERS"):
        data["providers"] = [p.strip() for p in os.environ["INFRALENS_PROVIDERS"].split(",") if p.strip()]
    if os.environ.get("INFRALENS_REGIONS"):
        data["regions"] = [r.strip() for r in os.environ["INFRALENS_REGIONS"].split(",") if r.strip()]
    return Policy.model_validate(data)
