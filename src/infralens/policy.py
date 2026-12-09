"""Policy as code: teams tune thresholds and scope in YAML, not in Python."""

from __future__ import annotations

import os
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, PrivateAttr, field_validator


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


class ContextPolicy(BaseModel):
    """Where ops context reads from. Relative paths are resolved against the policy file's folder
    (the current directory when no policy file was loaded)."""

    catalog_paths: list[str] = Field(default_factory=list)   # dirs of Backstage catalog-info.yaml files
    runbook_paths: list[str] = Field(default_factory=list)   # dirs of markdown runbooks
    stale_after_days: int = 180                              # a source older than this is flagged stale


class CostsPolicy(BaseModel):
    """Billed costs from AWS Cost Explorer. Off by default: each API request costs about $0.01."""

    cost_explorer: bool = False


class AgentRule(BaseModel):
    """What one agent (or a group, by glob) may do. The first rule whose `match` fits the caller applies.

    `match` is compared with the caller's identity: a named key (`claude-desktop`), an OAuth client
    (`oauth:my-agent`), or `local` for stdio. No matching rule = no extra limits.
    """

    match: str
    allow_tools: list[str] | None = None        # None = every tool
    deny_tools: list[str] = Field(default_factory=list)
    max_scope: Literal["read", "state"] = "state"
    providers: list[str] | None = None          # only these clouds
    envs: list[str] | None = None               # only findings in these environments
    deny_envs: list[str] = Field(default_factory=list)  # e.g. ["prod"]: never see or act on these
    accounts: list[str] | None = None           # only findings in these account ids (AWS accounts, projects)
    deny_accounts: list[str] = Field(default_factory=list)  # never see or act on findings in these accounts

    @field_validator("accounts", "deny_accounts", mode="before")
    @classmethod
    def _account_ids_as_text(cls, v: Any) -> Any:
        """YAML reads an unquoted 12-digit id as a number (and drops a leading zero): restore it."""
        if isinstance(v, list):
            return [str(x).zfill(12) if isinstance(x, int) and not isinstance(x, bool) else x for x in v]
        return v

    def matches(self, actor: str) -> bool:
        return fnmatchcase(actor, self.match)

    def allows_tool(self, tool: str) -> bool:
        if tool in self.deny_tools:
            return False
        return self.allow_tools is None or tool in self.allow_tools

    def allows_account(self, account: Any) -> bool:
        """Account ids compare as text. With an allow-list, an item that names no account is hidden."""
        acct = str(account) if account not in (None, "") else ""
        if acct and acct in {str(a) for a in self.deny_accounts}:
            return False
        return self.accounts is None or acct in {str(a) for a in self.accounts}

    def allows_finding(self, f: dict[str, Any]) -> bool:
        if not self.allows_account(f.get("account")):
            return False
        env = (f.get("env") or "").lower()
        if env and env in {e.lower() for e in self.deny_envs}:
            return False
        if self.envs is not None and env not in {e.lower() for e in self.envs}:
            return False
        return self.providers is None or f.get("cloud") in self.providers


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
    agents: list[AgentRule] = Field(default_factory=list)
    context: ContextPolicy = Field(default_factory=ContextPolicy)
    costs: CostsPolicy = Field(default_factory=CostsPolicy)
    _base_dir: Path | None = PrivateAttr(default=None)

    def agent_rule(self, actor: str) -> AgentRule | None:
        return next((r for r in self.agents if r.matches(actor)), None)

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
    policy = Policy.model_validate(data)
    if path is not None and Path(path).exists():
        policy._base_dir = Path(path).resolve().parent
    return policy
