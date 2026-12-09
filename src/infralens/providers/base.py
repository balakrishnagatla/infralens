"""The provider contract. Implement this once per cloud and infralens does the rest."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any

from ..models import Change, Finding
from ..policy import Policy


class Provider(ABC):
    """Every cloud plugin implements these read-only methods and returns standard Findings.

    Rules for provider authors:
      * READ-ONLY. Never create, modify or delete anything.
      * Return `Finding` / `Change` objects only; never raw SDK objects.
      * Fill `tags` so the engine can resolve owner/team/env and apply ignore rules.
      * Put numbers the AI needs to reason about into `evidence`.
    """

    name: str = "base"

    def __init__(self, policy: Policy):
        self.policy = policy
        self.options = policy.provider_options.get(self.name, {})

    @abstractmethod
    def find_cost_savings(self) -> list[Finding]:
        """Cost savings opportunities: idle or unused resources that can be reclaimed."""

    @abstractmethod
    def find_incidents(self) -> list[Finding]:
        """Firing alarms, log error spikes, capacity about to run out."""

    @abstractmethod
    def recent_changes(self, since: datetime) -> list[Change]:
        """Write/deploy events since `since` (for 'what changed?' correlation)."""

    def list_resources(self) -> list[Finding]:
        """Optional: resources for ownership checks (required tags). Return OWNERSHIP-ready stubs."""
        return []

    def inventory(self) -> tuple[list[dict], list[str]]:
        """Optional: every resource worth counting for the cloud exit report, as dicts with
        `resource_type`, `resource_id`, `region`, and when known `engine` and `size_gb`. Returns
        (items, notes), where notes say what couldn't be read (e.g. a missing permission)."""
        return [], []

    def drain_errors(self) -> tuple[list[str], set[str]]:
        """Optional: problems that did not stop the scan (e.g. one AWS account whose role could not be assumed),
        as ("<account>: <reason>" lines, ids of accounts that could not be read), cleared once returned. The
        engine adds the lines to the scan's errors and does not mark a failed account's findings resolved."""
        return [], set()

    def search_logs(self, query: str, minutes: int = 60, source: str | None = None) -> list[dict]:
        """Optional: free-text log search used by the AI to dig into an incident."""
        return []

    def cost_explorer_enabled(self) -> bool:
        """Optional: True when this provider can report billed costs (opt-in, see costs.py)."""
        return False

    def cached_billed_costs(self, store: Any) -> list[dict]:
        """Optional: billed-cost records already in the store. Never calls a cloud."""
        return []

    def billed_costs(self, store: Any, refresh: bool = False, services: list[str] | None = None,
                     fetch: bool = True) -> list[dict]:
        """Optional: billed-cost records (see costs.py), fetching only when the 24 h cache is stale or
        `refresh`. Must never raise."""
        return []
