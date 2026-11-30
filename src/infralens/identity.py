"""Who is calling: shared by API keys (keys.py) and OAuth tokens (oauth.py)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Identity:
    name: str
    scope: str
    on_behalf_of: str | None = None  # set only from a verified source (an OAuth token)

    def allows(self, writes: bool) -> bool:
        return self.scope == "state" or not writes
