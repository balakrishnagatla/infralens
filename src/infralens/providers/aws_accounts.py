"""Multi-account AWS: which accounts to scan and how to reach them.

Configuration (environment variables win over the policy file, `provider_options.aws`):

  INFRALENS_AWS_ACCOUNTS         unset = the current credentials only (default);
                                 `organization` = every ACTIVE account in the AWS Organization (needs
                                 organizations:ListAccounts, from the management or a delegated-admin account);
                                 or a comma list of 12-digit account ids.
  INFRALENS_AWS_ROLE_NAME        role to assume in each account (default `infralens-readonly`, the name used by
                                 the aws-readonly-role module example). May include a path: `infralens/readonly`.
  INFRALENS_AWS_EXTERNAL_ID      optional ExternalId passed to sts:AssumeRole.
  INFRALENS_AWS_MAX_PARALLEL     accounts scanned at the same time (default 4).
  INFRALENS_AWS_INCLUDE_CURRENT  scan the calling account with the current credentials, without assuming a role
                                 (default true).

Policy file equivalents: `provider_options: {aws: {accounts: organization | [ids], role_name, external_id,
max_parallel, include_current}}`.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any

DEFAULT_ROLE_NAME = "infralens-readonly"
DEFAULT_MAX_PARALLEL = 4
SESSION_NAME = "infralens-scan"
SESSION_SECONDS = 3600
_ACCOUNT_ID = re.compile(r"^\d{12}$")
_TRUE = ("1", "true", "yes", "on")
_FALSE = ("0", "false", "no", "off")


@dataclass
class MultiAccountConfig:
    organization: bool = False
    account_ids: list[str] = field(default_factory=list)
    role_name: str = DEFAULT_ROLE_NAME
    external_id: str | None = None
    max_parallel: int = DEFAULT_MAX_PARALLEL
    include_current: bool = True


def _bool(raw: Any, default: bool, label: str) -> bool:
    if raw is None or raw == "":
        return default
    if isinstance(raw, bool):
        return raw
    text = str(raw).strip().lower()
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    raise ValueError(f"{label} must be true or false, not {raw!r}")


def load_config(options: dict[str, Any], env: Any = None) -> MultiAccountConfig | None:
    """The multi-account settings, or None when single-account (today's behaviour). Raises ValueError for a
    setting that cannot be understood, so a typo never silently scans the wrong set of accounts."""
    env = os.environ if env is None else env
    raw = env.get("INFRALENS_AWS_ACCOUNTS")
    if raw is None or raw.strip() == "":
        raw = options.get("accounts")
    if raw is None or raw == "" or raw == []:
        return None
    cfg = MultiAccountConfig()
    if isinstance(raw, str):
        if raw.strip().lower() == "organization":
            cfg.organization = True
        else:
            raw = [x.strip() for x in raw.split(",") if x.strip()]
    if not cfg.organization:
        ids = [str(x).zfill(12) if isinstance(x, int) else str(x).strip()   # YAML drops a leading zero
               for x in (raw if isinstance(raw, (list, tuple)) else [raw])]
        bad = [i for i in ids if not _ACCOUNT_ID.match(i)]
        if bad:
            raise ValueError("INFRALENS_AWS_ACCOUNTS must be `organization` or 12-digit account ids; "
                             f"got {', '.join(repr(b) for b in bad)}")
        cfg.account_ids = list(dict.fromkeys(ids))
    cfg.role_name = (env.get("INFRALENS_AWS_ROLE_NAME") or options.get("role_name") or DEFAULT_ROLE_NAME).strip("/ ")
    cfg.external_id = env.get("INFRALENS_AWS_EXTERNAL_ID") or options.get("external_id") or None
    mp = env.get("INFRALENS_AWS_MAX_PARALLEL") or options.get("max_parallel") or DEFAULT_MAX_PARALLEL
    try:
        cfg.max_parallel = max(1, int(mp))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"INFRALENS_AWS_MAX_PARALLEL must be a whole number, not {mp!r}") from exc
    cfg.include_current = _bool(env.get("INFRALENS_AWS_INCLUDE_CURRENT", options.get("include_current")), True,
                                "INFRALENS_AWS_INCLUDE_CURRENT")
    return cfg


def error_reason(exc: Exception, limit: int = 220) -> str:
    """One readable line: the AWS error code and message, or the exception type."""
    err = getattr(exc, "response", {}).get("Error", {}) if hasattr(exc, "response") else {}
    code = err.get("Code") or type(exc).__name__
    msg = err.get("Message") or str(exc)
    text = f"{code}: {msg}" if msg and msg != code else str(code)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def list_organization_accounts(org_client: Any) -> list[dict[str, str]]:
    """Every ACTIVE account as {id, name}, across ListAccounts pages."""
    out: list[dict[str, str]] = []
    for page in org_client.get_paginator("list_accounts").paginate():
        for a in page.get("Accounts", []):
            if a.get("Status", "ACTIVE") == "ACTIVE":
                out.append({"id": a["Id"], "name": a.get("Name") or a["Id"]})
    return out
