"""Named API keys: one key per agent or team, each with a scope, so the audit log can say who did what.

Keys are stored only as SHA-256 hashes, in `INFRALENS_KEYS_FILE` (default ~/.infralens/keys.json) or, for
cloud deployments, as the same JSON in the `INFRALENS_KEYS` environment variable. The single shared
`INFRALENS_API_TOKEN` keeps working as a key named "default" with the "state" scope.

Scopes:
  read   - read-only tools only (scan, find_*, search_logs, reports)
  state  - read tools + acknowledge/suppress findings (changes infralens state, never the cloud)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

from .models import utcnow

SCOPES = ("read", "state")
PREFIX = "ilk_"
_NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")


@dataclass(frozen=True)
class Identity:
    name: str
    scope: str
    on_behalf_of: str | None = None  # set only from a verified source (an OAuth token)

    def allows(self, writes: bool) -> bool:
        return self.scope == "state" or not writes


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def keys_path() -> Path:
    return Path(os.environ.get("INFRALENS_KEYS_FILE", Path.home() / ".infralens" / "keys.json"))


def load_keys() -> list[dict]:
    raw = os.environ.get("INFRALENS_KEYS")
    if raw is None:
        p = keys_path()
        raw = p.read_text() if p.exists() else "[]"
    keys = json.loads(raw or "[]")
    if not isinstance(keys, list):
        raise ValueError("INFRALENS_KEYS must be a JSON list")
    return keys


def _save(keys: list[dict]) -> None:
    if os.environ.get("INFRALENS_KEYS") is not None:
        raise SystemExit("Keys come from the INFRALENS_KEYS environment variable; edit it there instead.")
    p = keys_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(keys, indent=2) + "\n")
    os.chmod(tmp, 0o600)
    tmp.replace(p)


def create_key(name: str, scope: str = "read") -> str:
    """Create a key and return it. Only its hash is stored, so this is the only time it is shown."""
    if not _NAME.match(name):
        raise ValueError("name: lowercase letters, digits, '.', '_' or '-', up to 63 characters")
    if scope not in SCOPES:
        raise ValueError(f"scope must be one of {', '.join(SCOPES)}")
    keys = load_keys()
    if any(k["name"] == name for k in keys) or name == "default":
        raise ValueError(f"a key named {name!r} already exists")
    token = f"{PREFIX}{secrets.token_urlsafe(32)}"
    keys.append({"name": name, "scope": scope, "sha256": _hash(token), "created": utcnow().isoformat()})
    _save(keys)
    return token


def revoke_key(name: str) -> bool:
    keys = load_keys()
    kept = [k for k in keys if k["name"] != name]
    if len(kept) == len(keys):
        return False
    _save(kept)
    return True


def list_keys() -> list[dict]:
    return [{"name": k["name"], "scope": k["scope"], "created": k.get("created")} for k in load_keys()]


def auth_configured() -> bool:
    from . import oauth

    return bool(os.environ.get("INFRALENS_API_TOKEN")) or bool(load_keys()) or oauth.configured()


def resolve(token: str) -> Identity | None:
    """Map a presented bearer token to its identity, or None. Constant-time comparisons throughout."""
    if not token:
        return None
    from . import oauth

    if oauth.looks_like_jwt(token) and oauth.configured():
        return oauth.verify(token)
    found: Identity | None = None
    legacy = os.environ.get("INFRALENS_API_TOKEN", "")
    if legacy and hmac.compare_digest(token.encode(), legacy.encode()):
        found = Identity("default", "state")
    digest = _hash(token)
    for k in load_keys():
        if hmac.compare_digest(digest, k.get("sha256", "")):
            found = Identity(k["name"], k.get("scope", "read"))
    return found
