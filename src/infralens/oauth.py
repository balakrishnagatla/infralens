"""OAuth 2.1 / OIDC sign-in for the HTTP server, as the MCP authorization spec describes: infralens is a protected
resource that accepts access tokens (JWTs) from your identity provider (Okta, Entra ID, Auth0, Keycloak, Google...).

Configure with:
  INFRALENS_OAUTH_ISSUER    https://login.example.com/              (the identity provider)
  INFRALENS_OAUTH_AUDIENCE  https://infralens.example.com/mcp       (this server, as the token's `aud`)
Optional:
  INFRALENS_OAUTH_READ_SCOPE   default "infralens:read"  (required; empty = any valid token)
  INFRALENS_OAUTH_STATE_SCOPE  default "infralens:state" (adds acknowledge/suppress/propose)

Identity: the OAuth *client* that holds the token (`azp` or `client_id`) is the agent, recorded as
`oauth:<client>`; the person it acts for (`email`, `preferred_username` or `sub`) is recorded as `on_behalf_of`.
Both come from the signed token, so unlike the X-Infralens-On-Behalf-Of header they can't be made up.
"""

from __future__ import annotations

import json
import os
import time
import urllib.request
from typing import Any

from .identity import Identity

ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "ES256", "ES384"]
_cache: dict[str, Any] = {}


def configured() -> bool:
    return bool(os.environ.get("INFRALENS_OAUTH_ISSUER") and os.environ.get("INFRALENS_OAUTH_AUDIENCE"))


def issuer() -> str:
    return os.environ.get("INFRALENS_OAUTH_ISSUER", "").rstrip("/")


def audience() -> str:
    return os.environ.get("INFRALENS_OAUTH_AUDIENCE", "")


def looks_like_jwt(token: str) -> bool:
    return token.count(".") == 2 and not token.startswith("ilk_")


def _fetch_json(url: str) -> dict[str, Any]:
    if not url.startswith("https://") and os.environ.get("INFRALENS_OAUTH_ALLOW_HTTP") != "1":
        raise ValueError(f"refusing non-HTTPS identity provider URL: {url}")
    # Scheme checked above.
    with urllib.request.urlopen(url, timeout=10) as r:  # nosec B310
        return json.loads(r.read())


def _jwk_client():
    """Find the issuer's signing keys (OIDC discovery, then RFC 8414), cached for 10 minutes."""
    import jwt

    now = time.time()
    if _cache.get("client") is not None and now - _cache.get("at", 0) < 600:
        return _cache["client"]
    meta: dict[str, Any] = {}
    for path in ("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"):
        try:
            meta = _fetch_json(issuer() + path)
            break
        except Exception:  # noqa: BLE001 - try the next discovery document
            continue
    jwks_uri = meta.get("jwks_uri")
    if not jwks_uri:
        raise ValueError("identity provider metadata has no jwks_uri")
    if not jwks_uri.startswith("https://") and os.environ.get("INFRALENS_OAUTH_ALLOW_HTTP") != "1":
        raise ValueError("refusing non-HTTPS jwks_uri")
    client = jwt.PyJWKClient(jwks_uri, cache_keys=True, lifespan=600)
    _cache.update(client=client, at=now)
    return client


def _scopes(claims: dict[str, Any]) -> set[str]:
    raw = claims.get("scope") or claims.get("scp") or []
    return set(raw.split()) if isinstance(raw, str) else {str(s) for s in raw}


def verify(token: str):
    """Return an Identity for a valid token, else None. Never raises."""
    if not configured() or not looks_like_jwt(token):
        return None
    try:
        import jwt

        key = _jwk_client().get_signing_key_from_jwt(token).key
        claims = jwt.decode(token, key, algorithms=ALGORITHMS, audience=audience(), issuer=issuer(),
                            leeway=30, options={"require": ["exp", "iss", "aud", "sub"]})
    except Exception:  # noqa: BLE001 - any invalid token is simply not accepted
        return None
    scopes = _scopes(claims)
    read = os.environ.get("INFRALENS_OAUTH_READ_SCOPE", "infralens:read")
    state = os.environ.get("INFRALENS_OAUTH_STATE_SCOPE", "infralens:state")
    if read and read not in scopes and state not in scopes:
        return None
    person = claims.get("email") or claims.get("preferred_username") or claims.get("sub")
    client = claims.get("azp") or claims.get("client_id")
    name = f"oauth:{client}" if client else f"oauth:{person}"
    return Identity(name, "state" if state in scopes else "read", on_behalf_of=person if client else None)


def protected_resource_metadata() -> dict[str, Any]:
    """RFC 9728 document that tells MCP clients where to get a token for this server."""
    return {"resource": audience(), "authorization_servers": [issuer()],
            "scopes_supported": [os.environ.get("INFRALENS_OAUTH_READ_SCOPE", "infralens:read"),
                                 os.environ.get("INFRALENS_OAUTH_STATE_SCOPE", "infralens:state")],
            "bearer_methods_supported": ["header"], "resource_name": "infralens"}


def metadata_url() -> str:
    from urllib.parse import urlparse

    u = urlparse(audience())
    return f"{u.scheme}://{u.netloc}/.well-known/oauth-protected-resource{u.path.rstrip('/')}"
