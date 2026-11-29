"""Provider registry. Add a cloud by subclassing Provider and registering it here
(or via the `infralens.providers` entry-point group for out-of-tree plugins)."""

from __future__ import annotations

from importlib import import_module
from importlib.metadata import entry_points

from ..policy import Policy
from .base import Provider

BUILTIN = {
    "mock": "infralens.providers.mock:MockProvider",
    "aws": "infralens.providers.aws:AWSProvider",
    "azure": "infralens.providers.azure:AzureProvider",
    "kubernetes": "infralens.providers.kubernetes:KubernetesProvider",
}


def _load(path: str) -> type[Provider]:
    mod, cls = path.split(":")
    return getattr(import_module(mod), cls)


def available() -> list[str]:
    names = set(BUILTIN)
    try:
        names |= {ep.name for ep in entry_points(group="infralens.providers")}
    except Exception:  # noqa: BLE001
        pass
    return sorted(names)


def get_provider(name: str, policy: Policy) -> Provider:
    if name in BUILTIN:
        return _load(BUILTIN[name])(policy)
    for ep in entry_points(group="infralens.providers"):
        if ep.name == name:
            return ep.load()(policy)
    raise ValueError(f"Unknown provider '{name}'. Available: {', '.join(available())}")
