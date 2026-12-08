"""Ops context: everything about one service in one place, with the source and age of every fact.

Inputs are local and read-only: a Backstage-format service catalog (`catalog-info.yaml`), markdown runbooks, and
the infralens store. Nothing here calls a cloud, writes a file or raises on a bad input file: problems are
returned as `notes`. Every fact carries `source` (a file path or "infralens store") and `as_of` (when that source
last changed) so an agent can cite it and judge how stale it is.
"""

from __future__ import annotations

import os
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml

from .policy import Policy
from .safety import mask_text

MAX_FILES_PER_DIR = 1000
MAX_FILE_BYTES = 256 * 1024
EXCERPT_CHARS = 800
STORE_SOURCE = "infralens store"
CATALOG_KINDS = {"component", "system", "resource"}
SELECTOR_ANNOTATION = "infralens.io/selector"
RUNBOOKS_ANNOTATION = "infralens.io/runbooks"
CLOSED = ("resolved", "suppressed")


# --- reading files safely ---------------------------------------------------------------------------
def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _parse_time(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _read_dir(root_in: str, suffixes: tuple[str, ...], base_dir: Path | None, notes: list[str]):
    """Yield (path, text, mtime_iso) for readable files under one configured dir.

    Skips symlinks, files whose resolved path leaves the dir, files over 256 KB and anything past 1000 files.
    Relative dirs are resolved against `base_dir` (the policy file's folder), else the current directory."""
    p = Path(root_in).expanduser()
    if not p.is_absolute():
        p = (base_dir or Path.cwd()) / p
    try:
        root = p.resolve(strict=True)
    except (OSError, RuntimeError):
        notes.append(f"{root_in}: directory not found")
        return
    if not root.is_dir():
        notes.append(f"{root_in}: not a directory")
        return
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            if not name.lower().endswith(suffixes):
                continue
            f = Path(dirpath) / name
            try:
                st = f.lstat()
                if f.is_symlink():
                    notes.append(f"{f}: skipped, symlink")
                    continue
                real = f.resolve(strict=True)
                if not real.is_relative_to(root):
                    notes.append(f"{f}: skipped, outside {root_in}")
                    continue
                seen += 1
                if seen > MAX_FILES_PER_DIR:
                    notes.append(f"{root_in}: stopped after {MAX_FILES_PER_DIR} files")
                    return
                if st.st_size > MAX_FILE_BYTES:
                    notes.append(f"{f}: skipped, larger than {MAX_FILE_BYTES // 1024} KB")
                    continue
                text = real.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as e:
                notes.append(f"{f}: unreadable ({type(e).__name__})")
                continue
            yield str(f), text, _iso(st.st_mtime)


# --- catalog ----------------------------------------------------------------------------------------
def load_catalog(paths: list[str], base_dir: Path | None = None) -> tuple[dict[str, dict], list[str]]:
    """Read Backstage entities (Component, System, Resource) into {service name: details}."""
    services: dict[str, dict] = {}
    notes: list[str] = []
    for d in paths:
        for path, text, mtime in _read_dir(d, (".yaml", ".yml"), base_dir, notes):
            try:
                docs = [x for x in yaml.safe_load_all(text) if x is not None]
            except yaml.YAMLError:
                notes.append(f"{path}: invalid YAML")
                continue
            for doc in docs:
                if not isinstance(doc, dict) or str(doc.get("kind", "")).lower() not in CATALOG_KINDS:
                    continue
                meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
                spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
                name = meta.get("name")
                if not name:
                    notes.append(f"{path}: entity without metadata.name")
                    continue
                name = str(name)
                if name in services:
                    notes.append(f"{path}: duplicate service {name}, kept {services[name]['source']}")
                    continue
                ann = meta.get("annotations") if isinstance(meta.get("annotations"), dict) else {}
                services[name] = {
                    "name": name, "kind": doc.get("kind"), "description": meta.get("description"),
                    "owner": spec.get("owner"), "system": spec.get("system"),
                    "lifecycle": spec.get("lifecycle"),
                    "annotations": {str(k): str(v) for k, v in ann.items()},
                    "source": path, "as_of": mtime,
                }
    return services, notes


def parse_selector(text: str | None, default_service: str, notes: list[str] | None = None) -> dict[str, str]:
    """`"team=payments,env=prod"` -> {"team": "payments", "env": "prod"} (comma means AND)."""
    sel: dict[str, str] = {}
    for part in (text or "").split(","):
        part = part.strip()
        if not part:
            continue
        k, sep, v = part.partition("=")
        if sep and k.strip():
            sel[k.strip()] = v.strip()
        elif notes is not None:
            notes.append(f"ignored selector part {part!r} (expected key=value)")
    return sel or {"service": default_service}


def selector_matches(selector: dict, tags: dict) -> bool:
    """Exact tag match on every selector key. An empty selector matches nothing."""
    tags = tags or {}
    return bool(selector) and all(tags.get(k) == v for k, v in selector.items())


# --- runbooks ---------------------------------------------------------------------------------------
def _front_matter(text: str) -> tuple[dict, str, str | None]:
    """Split optional leading `---` YAML front matter from the body. Returns (meta, body, problem)."""
    lines = text.split("\n")
    if lines and lines[0].strip() == "---":
        for i in range(1, len(lines)):
            if lines[i].strip() == "---":
                try:
                    meta = yaml.safe_load("\n".join(lines[1:i])) or {}
                except yaml.YAMLError:
                    return {}, "\n".join(lines[i + 1:]), "invalid front matter"
                return (meta if isinstance(meta, dict) else {}), "\n".join(lines[i + 1:]), None
    return {}, text, None


def _as_list(v: Any) -> list[str]:
    if isinstance(v, str):
        return [v]
    return [str(x) for x in v] if isinstance(v, list) else []


def load_runbooks(paths: list[str], base_dir: Path | None = None) -> tuple[list[dict], list[str]]:
    notes: list[str] = []
    out: list[dict] = []
    for d in paths:
        for path, text, mtime in _read_dir(d, (".md",), base_dir, notes):
            meta, body, problem = _front_matter(text)
            if problem:
                notes.append(f"{path}: {problem}")
            title = next((ln[2:].strip() for ln in body.splitlines() if ln.startswith("# ")), None)
            stem = Path(path).stem
            out.append({
                "title": title or stem, "path": path, "stem": stem, "filename": Path(path).name,
                "services": _as_list(meta.get("services")), "checks": _as_list(meta.get("checks")),
                "excerpt": mask_text(body.strip()[:EXCERPT_CHARS]), "as_of": mtime,
            })
    return out, notes


def _match_runbooks(runbooks: list[dict], service: str, annotated: list[str], checks: set[str]) -> list[dict]:
    named = {a.strip().lower() for a in annotated if a.strip()}
    hits = []
    for rb in runbooks:
        by = []
        if service in rb["services"]:
            by.append("front matter services")
        if rb["stem"] == service:
            by.append("filename")
        if rb["filename"].lower() in named or rb["stem"].lower() in named:
            by.append("catalog annotation")
        if checks & set(rb["checks"]):
            by.append("front matter checks")
        if by:
            hits.append({"title": rb["title"], "path": rb["path"], "matched_by": by,
                         "excerpt": rb["excerpt"], "as_of": rb["as_of"]})
    return hits


# --- service context --------------------------------------------------------------------------------
def _base(policy: Policy) -> Path | None:
    return getattr(policy, "_base_dir", None)


def _open(findings: list[dict]) -> list[dict]:
    return [f for f in findings if f.get("status") not in CLOSED]


def _slim(f: dict, runbook_paths: list[str] | None = None) -> dict:
    keys = ("id", "category", "check", "severity", "status", "title", "resource_id", "resource_type",
            "est_monthly_cost_usd", "owner", "team", "env", "cloud", "first_seen", "last_seen", "recommendation")
    d = {k: f[k] for k in keys if k in f}
    d["source"] = STORE_SOURCE
    d["as_of"] = f.get("last_seen")
    if runbook_paths:
        d["runbooks"] = runbook_paths
    return d


def _source(source: str, as_of: str | None, now: datetime, stale_days: int) -> dict:
    t = _parse_time(as_of)
    stale = t is None or now - t > timedelta(days=stale_days)
    return {"source": source, "as_of": as_of, "stale": stale}


def service_context(name: str, policy: Policy, findings: list[dict], now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    notes: list[str] = []
    base = _base(policy)
    cfg = policy.context
    catalog, n1 = load_catalog(cfg.catalog_paths, base)
    runbooks, n2 = load_runbooks(cfg.runbook_paths, base)
    notes += n1 + n2
    entry = catalog.get(name)
    if entry is None:
        notes.append(f"{name} is not in the service catalog; matched on tag service={name}")
    selector = parse_selector((entry or {}).get("annotations", {}).get(SELECTOR_ANNOTATION), name, notes)
    mine = [f for f in findings if selector_matches(selector, f.get("tags") or {})]
    open_f = _open(mine)

    owner: dict[str, Any]
    if entry and entry.get("owner"):
        owner = {"value": entry["owner"], "source": entry["source"], "as_of": entry["as_of"]}
    else:
        votes = Counter(o for f in mine if (o := f.get("owner") or (f.get("tags") or {}).get("owner")))
        if votes:
            owner = {"value": votes.most_common(1)[0][0], "source": "resource tags",
                     "as_of": max((f.get("last_seen") or "" for f in mine), default=None) or None}
        else:
            owner = {"value": None, "source": None, "as_of": None}
            notes.append("no owner in catalog or tags")

    check_ids = {f["check"] for f in mine if f.get("check")}
    annotated = (entry or {}).get("annotations", {}).get(RUNBOOKS_ANNOTATION, "").split(",")
    matched = _match_runbooks(runbooks, name, annotated, {f["check"] for f in open_f if f.get("check")})
    by_check = {c: [r["path"] for r in _match_runbooks(runbooks, "\0", [], {c})] for c in check_ids}

    resolved_sav = [f for f in mine if f.get("status") == "resolved" and f.get("category") == "savings"]
    avail = sum(float(f.get("est_monthly_cost_usd") or 0) for f in open_f if f.get("category") == "savings")
    cutoff = now - timedelta(days=30)
    incidents = sum(1 for f in mine if f.get("category") == "incident"
                    and (t := _parse_time(f.get("first_seen"))) is not None and t >= cutoff)

    days = cfg.stale_after_days
    sources: list[dict] = []
    if entry:
        sources.append(_source(entry["source"], entry["as_of"], now, days))
    sources += [_source(r["path"], r["as_of"], now, days) for r in matched]
    seen = [f["last_seen"] for f in mine if f.get("last_seen")]
    sources.append(_source(STORE_SOURCE, max(seen) if seen else None, now, days))

    return {
        "service": name, "found_in_catalog": entry is not None,
        "description": (entry or {}).get("description"), "owner": owner,
        "system": (entry or {}).get("system"), "lifecycle": (entry or {}).get("lifecycle"),
        "selector": selector,
        "resources": sorted({f["resource_id"] for f in mine if f.get("resource_id")}),
        "findings": [_slim(f, by_check.get(f.get("check"))) for f in open_f],
        "savings": {"available_monthly_usd": round(avail, 2),
                    "captured_monthly_usd": round(sum(float(f.get("est_monthly_cost_usd") or 0)
                                                      for f in resolved_sav), 2),
                    "resolved_count": len(resolved_sav)},
        "incidents_last_30d": incidents, "runbooks": matched, "sources": sources, "notes": notes,
    }


def list_services(policy: Policy, findings: list[dict], now: datetime | None = None) -> list[dict]:
    catalog, _ = load_catalog(policy.context.catalog_paths, _base(policy))
    names = list(catalog)
    for f in findings:
        s = (f.get("tags") or {}).get("service")
        if s and s not in names:
            names.append(s)
    out = []
    for n in sorted(names):
        entry = catalog.get(n)
        sel = parse_selector((entry or {}).get("annotations", {}).get(SELECTOR_ANNOTATION), n)
        mine = [f for f in findings if selector_matches(sel, f.get("tags") or {})]
        owner = (entry or {}).get("owner")
        src = entry["source"] if entry and owner else None
        if not owner:
            votes = Counter(o for f in mine if (o := f.get("owner") or (f.get("tags") or {}).get("owner")))
            owner, src = (votes.most_common(1)[0][0], "resource tags") if votes else (None, None)
        out.append({"service": n, "in_catalog": entry is not None, "owner": owner, "owner_source": src,
                    "open_findings": len(_open(mine))})
    return out


def who_owns(resource_id: str, policy: Policy, findings: list[dict]) -> dict:
    hits = [f for f in findings if f.get("resource_id") == resource_id]
    if not hits:
        return {"resource_id": resource_id, "found": False,
                "message": "unknown resource: no finding in the infralens store mentions it; run a scan"}
    catalog, notes = load_catalog(policy.context.catalog_paths, _base(policy))
    tags: dict[str, str] = {}
    for f in hits:
        tags.update(f.get("tags") or {})
    f0 = hits[0]
    as_of = max((f.get("last_seen") or "" for f in hits), default="") or None
    owner = f0.get("owner") or tags.get("owner")
    team = f0.get("team") or tags.get("team")
    services = []
    for n, e in sorted(catalog.items()):
        sel = parse_selector(e["annotations"].get(SELECTOR_ANNOTATION), n)
        if selector_matches(sel, tags):
            services.append({"service": n, "owner": e.get("owner"), "source": e["source"], "as_of": e["as_of"]})
    return {"resource_id": resource_id, "found": True,
            "owner": {"value": owner, "source": "resource tags" if owner else None, "as_of": as_of},
            "team": {"value": team, "source": "resource tags" if team else None, "as_of": as_of},
            "env": f0.get("env") or tags.get("env"), "services": services,
            "sources": [{"source": STORE_SOURCE, "as_of": as_of}], "notes": notes}
