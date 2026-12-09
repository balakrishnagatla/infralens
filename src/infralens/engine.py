"""The engine: run providers, apply policy, enrich ownership, correlate, dedupe, track."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta

from . import costs
from .models import Category, Change, Finding, ScanResult, Severity, Status, utcnow
from .policy import Policy
from .providers import get_provider
from .providers.base import Provider
from .safety import mask
from .store import Store

EXTRAS = {"aws": "aws", "azure": "azure", "kubernetes": "k8s"}


def _explain(provider: str, exc: Exception) -> str:
    """One readable line for a provider failure; a missing optional package says how to install it."""
    if isinstance(exc, ModuleNotFoundError) and provider in EXTRAS:
        return (f"the {exc.name} package is not installed. "
                f'Install it with: pip install "infralens-mcp[{EXTRAS[provider]}]"')
    return f"{type(exc).__name__}: {exc}"

class Engine:
    def __init__(self, policy: Policy, store: Store | None = None,
                 providers: dict[str, Provider] | None = None):
        self.policy = policy
        self.store = store or Store()
        self._providers = providers or {}

    def provider(self, name: str) -> Provider:
        if name not in self._providers:
            self._providers[name] = get_provider(name, self.policy)
        return self._providers[name]

    @property
    def provider_names(self) -> list[str]:
        return list(self._providers) if self._providers else list(self.policy.providers)

    # -- enrichment ----------------------------------------------------------
    def _enrich(self, f: Finding) -> Finding:
        p = self.policy
        f.owner = f.owner or p.pick(f.tags, p.owner_tag_keys)
        f.team = f.team or p.pick(f.tags, p.team_tag_keys)
        f.env = f.env or p.pick(f.tags, p.env_tag_keys)
        f.evidence = mask(f.evidence)
        return f

    def _ownership(self, prov: Provider) -> list[Finding]:
        required = self.policy.ownership.required_tags
        out = []
        for r in prov.list_resources():
            if self.policy.is_ignored(r.tags):
                continue
            missing = [t for t in required if not r.tags.get(t)]
            if not missing:
                continue
            out.append(Finding(
                cloud=r.cloud, account=r.account, account_name=r.account_name, region=r.region,
                category=Category.OWNERSHIP,
                check="missing_tags", resource_type=r.resource_type, resource_id=r.resource_id,
                title=f"{r.resource_type} {r.resource_id} is missing tags: {', '.join(missing)}",
                severity=Severity.LOW, evidence={"missing": missing, "present": sorted(r.tags)},
                recommendation="Add ownership tags so findings can be routed to a team.", tags=r.tags))
        return out

    # -- billed costs (Cost Explorer, opt-in) --------------------------------
    def _apply_billed(self, prov: Provider, found: list[Finding]) -> None:
        """Mark findings with billed 30-day cost where a resource-level figure exists. Uses the 24 h cache,
        fetches at most once per day, and never fails the scan."""
        try:
            if not found or not prov.cost_explorer_enabled():
                return
            svcs = costs.services_for([f.resource_type for f in found])
            for rec in prov.billed_costs(self.store, services=svcs):
                costs.apply_billed(found, rec.get("resource_monthly_usd", {}))
        except Exception:  # noqa: BLE001
            pass

    def cost_report(self, days: int = 30, providers: list[str] | None = None, refresh: bool = False,
                    fetch: bool = False, group_by: str = "service",
                    account_ok: Callable[[str], bool] | None = None) -> dict:
        """Billed cost per service (or per account with group_by="account"). `fetch=False` (MCP tools) reads only
        what is cached; `fetch=True` (CLI) also fetches when the cache is older than 24 h; `refresh` forces a
        fetch. `account_ok` hides accounts an agent rule does not allow."""
        records: list[dict] = []
        disabled: list[str] = []
        not_fetched: list[str] = []
        for name in providers or self.provider_names:
            try:
                prov = self.provider(name)
                if not prov.cost_explorer_enabled():
                    disabled.append(name)
                    continue
                svcs: list[str] = []
                if fetch or refresh:
                    types = [f.get("resource_type", "") for f in self.store.list(category="savings")
                             if f.get("cloud") == name and f.get("status") != "resolved"]
                    svcs = costs.services_for(types)
                got = prov.billed_costs(self.store, refresh=refresh, services=svcs, fetch=fetch or refresh)
                records += got
                if not got:
                    not_fetched.append(name)
            except Exception:  # noqa: BLE001
                not_fetched.append(name)
        if account_ok is not None:
            records = [r for r in records if account_ok(r.get("account"))]
        return costs.report(records, disabled, not_fetched, days, utcnow(), group_by)

    # -- correlation ---------------------------------------------------------
    def _correlate(self, incidents: list[Finding], changes: list[Change]) -> None:
        window = timedelta(minutes=self.policy.incidents.correlation_minutes)
        for inc in incidents:
            started = inc.evidence.get("started_at") or inc.evidence.get("since")
            try:
                t0 = datetime.fromisoformat(str(started)) if started else inc.detected_at
            except ValueError:
                t0 = inc.detected_at
            service = (inc.tags.get("service") or inc.resource_id.rstrip("/").split("/")[-1]).lower()
            suspects = []
            for c in changes:
                at = c.at if c.at.tzinfo else c.at.replace(tzinfo=t0.tzinfo)
                if t0 - window <= at <= t0 + timedelta(minutes=5):
                    score = 2 if service and service in (c.resource + c.action).lower() else 1
                    suspects.append((score, at, c))
            # same service first, then changes made before the alert started, then the closest in time
            suspects.sort(key=lambda s: (-s[0], s[1] > t0, abs((t0 - s[1]).total_seconds())))
            if inc.check == "capacity_forecast":
                suspects = []  # slow trends aren't caused by a single recent change
            elif any(s[0] == 2 for s in suspects):
                suspects = [s for s in suspects if s[0] == 2]
            else:  # no same-service change: only keep very recent, unrelated changes as weak suspects
                suspects = [s for s in suspects if t0 - s[1] <= timedelta(minutes=30)]
            if suspects:
                inc.evidence["suspected_changes"] = [
                    {"at": c.at.isoformat(), "actor": c.actor, "action": c.action, "resource": c.resource,
                     "minutes_before_incident": round((t0 - (c.at if c.at.tzinfo else c.at.replace(
                         tzinfo=t0.tzinfo))).total_seconds() / 60, 1),
                     "matches_service": score == 2}
                    for score, _, c in suspects[:3]]

    # -- main entry points ---------------------------------------------------
    def scan(self, categories: tuple[str, ...] = ("savings", "incident", "ownership"),
             providers: list[str] | None = None) -> ScanResult:
        started = utcnow()
        names = providers or self.provider_names
        findings: list[Finding] = []
        changes: list[Change] = []
        errors: list[str] = []
        since = started - timedelta(hours=self.policy.incidents.change_lookback_hours)
        failed_accounts: set[tuple[str, str]] = set()
        for name in names:
            prov = None
            try:
                prov = self.provider(name)
                if "savings" in categories:
                    found = [f for f in prov.find_cost_savings()
                             if f.est_monthly_cost_usd >= self.policy.savings.min_monthly_cost_usd]
                    self._apply_billed(prov, found)
                    findings += found
                incs: list[Finding] = []
                if "incident" in categories:
                    incs = prov.find_incidents()
                    ch = prov.recent_changes(since)
                    changes += ch
                    self._correlate(incs, ch)
                    findings += incs
                if "ownership" in categories:
                    findings += self._ownership(prov)
            except Exception as exc:  # noqa: BLE001  one broken cloud must not break the scan
                errors.append(f"{name}: {_explain(name, exc)}")
            if prov is not None:  # partial failures: an account that could not be read
                try:
                    errs, failed = prov.drain_errors()
                    errors += errs
                    failed_accounts |= {(name, a) for a in failed}
                except Exception:  # noqa: BLE001
                    pass
        findings = [self._enrich(f) for f in findings if not self.policy.is_ignored(f.tags)]
        suppressed = self.store.suppressed_ids()
        findings = [f for f in findings if f.id not in suppressed]
        sev_order = {s: s.rank for s in Severity}
        findings.sort(key=lambda f: (f.category != Category.INCIDENT, -sev_order[f.severity],
                                     -f.est_monthly_cost_usd))
        scanned = [n for n in names if not any(e.startswith(f"{n}:") for e in errors)]
        cloud_names = sorted({f.cloud for f in findings} | set(scanned))
        new_ids, resolved_ids = ([], [])
        if set(categories) == {"savings", "incident", "ownership"}:
            new_ids, resolved_ids = self.store.reconcile(findings, cloud_names, skip_accounts=failed_accounts)
            self.store.record_scan(len(findings), len(new_ids), len(resolved_ids),
                                   round(sum(f.est_monthly_cost_usd for f in findings
                                             if f.category == Category.SAVINGS), 2))
        return ScanResult(started_at=started, finished_at=utcnow(), providers=names, findings=findings,
                          new_ids=new_ids, resolved_ids=resolved_ids,
                          changes=sorted(changes, key=lambda c: c.at, reverse=True), errors=errors)

    def what_changed(self, hours: int = 24, providers: list[str] | None = None) -> list[Change]:
        since = utcnow() - timedelta(hours=hours)
        out: list[Change] = []
        for name in providers or self.provider_names:
            out += self.provider(name).recent_changes(since)
        return sorted(out, key=lambda c: c.at, reverse=True)

    def search_logs(self, query: str, minutes: int = 60, source: str | None = None,
                    providers: list[str] | None = None) -> list[dict]:
        out: list[dict] = []
        for name in providers or self.provider_names:
            out += [{"cloud": name, **r} for r in self.provider(name).search_logs(query, minutes, source)]
        return mask(out)

    def exit_report(self, providers: list[str] | None = None) -> dict:
        from .exit_report import build

        items: list[dict] = []
        notes: list[str] = []
        for name in providers or self.provider_names:
            try:
                got, n = self.provider(name).inventory()
                items += got
                notes += [f"{name}: {x}" for x in n]
            except Exception as exc:  # noqa: BLE001
                notes.append(f"{name}: {_explain(name, exc)}")
        return build(items, notes)

    def acknowledge(self, fid: str, note: str = "") -> bool:
        return self.store.set_status(fid, Status.ACKNOWLEDGED, note)

    def suppress(self, fid: str, reason: str) -> bool:
        return self.store.set_status(fid, Status.SUPPRESSED, reason)
