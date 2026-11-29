"""Azure provider (BETA, read-only). Requires `pip install infralens[azure]` and the
built-in "Reader" + "Monitoring Reader" roles on the subscription.

Validated against SDK-shaped fakes in tests; please report results on real subscriptions.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from ..models import Category, Change, Finding, Severity, utcnow
from .base import Provider
from .pricing import AZURE, HOURS_PER_MONTH


def _rg(resource_id: str) -> str:
    parts = resource_id.split("/")
    try:
        return parts[parts.index("resourceGroups") + 1]
    except (ValueError, IndexError):
        return ""


class AzureProvider(Provider):
    name = "azure"

    def __init__(self, policy, clients: dict[str, Any] | None = None, now: datetime | None = None):
        super().__init__(policy)
        self.subscription = self.options.get("subscription_id", "")
        self.now = now or utcnow()
        self._clients = clients or {}

    def _client(self, kind: str):
        if kind in self._clients:
            return self._clients[kind]
        from azure.identity import DefaultAzureCredential  # lazy import

        cred = DefaultAzureCredential()
        if kind == "compute":
            from azure.mgmt.compute import ComputeManagementClient
            c = ComputeManagementClient(cred, self.subscription)
        elif kind == "network":
            from azure.mgmt.network import NetworkManagementClient
            c = NetworkManagementClient(cred, self.subscription)
        elif kind == "alerts":
            from azure.mgmt.alertsmanagement import AlertsManagementClient
            c = AlertsManagementClient(cred, self.subscription)
        elif kind == "monitor":
            from azure.mgmt.monitor import MonitorManagementClient
            c = MonitorManagementClient(cred, self.subscription)
        else:
            raise ValueError(kind)
        self._clients[kind] = c
        return c

    def _f(self, region: str, **kw) -> Finding:
        return Finding(cloud="azure", account=self.subscription or "default", region=region or "global", **kw)

    def find_cost_savings(self) -> list[Finding]:
        out: list[Finding] = []
        compute = self._client("compute")
        for d in compute.disks.list():
            if (d.disk_state or "").lower() != "unattached":
                continue
            sku = d.sku.name if d.sku else "Standard_LRS"
            cost = round((d.disk_size_gb or 0) * AZURE["disk_gb_month"].get(sku, 0.075), 2)
            out.append(self._f(
                d.location, category=Category.SAVINGS, check="unattached_volume", resource_type="managed_disk",
                resource_id=d.id, title=f"{d.disk_size_gb} GiB {sku} managed disk '{d.name}' is unattached",
                severity=Severity.MEDIUM if cost >= 20 else Severity.LOW, est_monthly_cost_usd=cost,
                evidence={"size_gb": d.disk_size_gb, "sku": sku, "resource_group": _rg(d.id)},
                recommendation=f"az disk delete --ids {d.id}", tags=dict(d.tags or {})))
        for vm in compute.virtual_machines.list_all():
            iv = compute.virtual_machines.instance_view(_rg(vm.id), vm.name)
            codes = [s.code for s in (iv.statuses or [])]
            if "PowerState/stopped" in codes:   # stopped but NOT deallocated: still billed for compute
                out.append(self._f(
                    vm.location, category=Category.SAVINGS, check="stopped_not_deallocated", resource_type="vm",
                    resource_id=vm.id, title=f"VM '{vm.name}' is stopped but not deallocated (still billed)",
                    severity=Severity.HIGH, est_monthly_cost_usd=float(self.options.get("vm_default_monthly", 70)),
                    evidence={"vm_size": vm.hardware_profile.vm_size if vm.hardware_profile else None,
                              "power_state": "stopped"},
                    recommendation=f"az vm deallocate --ids {vm.id}", tags=dict(vm.tags or {})))
        network = self._client("network")
        for ip in network.public_ip_addresses.list_all():
            if ip.ip_configuration is None and getattr(ip, "nat_gateway", None) is None:
                out.append(self._f(
                    ip.location, category=Category.SAVINGS, check="unassociated_ip", resource_type="public_ip",
                    resource_id=ip.id, title=f"Public IP '{ip.name}' is not associated",
                    severity=Severity.LOW, est_monthly_cost_usd=round(AZURE["public_ip_hour"] * HOURS_PER_MONTH, 2),
                    evidence={"ip_address": ip.ip_address}, recommendation=f"az network public-ip delete --ids {ip.id}",
                    tags=dict(ip.tags or {})))
        return out

    def find_incidents(self) -> list[Finding]:
        out: list[Finding] = []
        try:
            alerts = self._client("alerts").alerts.get_all(alert_state="New", monitor_condition="Fired")
        except Exception:  # noqa: BLE001
            return out
        for a in alerts:
            ess = a.properties.essentials
            sev = {"Sev0": Severity.CRITICAL, "Sev1": Severity.HIGH, "Sev2": Severity.MEDIUM}.get(
                str(ess.severity), Severity.LOW)
            out.append(self._f(
                "global", category=Category.INCIDENT, check="alarm_firing", resource_type="azure_alert",
                resource_id=a.id, title=f"Azure alert '{a.name}' fired", severity=sev,
                evidence={"target": ess.target_resource, "signal": str(ess.signal_type),
                          "since": str(ess.start_date_time)},
                recommendation="Check what changed right before the alert.",
                tags={"service": (ess.target_resource_name or "")}))
        return out

    def recent_changes(self, since: datetime) -> list[Change]:
        out: list[Change] = []
        try:
            flt = f"eventTimestamp ge '{since.isoformat()}' and eventTimestamp le '{self.now.isoformat()}'"
            events = self._client("monitor").activity_logs.list(filter=flt)
        except Exception:  # noqa: BLE001
            return out
        for e in events:
            op = e.operation_name.value if e.operation_name else ""
            if not op.endswith(("/write", "/delete", "/action")):
                continue
            out.append(Change(cloud="azure", account=self.subscription or "default", at=e.event_timestamp,
                              actor=e.caller or "unknown", action=op, resource=e.resource_id or "",
                              source="activity_log"))
        return sorted(out, key=lambda c: c.at, reverse=True)
