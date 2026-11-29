"""Azure provider (beta) against SDK-shaped fakes."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

from infralens.engine import Engine
from infralens.policy import Policy
from infralens.providers.azure import AzureProvider
from infralens.store import Store

SUB = "/subscriptions/0000/resourceGroups/rg-app/providers"


class Compute:
    def __init__(self):
        self.disks = NS(list=lambda: [
            NS(id=f"{SUB}/Microsoft.Compute/disks/unattached-1", name="unattached-1", location="eastus",
               disk_state="Unattached", disk_size_gb=256, sku=NS(name="Premium_LRS"),
               tags={"team": "web", "owner": "jo", "env": "prod"}),
            NS(id=f"{SUB}/Microsoft.Compute/disks/os-disk", name="os-disk", location="eastus",
               disk_state="Attached", disk_size_gb=128, sku=NS(name="Premium_LRS"), tags={}),
        ])
        vms = [NS(id=f"{SUB}/Microsoft.Compute/virtualMachines/vm-stopped", name="vm-stopped",
                  location="eastus", hardware_profile=NS(vm_size="Standard_D4s_v5"), tags={"team": "batch"}),
               NS(id=f"{SUB}/Microsoft.Compute/virtualMachines/vm-ok", name="vm-ok", location="eastus",
                  hardware_profile=NS(vm_size="Standard_B2s"), tags={})]
        views = {"vm-stopped": ["ProvisioningState/succeeded", "PowerState/stopped"],
                 "vm-ok": ["ProvisioningState/succeeded", "PowerState/running"]}
        self.virtual_machines = NS(
            list_all=lambda: vms,
            instance_view=lambda rg, name: NS(statuses=[NS(code=c) for c in views[name]]))


class Network:
    public_ip_addresses = NS(list_all=lambda: [
        NS(id=f"{SUB}/Microsoft.Network/publicIPAddresses/pip-free", name="pip-free", location="eastus",
           ip_configuration=None, nat_gateway=None, ip_address="20.1.2.3", tags={}),
        NS(id=f"{SUB}/Microsoft.Network/publicIPAddresses/pip-used", name="pip-used", location="eastus",
           ip_configuration=NS(id="x"), nat_gateway=None, ip_address="20.1.2.4", tags={}),
    ])


class Alerts:
    alerts = NS(get_all=lambda **kw: [NS(id="/alerts/1", name="web-5xx", properties=NS(essentials=NS(
        severity="Sev1", target_resource=f"{SUB}/Microsoft.Web/sites/web", target_resource_name="web",
        signal_type="Metric", start_date_time=datetime.now(timezone.utc) - timedelta(minutes=10))))])


class Monitor:
    activity_logs = NS(list=lambda filter: [
        NS(operation_name=NS(value="Microsoft.Web/sites/write"), event_timestamp=datetime.now(timezone.utc)
           - timedelta(minutes=15), caller="deploy@ci", resource_id=f"{SUB}/Microsoft.Web/sites/web"),
        NS(operation_name=NS(value="Microsoft.Web/sites/read"), event_timestamp=datetime.now(timezone.utc),
           caller="x", resource_id="r"),
    ])


def make():
    pol = Policy(providers=["azure"], provider_options={"azure": {"subscription_id": "0000"}})
    prov = AzureProvider(pol, clients={"compute": Compute(), "network": Network(), "alerts": Alerts(),
                                       "monitor": Monitor()})
    return Engine(pol, store=Store(), providers={"azure": prov}), prov


def test_azure_savings():
    e, _ = make()
    r = e.scan(categories=("savings",))
    checks = {f.check: f for f in r.savings}
    assert checks["unattached_volume"].resource_id.endswith("unattached-1")
    assert checks["unattached_volume"].est_monthly_cost_usd == round(256 * 0.135, 2)
    assert checks["stopped_not_deallocated"].resource_id.endswith("vm-stopped")
    assert checks["unassociated_ip"].resource_id.endswith("pip-free")
    assert len(r.savings) == 3


def test_azure_incident_correlated_with_activity_log():
    e, prov = make()
    r = e.scan(categories=("incident",))
    inc = r.incidents[0]
    assert inc.severity.value == "high"
    assert inc.evidence["suspected_changes"][0]["actor"] == "deploy@ci"
    assert len(prov.recent_changes(datetime.now(timezone.utc) - timedelta(hours=1))) == 1  # reads filtered out
