"""Kubernetes provider (read-only). Requires `pip install infralens-mcp[k8s]` and the ClusterRole in
deploy/kubernetes/rbac.yaml (get/list on core + apps resources, pod logs; no write verbs).

Reliability alerts  : CrashLoopBackOff, OOMKilled, pods stuck Pending, nodes NotReady
Cost savings        : PVCs no pod mounts, Released PVs, LoadBalancer services with no ready backends
Ownership gaps      : workloads missing owner/team/env labels
What changed?       : Deployment rollouts (new ReplicaSets) correlated with the alerts above
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ..models import Category, Change, Finding, Severity, utcnow
from .base import Provider

SYSTEM_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease", "local-path-storage"}
DEFAULT_PRICES = {"pv_gb_month": 0.08, "load_balancer_month": 18.0}


def _gib(quantity: str | None) -> float:
    """Parse a Kubernetes storage quantity ("10Gi", "500Mi", "1Ti", "20G") into GiB."""
    if not quantity:
        return 0.0
    q = str(quantity).strip()
    units = {"Ki": 1 / 1024**2, "Mi": 1 / 1024, "Gi": 1, "Ti": 1024, "Pi": 1024**2,
             "K": 1e3 / 1024**3, "M": 1e6 / 1024**3, "G": 1e9 / 1024**3, "T": 1e12 / 1024**3}
    for suffix in sorted(units, key=len, reverse=True):
        if q.endswith(suffix):
            try:
                return float(q[: -len(suffix)]) * units[suffix]
            except ValueError:
                return 0.0
    try:
        return float(q) / 1024**3
    except ValueError:
        return 0.0


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _labels(obj: Any) -> dict[str, str]:
    return dict(getattr(obj.metadata, "labels", None) or {})


class KubernetesProvider(Provider):
    name = "kubernetes"

    def __init__(self, policy, apis: dict[str, Any] | None = None, now: datetime | None = None):
        super().__init__(policy)
        self.now = now or utcnow()
        self.prices = {**DEFAULT_PRICES, **(self.options.get("prices") or {})}
        self.include = set(self.options.get("namespaces") or [])
        self.exclude = set(self.options.get("exclude_namespaces") or SYSTEM_NAMESPACES)
        self.pending_minutes = int(self.options.get("pending_minutes", 5))
        self._apis = apis or {}
        self.cluster = self.options.get("cluster") or ("fake" if apis else None)

    # -- client setup --------------------------------------------------------
    def _api(self, kind: str):
        if kind in self._apis:
            return self._apis[kind]
        from kubernetes import client, config  # lazy: only needed when the plugin is enabled

        if not self._apis.get("_loaded"):
            try:
                config.load_incluster_config()
                self.cluster = self.cluster or "in-cluster"
            except config.ConfigException:
                ctx = self.options.get("context")
                config.load_kube_config(context=ctx)
                if not self.cluster:
                    _, active = config.list_kube_config_contexts()
                    self.cluster = ctx or (active or {}).get("name", "default")
            self._apis["_loaded"] = True
        api = {"core": client.CoreV1Api, "apps": client.AppsV1Api,
               "discovery": client.DiscoveryV1Api}[kind]()
        self._apis[kind] = api
        return api

    def _ns_ok(self, ns: str | None) -> bool:
        if not ns:
            return True
        if self.include:
            return ns in self.include
        return ns not in self.exclude

    def _f(self, namespace: str | None, **kw) -> Finding:
        kw.setdefault("tags", {})
        return Finding(cloud="kubernetes", account=self.cluster or "default", region=namespace or "cluster", **kw)

    def _pods(self) -> list[Any]:
        return [p for p in self._api("core").list_pod_for_all_namespaces().items
                if self._ns_ok(p.metadata.namespace)]

    @staticmethod
    def _app(pod: Any) -> str:
        lb = _labels(pod)
        for key in ("app.kubernetes.io/name", "app", "k8s-app"):
            if lb.get(key):
                return lb[key]
        refs = getattr(pod.metadata, "owner_references", None) or []
        if refs:
            owner = refs[0].name
            if refs[0].kind == "ReplicaSet" and "-" in owner:
                return owner.rsplit("-", 1)[0]  # deployment name
            return owner
        return pod.metadata.name

    # -- reliability alerts --------------------------------------------------
    def find_incidents(self) -> list[Finding]:
        out: list[Finding] = []
        for pod in self._pods():
            out += self._pod_alerts(pod)
        out += self._node_alerts()
        return out

    def _pod_alerts(self, pod: Any) -> list[Finding]:
        ns, name, app = pod.metadata.namespace, pod.metadata.name, self._app(pod)
        tags = {**_labels(pod), "service": app}
        out = []
        for cs in (pod.status.container_statuses or []):
            waiting = getattr(cs.state, "waiting", None) if cs.state else None
            last = getattr(cs.last_state, "terminated", None) if cs.last_state else None
            oom = last is not None and last.reason == "OOMKilled"
            # A crash loop is repeated failing exits. The state flips between waiting(CrashLoopBackOff),
            # running and terminated, and newer kubelets back off faster, so don't rely on one snapshot.
            failing = (last is not None and (getattr(last, "exit_code", 0) or 0) != 0
                       and cs.restart_count >= int(self.options.get("crash_restarts", 3)))
            backoff = waiting is not None and waiting.reason == "CrashLoopBackOff"
            if (backoff or failing) and not oom:
                out.append(self._f(
                    ns, category=Category.INCIDENT, check="crash_loop", resource_type="pod",
                    resource_id=f"{ns}/{name}", severity=Severity.CRITICAL if cs.restart_count >= 5 else Severity.HIGH,
                    title=f"{app}: container '{cs.name}' is crash-looping ({cs.restart_count} restarts)",
                    evidence={"namespace": ns, "pod": name, "container": cs.name, "restarts": cs.restart_count,
                              "last_exit_code": getattr(last, "exit_code", None),
                              "last_reason": getattr(last, "reason", None),
                              "started_at": (_aware(getattr(last, "finished_at", None)) or self.now).isoformat()},
                    recommendation=f"kubectl logs -n {ns} {name} -c {cs.name} --previous",
                    tags=tags))
            elif oom:
                out.append(self._f(
                    ns, category=Category.INCIDENT, check="oom_killed", resource_type="pod",
                    resource_id=f"{ns}/{name}", severity=Severity.HIGH,
                    title=f"{app}: container '{cs.name}' was OOMKilled ({cs.restart_count} restarts)",
                    evidence={"namespace": ns, "pod": name, "container": cs.name, "restarts": cs.restart_count,
                              "started_at": (_aware(last.finished_at) or self.now).isoformat()},
                    recommendation="Raise the container memory limit or find the leak: "
                                   f"kubectl describe pod -n {ns} {name}",
                    tags=tags))
        if pod.status.phase == "Pending":
            created = _aware(pod.metadata.creation_timestamp) or self.now
            age_min = (self.now - created).total_seconds() / 60
            if age_min >= self.pending_minutes:
                reason = ""
                for c in (pod.status.conditions or []):
                    if c.type == "PodScheduled" and c.status == "False":
                        reason = f"{c.reason}: {(c.message or '')[:200]}"
                out.append(self._f(
                    ns, category=Category.INCIDENT, check="pod_pending", resource_type="pod",
                    resource_id=f"{ns}/{name}", severity=Severity.MEDIUM,
                    title=f"{app}: pod stuck Pending for {int(age_min)} min",
                    evidence={"namespace": ns, "pod": name, "pending_minutes": int(age_min), "reason": reason,
                              "started_at": created.isoformat()},
                    recommendation="Check requests vs. node capacity and taints: "
                                   f"kubectl describe pod -n {ns} {name}",
                    tags=tags))
        return out

    def _node_alerts(self) -> list[Finding]:
        out = []
        for node in self._api("core").list_node().items:
            ready = next((c for c in (node.status.conditions or []) if c.type == "Ready"), None)
            if ready is None or ready.status == "True":
                continue
            out.append(self._f(
                None, category=Category.INCIDENT, check="node_not_ready", resource_type="node",
                resource_id=node.metadata.name, severity=Severity.HIGH,
                title=f"Node {node.metadata.name} is NotReady",
                evidence={"reason": ready.reason, "message": (ready.message or "")[:200],
                          "since": (_aware(ready.last_transition_time) or self.now).isoformat()},
                recommendation=f"kubectl describe node {node.metadata.name}",
                tags=_labels(node)))
        return out

    # -- cost savings opportunities ------------------------------------------
    def find_cost_savings(self) -> list[Finding]:
        core = self._api("core")
        out: list[Finding] = []
        mounted: set[tuple[str, str]] = set()
        for pod in self._pods():
            if pod.status.phase in ("Succeeded", "Failed"):
                continue
            for v in (pod.spec.volumes or []):
                claim = getattr(v, "persistent_volume_claim", None)
                if claim is not None:
                    mounted.add((pod.metadata.namespace, claim.claim_name))
        gb_price = float(self.prices["pv_gb_month"])
        for pvc in core.list_persistent_volume_claim_for_all_namespaces().items:
            ns, name = pvc.metadata.namespace, pvc.metadata.name
            if not self._ns_ok(ns) or (ns, name) in mounted or pvc.status.phase != "Bound":
                continue
            size = _gib((pvc.status.capacity or {}).get("storage")
                        or ((pvc.spec.resources.requests or {}).get("storage") if pvc.spec.resources else None))
            out.append(self._f(
                ns, category=Category.SAVINGS, check="unused_volume_claim", resource_type="pvc",
                resource_id=f"{ns}/{name}", severity=Severity.MEDIUM if size * gb_price >= 20 else Severity.LOW,
                title=f"{size:g} GiB volume claim '{name}' is not mounted by any pod",
                est_monthly_cost_usd=round(size * gb_price, 2),
                evidence={"namespace": ns, "size_gb": round(size, 2), "storage_class": pvc.spec.storage_class_name,
                          "volume": pvc.spec.volume_name},
                recommendation=f"Back it up if needed, then: kubectl delete pvc -n {ns} {name}",
                tags=_labels(pvc)))
        for pv in core.list_persistent_volume().items:
            if pv.status.phase != "Released":
                continue
            size = _gib((pv.spec.capacity or {}).get("storage"))
            out.append(self._f(
                None, category=Category.SAVINGS, check="released_volume", resource_type="pv",
                resource_id=pv.metadata.name, severity=Severity.LOW,
                title=f"{size:g} GiB persistent volume is Released (its claim is gone, the disk still bills)",
                est_monthly_cost_usd=round(size * gb_price, 2),
                evidence={"size_gb": round(size, 2), "reclaim_policy": pv.spec.persistent_volume_reclaim_policy},
                recommendation=f"Confirm the data isn't needed, then: kubectl delete pv {pv.metadata.name}",
                tags=_labels(pv)))
        out += self._idle_load_balancers()
        return out

    def _idle_load_balancers(self) -> list[Finding]:
        ready: dict[tuple[str, str], int] = {}
        try:
            slices = self._api("discovery").list_endpoint_slice_for_all_namespaces().items
        except Exception:  # noqa: BLE001 - very old clusters without EndpointSlice
            slices = []
        for s in slices:
            svc = _labels(s).get("kubernetes.io/service-name")
            if not svc:
                continue
            n = sum(1 for e in (s.endpoints or []) if e.conditions is None or e.conditions.ready is not False)
            ready[(s.metadata.namespace, svc)] = ready.get((s.metadata.namespace, svc), 0) + n
        out = []
        for svc in self._api("core").list_service_for_all_namespaces().items:
            ns, name = svc.metadata.namespace, svc.metadata.name
            if svc.spec.type != "LoadBalancer" or not self._ns_ok(ns) or ready.get((ns, name), 0) > 0:
                continue
            out.append(self._f(
                ns, category=Category.SAVINGS, check="idle_load_balancer", resource_type="service",
                resource_id=f"{ns}/{name}", severity=Severity.MEDIUM,
                title=f"LoadBalancer service '{name}' has no ready backends",
                est_monthly_cost_usd=float(self.prices["load_balancer_month"]),
                evidence={"namespace": ns, "selector": dict(svc.spec.selector or {}), "ready_endpoints": 0},
                recommendation=f"Fix the selector or remove it: kubectl delete svc -n {ns} {name}",
                tags={**_labels(svc), "service": name}))
        return out

    # -- ownership -----------------------------------------------------------
    def list_resources(self) -> list[Finding]:
        apps = self._api("apps")
        out = []
        for kind, items in (("deployment", apps.list_deployment_for_all_namespaces().items),
                            ("statefulset", apps.list_stateful_set_for_all_namespaces().items)):
            for w in items:
                if not self._ns_ok(w.metadata.namespace):
                    continue
                out.append(self._f(w.metadata.namespace, category=Category.OWNERSHIP, check="resource",
                                   resource_type=kind, resource_id=f"{w.metadata.namespace}/{w.metadata.name}",
                                   title="", tags=_labels(w)))
        return out

    # -- what changed? -------------------------------------------------------
    def recent_changes(self, since: datetime) -> list[Change]:
        out: list[Change] = []
        for rs in self._api("apps").list_replica_set_for_all_namespaces().items:
            ns = rs.metadata.namespace
            created = _aware(rs.metadata.creation_timestamp)
            if not self._ns_ok(ns) or created is None or created < since:
                continue
            refs = rs.metadata.owner_references or []
            deploy = next((r.name for r in refs if r.kind == "Deployment"), None)
            if not deploy:
                continue
            ann = rs.metadata.annotations or {}
            images = ", ".join(c.image for c in (rs.spec.template.spec.containers or [])) if rs.spec.template else ""
            cause = ann.get("kubernetes.io/change-cause")
            out.append(Change(
                cloud="kubernetes", account=self.cluster or "default", region=ns, at=created,
                actor=cause or "rollout", action="DeploymentRollout",
                resource=f"deployment/{deploy} (revision {ann.get('deployment.kubernetes.io/revision', '?')}, "
                         f"image {images})",
                source="kubernetes"))
        return sorted(out, key=lambda c: c.at, reverse=True)

    def search_logs(self, query: str, minutes: int = 60, source: str | None = None) -> list[dict]:
        core = self._api("core")
        pods = self._pods()
        if source:  # "namespace/pod" or an app name
            pods = [p for p in pods if f"{p.metadata.namespace}/{p.metadata.name}" == source
                    or self._app(p) == source]
        out = []
        for p in pods[:20]:
            try:
                text = core.read_namespaced_pod_log(p.metadata.name, p.metadata.namespace,
                                                    since_seconds=minutes * 60, tail_lines=500)
            except Exception:  # noqa: BLE001 - container not started yet, etc.
                continue
            for line in (text or "").splitlines():
                if query == "*" or query.lower() in line.lower():
                    out.append({"source": f"{p.metadata.namespace}/{p.metadata.name}", "message": line[:500]})
        return out[:100]
