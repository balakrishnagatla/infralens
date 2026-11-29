"""Kubernetes provider against API-shaped fakes. The real-cluster test runs in CI on kind (k8s-e2e job)."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

from infralens.engine import Engine
from infralens.policy import Policy
from infralens.providers.kubernetes import KubernetesProvider, _gib
from infralens.store import Store

NOW = datetime.now(timezone.utc)


def meta(name, ns="shop", labels=None, ago_min=60, owner=None, annotations=None):
    refs = [NS(kind=owner[0], name=owner[1])] if owner else None
    return NS(name=name, namespace=ns, labels=labels or {}, owner_references=refs, annotations=annotations or {},
              creation_timestamp=NOW - timedelta(minutes=ago_min))


def pod(name, app, phase="Running", statuses=None, conditions=None, claims=(), ns="shop", ago_min=60):
    vols = [NS(persistent_volume_claim=NS(claim_name=c)) for c in claims]
    return NS(metadata=meta(name, ns, {"app": app}, ago_min, owner=("ReplicaSet", f"{app}-7d9f")),
              spec=NS(volumes=vols), status=NS(phase=phase, container_statuses=statuses or [],
                                               conditions=conditions or []))


def cstatus(name, restarts, waiting=None, last_reason=None, last_exit=None):
    state = NS(waiting=NS(reason=waiting) if waiting else None)
    last = NS(terminated=NS(reason=last_reason, exit_code=last_exit, finished_at=NOW - timedelta(minutes=2))
              if last_reason else None)
    return NS(name=name, restart_count=restarts, state=state, last_state=last)


class Core:
    def list_pod_for_all_namespaces(self):
        return NS(items=[
            pod("payment-api-7d9f-abc", "payment-api",
                statuses=[cstatus("api", 7, waiting="CrashLoopBackOff", last_reason="Error", last_exit=1)]),
            pod("report-worker-7d9f-xyz", "report-worker", statuses=[cstatus("worker", 3, last_reason="OOMKilled")]),
            pod("batch-7d9f-pend", "batch", phase="Pending", ago_min=30, conditions=[
                NS(type="PodScheduled", status="False", reason="Unschedulable",
                   message="0/3 nodes: Insufficient cpu")]),
            pod("web-7d9f-ok", "web", statuses=[cstatus("web", 0)], claims=["web-data"]),
            pod("sys-pod", "coredns", ns="kube-system",
                statuses=[cstatus("c", 9, waiting="CrashLoopBackOff")]),        # excluded namespace
        ])

    def list_node(self):
        return NS(items=[
            NS(metadata=meta("node-a", None), status=NS(conditions=[NS(type="Ready", status="True")])),
            NS(metadata=meta("node-b", None), status=NS(conditions=[NS(
                type="Ready", status="False", reason="KubeletNotReady", message="PLEG is not healthy",
                last_transition_time=NOW - timedelta(minutes=12))])),
        ])

    def list_persistent_volume_claim_for_all_namespaces(self):
        def pvc(name, size, phase="Bound"):
            return NS(metadata=meta(name, labels={"team": "data"}), status=NS(phase=phase, capacity={"storage": size}),
                      spec=NS(storage_class_name="gp3", volume_name=f"pv-{name}", resources=None))
        return NS(items=[pvc("web-data", "20Gi"), pvc("old-export", "500Gi")])

    def list_persistent_volume(self):
        return NS(items=[
            NS(metadata=meta("pv-released", None), status=NS(phase="Released"),
               spec=NS(capacity={"storage": "100Gi"}, persistent_volume_reclaim_policy="Retain")),
            NS(metadata=meta("pv-bound", None), status=NS(phase="Bound"), spec=NS(capacity={"storage": "10Gi"})),
        ])

    def list_service_for_all_namespaces(self):
        def svc(name, type_, sel):
            return NS(metadata=meta(name), spec=NS(type=type_, selector=sel))
        return NS(items=[svc("web-public", "LoadBalancer", {"app": "web"}),
                         svc("legacy-public", "LoadBalancer", {"app": "legacy"}),
                         svc("web", "ClusterIP", {"app": "web"})])

    def read_namespaced_pod_log(self, name, ns, **kw):
        if name.startswith("payment-api"):
            return "INFO boot\nERROR connection refused db:5432 password=hunter2\nERROR giving up"
        return "INFO ok"


class Discovery:
    def list_endpoint_slice_for_all_namespaces(self):
        return NS(items=[NS(metadata=NS(namespace="shop", labels={"kubernetes.io/service-name": "web-public"}),
                            endpoints=[NS(conditions=NS(ready=True))])])


class Apps:
    def list_deployment_for_all_namespaces(self):
        return NS(items=[NS(metadata=meta("payment-api", labels={"app": "payment-api", "team": "payments",
                                                                  "owner": "maria", "env": "prod"})),
                         NS(metadata=meta("report-worker", labels={"app": "report-worker"}))])

    def list_stateful_set_for_all_namespaces(self):
        return NS(items=[])

    def list_replica_set_for_all_namespaces(self):
        rs = NS(metadata=meta("payment-api-7d9f", ago_min=9, owner=("Deployment", "payment-api"), annotations={
            "deployment.kubernetes.io/revision": "12", "kubernetes.io/change-cause": "ci: bump image to 2.4.0"}),
            spec=NS(template=NS(spec=NS(containers=[NS(image="ghcr.io/acme/payment-api:2.4.0")]))))
        old = NS(metadata=meta("web-5c4b", ago_min=60 * 48, owner=("Deployment", "web")),
                 spec=NS(template=NS(spec=NS(containers=[NS(image="web:1")]))))
        return NS(items=[rs, old])


def make():
    pol = Policy(providers=["kubernetes"])
    prov = KubernetesProvider(pol, apis={"core": Core(), "apps": Apps(), "discovery": Discovery()}, now=NOW)
    return Engine(pol, store=Store(), providers={"kubernetes": prov}), prov


def test_quantity_parsing():
    assert _gib("20Gi") == 20 and _gib("1Ti") == 1024 and _gib("512Mi") == 0.5 and round(_gib("10G"), 2) == 9.31


def test_reliability_alerts():
    e, _ = make()
    r = e.scan(categories=("incident",))
    checks = {f.check: f for f in r.incidents}
    assert set(checks) == {"crash_loop", "oom_killed", "pod_pending", "node_not_ready"}
    assert checks["crash_loop"].severity.value == "critical" and checks["crash_loop"].evidence["restarts"] == 7
    assert "Insufficient cpu" in checks["pod_pending"].evidence["reason"]
    assert all("kube-system" not in f.resource_id for f in r.incidents), "system namespaces excluded"


def test_crash_loop_is_correlated_with_the_rollout():
    e, _ = make()
    crash = next(f for f in e.scan(categories=("incident",)).incidents if f.check == "crash_loop")
    s = crash.evidence["suspected_changes"][0]
    assert s["matches_service"] and "payment-api" in s["resource"] and "2.4.0" in s["resource"]
    assert s["actor"] == "ci: bump image to 2.4.0"


def test_cost_savings():
    e, _ = make()
    r = e.scan(categories=("savings",))
    by = {f.check: f for f in r.savings}
    assert by["unused_volume_claim"].resource_id == "shop/old-export"          # web-data is mounted
    assert by["unused_volume_claim"].est_monthly_cost_usd == 40.0
    assert by["released_volume"].est_monthly_cost_usd == 8.0
    assert by["idle_load_balancer"].resource_id == "shop/legacy-public"          # web-public has a backend
    assert len(r.savings) == 3


def test_ownership_gaps():
    e, _ = make()
    gaps = {f.resource_id for f in e.scan(categories=("ownership",)).ownership}
    assert gaps == {"shop/report-worker"}


def test_log_search_masks_secrets():
    e, _ = make()
    rows = e.search_logs("error", source="payment-api", providers=["kubernetes"])
    assert len(rows) == 2 and all("hunter2" not in r["message"] for r in rows)


def test_namespace_allowlist():
    pol = Policy(providers=["kubernetes"], provider_options={"kubernetes": {"namespaces": ["kube-system"]}})
    prov = KubernetesProvider(pol, apis={"core": Core(), "apps": Apps(), "discovery": Discovery()}, now=NOW)
    r = Engine(pol, store=Store(), providers={"kubernetes": prov}).scan(categories=("incident",))
    assert [f.resource_id for f in r.incidents if f.resource_type == "pod"] == ["kube-system/sys-pod"]


def test_oom_inside_crash_loop_is_reported_as_oom():
    pol = Policy(providers=["kubernetes"])
    prov = KubernetesProvider(pol, apis={"core": Core(), "apps": Apps(), "discovery": Discovery()}, now=NOW)
    p = pod("w-7d9f-a", "w", statuses=[cstatus("w", 6, waiting="CrashLoopBackOff", last_reason="OOMKilled")])
    assert [f.check for f in prov._pod_alerts(p)] == ["oom_killed"]


def test_crash_loop_detected_while_container_is_momentarily_running():
    """Newer kubelets back off faster, so a crash-looping container is often seen 'running' between exits."""
    pol = Policy(providers=["kubernetes"])
    prov = KubernetesProvider(pol, apis={"core": Core(), "apps": Apps(), "discovery": Discovery()}, now=NOW)
    flapping = pod("p-7d9f-a", "p", statuses=[cstatus("api", 4, last_reason="Error", last_exit=1)])
    assert [f.check for f in prov._pod_alerts(flapping)] == ["crash_loop"]
    healthy_restart = pod("q-7d9f-a", "q", statuses=[cstatus("api", 4, last_reason="Completed", last_exit=0)])
    assert prov._pod_alerts(healthy_restart) == []
