"""End-to-end check against a real cluster running demo/k8s/broken-shop.yaml (used by CI on kind).

Polls until every expected discovery appears (crash loops and OOM kills take a minute), then prints
the report. Exits non-zero if something is missing or a healthy resource was flagged.
"""

import sys
import time

from infralens.engine import Engine
from infralens.policy import Policy
from infralens.report import render_markdown
from infralens.store import Store

EXPECTED = {
    ("crash_loop", "shop/payment-api"),
    ("oom_killed", "shop/report-worker"),
    ("pod_pending", "shop/batch"),
    ("unused_volume_claim", "shop/old-export"),
    ("released_volume", "demo-released"),
    ("idle_load_balancer", "shop/legacy-public"),
    ("missing_tags", "shop/report-worker"),
}
MUST_NOT = {"shop/web-data", "shop/web"}


def seen(findings):
    out = set()
    for f in findings:
        rid = f.resource_id
        if f.resource_type == "pod":  # shop/payment-api-<hash>-<hash> -> shop/payment-api
            rid = f"{f.region}/{f.tags.get('service', rid)}"
        out.add((f.check, rid))
    return out


def main(timeout_s: int = 240) -> int:
    deadline = time.time() + timeout_s
    while True:
        policy = Policy(providers=["kubernetes"], provider_options={"kubernetes": {"pending_minutes": 1}})
        engine = Engine(policy, store=Store(":memory:"))
        r = engine.scan()
        got = seen(r.findings)
        missing = EXPECTED - got
        if not missing or time.time() > deadline:
            break
        print(f"waiting for: {sorted(missing)}", flush=True)
        time.sleep(15)
    print(render_markdown(r))
    if missing:  # diagnostics: what the cluster actually looked like
        from kubernetes import client, config

        config.load_kube_config()
        for p in client.CoreV1Api().list_namespaced_pod("shop").items:
            for cs in p.status.container_statuses or []:
                print(f"pod {p.metadata.name}: phase={p.status.phase} restarts={cs.restart_count} "
                      f"state={cs.state.to_dict()} last={cs.last_state.to_dict()}")
    wrong = [f for f in r.findings if f.resource_id in MUST_NOT and f.category.value != "ownership"]
    crash = next((f for f in r.findings if f.check == "crash_loop"), None)
    correlated = bool(crash and any(s.get("matches_service") for s in crash.evidence.get("suspected_changes", [])))
    print(f"\nexpected={len(EXPECTED)} found={len(EXPECTED & got)} missing={sorted(missing)} "
          f"false_positives={[f.resource_id for f in wrong]} rollout_correlated={correlated} errors={r.errors}")
    return 0 if not missing and not wrong and correlated and not r.errors else 1


if __name__ == "__main__":
    sys.exit(main())
