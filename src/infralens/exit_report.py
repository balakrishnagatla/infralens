"""Cloud exit report: how hard would it be to move off this provider, and what would moving the data cost?

Every resource from the providers' inventory is placed in one of three tiers:
  portable  (1 point) - open standard or widely compatible API: VMs, disks, Kubernetes, PostgreSQL/MySQL, Redis,
                        S3-compatible storage
  moderate  (2 points) - the engine moves, the managed features don't: Aurora, SQL Server/Oracle, ECS, Kinesis
  specific  (3 points) - provider-only APIs that need re-engineering: DynamoDB, Lambda, SQS, SNS, Step Functions,
                        API Gateway, Cognito
The lock-in score is 0 when everything is portable and 100 when everything is provider-specific.

Egress is a list-price estimate for moving the stored data out over the internet once. AWS waives that fee for
customers moving off AWS (on request, via AWS Support), so treat the figure as the worst case. Estimates, not
quotes.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

POINTS = {"portable": 1, "moderate": 2, "specific": 3}

# resource_type -> (tier, what it would become elsewhere)
CATALOG: dict[str, tuple[str, str]] = {
    "ec2_instance": ("portable", "Any VM, on another cloud or on premises"),
    "ebs_volume": ("portable", "Block storage anywhere; copy the disk or its data"),
    "eks_cluster": ("portable", "Any conformant Kubernetes"),
    "s3_bucket": ("portable", "Any S3-compatible object store (MinIO, R2, GCS interoperability)"),
    "elasticache_cluster": ("portable", "Self-managed or another provider's Redis / Memcached"),
    "ecs_cluster": ("moderate", "Containers move as is; task definitions become Kubernetes or Compose files"),
    "kinesis_stream": ("moderate", "Kafka or Redpanda; producers and consumers change client libraries"),
    "lambda_function": ("specific", "Functions on another FaaS or containers; triggers and IAM are rebuilt"),
    "dynamodb_table": ("specific", "Cassandra/ScyllaDB (Alternator is DynamoDB-compatible) or a relational model"),
    "sqs_queue": ("specific", "RabbitMQ, NATS or Kafka; code changes to the client"),
    "sns_topic": ("specific", "NATS, Kafka or a webhook fan-out"),
    "stepfunctions_state_machine": ("specific", "Temporal or Argo Workflows; workflow definitions are rewritten"),
    "apigateway_api": ("specific", "Kong, Envoy or another API gateway; routes and auth are rebuilt"),
    "cognito_user_pool": ("specific", "Keycloak, Auth0 or Zitadel; password hashes can't be exported, so users "
                                      "reset passwords or migrate on next sign-in"),
}
ENGINE_TIER = {"postgres": "portable", "mysql": "portable", "mariadb": "portable", "redis": "portable",
               "valkey": "portable", "memcached": "portable", "aurora-postgresql": "moderate",
               "aurora-mysql": "moderate", "aurora": "moderate"}

# AWS data transfer out to the internet, US list price per GB, by monthly volume tier (2026).
# The first 100 GB a month are free.
FREE_GB = 100
EGRESS_TIERS = [(10_240, 0.09), (51_200, 0.085), (153_600, 0.07), (float("inf"), 0.05)]


def classify(item: dict[str, Any]) -> tuple[str, str]:
    t, engine = item.get("resource_type", ""), (item.get("engine") or "").lower()
    if t in ("rds_instance", "rds_cluster"):
        tier = ENGINE_TIER.get(engine, "moderate")  # SQL Server, Oracle, Db2: the licence moves, features don't
        alt = ("Managed or self-run PostgreSQL/MySQL anywhere" if tier == "portable" else
               "Same engine family elsewhere; provider-only storage and features need testing")
        return tier, alt
    return CATALOG.get(t, ("moderate", "Unknown service; check how it would be replaced"))


def egress_usd(gb: float) -> float:
    """One-time internet egress at list price, after the free 100 GB."""
    total, left, prev = 0.0, max(gb - FREE_GB, 0.0), 0.0
    for upto, price in EGRESS_TIERS:
        step = min(left, upto - prev)
        if step <= 0:
            break
        total += step * price
        left -= step
        prev = upto
    return round(total, 2)


def build(items: list[dict[str, Any]], notes: list[str] | None = None) -> dict[str, Any]:
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    tiers = defaultdict(int)
    points = 0
    data_gb = 0.0
    unknown_size = 0
    n = 0
    for it in items:
        tier, alt = classify(it)
        k = int(it.get("count") or 1)
        n += k
        tiers[tier] += k
        points += POINTS[tier] * k
        label = it["resource_type"] + (f" ({it['engine']})" if it.get("engine") and
                                       it["resource_type"].startswith(("rds", "elasticache")) else "")
        g = groups.setdefault((tier, label), {"service": label, "tier": tier, "count": 0, "data_gb": 0.0,
                                              "becomes": alt, "examples": []})
        g["count"] += k
        if it.get("size_gb") is None and it["resource_type"] in ("s3_bucket",):
            unknown_size += 1
        size = float(it.get("size_gb") or 0)
        g["data_gb"] = round(g["data_gb"] + size, 3)
        data_gb += size
        if len(g["examples"]) < 3:
            g["examples"].append(it["resource_id"])
    score = round(100 * (points - n) / (2 * n)) if n else 0
    level = "low" if score < 25 else "medium" if score < 50 else "high"
    ranked = sorted(groups.values(), key=lambda g: (-POINTS[g["tier"]], -g["data_gb"], -g["count"]))
    notes = list(notes or [])
    if unknown_size:
        notes.append(f"{unknown_size} bucket(s) have no CloudWatch size metric yet; their data isn't counted.")
    return {
        "lock_in_score": score, "level": level, "resources": n,
        "by_tier": {t: tiers.get(t, 0) for t in POINTS},
        "data_gb": round(data_gb, 1), "egress_list_price_usd": egress_usd(data_gb),
        "hardest_to_move": [g for g in ranked if g["tier"] != "portable"][:10],
        "portable": [g for g in ranked if g["tier"] == "portable"],
        "notes": notes,
        "egress_note": ("List price for moving the data out once over the internet, after the free 100 GB. AWS "
                        "waives this for customers moving off AWS, on request through AWS Support."),
    }


def render_markdown(r: dict[str, Any]) -> str:
    lines = ["# Cloud exit report", "",
             f"**Lock-in score: {r['lock_in_score']}/100 ({r['level']})** across {r['resources']} resources: "
             f"{r['by_tier']['portable']} portable, {r['by_tier']['moderate']} moderate, "
             f"{r['by_tier']['specific']} provider-specific.", "",
             f"**Data to move:** {r['data_gb']:,.0f} GB · **one-time egress at list price:** "
             f"${r['egress_list_price_usd']:,.2f}", "", f"_{r['egress_note']}_", ""]
    if r["hardest_to_move"]:
        lines += ["## Hardest to move", "", "| Service | Tier | Count | Data (GB) | Would become |",
                  "| --- | --- | --- | --- | --- |"]
        for g in r["hardest_to_move"]:
            lines.append(f"| {g['service']} | {g['tier']} | {g['count']} | {g['data_gb']:,.0f} | {g['becomes']} |")
        lines.append("")
    if r["portable"]:
        lines += ["## Already portable", "", ", ".join(f"{g['service']} ×{g['count']}" for g in r["portable"]), ""]
    if r["notes"]:
        lines += ["## Not counted", ""] + [f"- {n}" for n in r["notes"]] + [""]
    lines.append("_Estimates to plan with, not quotes._")
    return "\n".join(lines)
