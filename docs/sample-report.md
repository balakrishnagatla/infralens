# infralens daily discoveries: 2026-11-29 16:02 UTC

**Clouds scanned:** mock · **Discoveries:** 10 · **Cost savings available:** $533.00/mo ($6,396/yr) across 5 resources · **Reliability alerts:** 3 · **Ownership gaps:** 2 · **New today:** 10 · **Resolved since last scan:** 0

## 🛡️ Reliability alerts: catch it before customers do

### 🔴 payment-api errors up 14.2x in the last 60 min `NEW`
- **Where:** mock / acme-prod / us-east-1 · `/ecs/payment-api` · owner: payments / maria
- Log: `ERROR psycopg2.OperationalError: connection pool exhausted (max=20)`
- Log: `ERROR POST /v1/charge 503 upstream timeout after 30000ms`
- Log: `ERROR ***REDACTED*** host=orders-db.internal timeout`
- **Likely cause:** `UpdateService` on `ecs/prod/payment-api (task def :148 -> :149)` by `role/github-actions-deployer`, 4.0 min before it started ⬅ same service
- **Likely cause:** `RegisterTaskDefinition` on `payment-api:149 (env DB_POOL_MAX 50 -> 20)` by `role/github-actions-deployer`, 6.0 min before it started ⬅ same service
- **Suggested next step:** Check DB connection pool settings changed in the latest deploy; consider rollback of payment-api.
- id: `fnd_8d546627c31f`

### 🟠 Alarm payment-api-5xx-rate is in ALARM `NEW`
- **Where:** mock / acme-prod / us-east-1 · `payment-api-5xx-rate` · owner: payments
- **Likely cause:** `UpdateService` on `ecs/prod/payment-api (task def :148 -> :149)` by `role/github-actions-deployer`, 10.0 min before it started ⬅ same service
- **Likely cause:** `RegisterTaskDefinition` on `payment-api:149 (env DB_POOL_MAX 50 -> 20)` by `role/github-actions-deployer`, 12.0 min before it started ⬅ same service
- **Suggested next step:** Correlates with the log error spike; same root cause likely.
- id: `fnd_290e10d7d383`

### 🟡 orders-db free storage will run out in ~5 days `NEW`
- **Where:** mock / acme-prod / us-east-1 · `orders-db` · owner: orders / li
- **Suggested next step:** Enable storage autoscaling or increase allocated storage before Friday.
- id: `fnd_12eeca28f99a`

## 💰 Cost savings opportunities: money you can get back

| | Resource | What we discovered | $/mo | Owner | Suggested action |
|---|---|---|---:|---|---|
| 🟠 🆕 | `i-0f9e8d7c6b5a40002` (mock/us-east-1) | m5.2xlarge averaging 1.2% CPU over 7 days | 280.32 | ml / sam | Stop it, or right-size to t3.large (saves ~$220/mo). |
| 🟠 🆕 | `db-staging-orders-old` (mock/us-east-1) | RDS db.m5.large with 0 connections for 7 days | 147.83 | orders | Take a final snapshot and delete the instance. |
| 🟡 🆕 | `vol-0a1b2c3d4e5f60001` (mock/us-east-1) | 500 GiB gp2 volume unattached for 63 days | 50.00 | data / priya | Snapshot if needed, then delete: aws ec2 delete-volume --volume-id vol-0a1b2c3d4e5f60001 |
| ⚪ 🆕 | `snap-0aa11bb22cc330005` (mock/us-east-1) | 1 TiB snapshot is 412 days old | 51.20 | platform / alex | Confirm retention requirement; archive to snapshot archive tier or delete. |
| ⚪ 🆕 | `eipalloc-0123456789abc0004` (mock/us-east-1) | Elastic IP 3.91.24.17 not attached to anything | 3.65 | _owner needed_ | Release: aws ec2 release-address --allocation-id eipalloc-0123456789abc0004 |
| | | **Total cost savings available** | **533.00** | | |

## 🏷️ Ownership gaps: 2 resources waiting for an owner

- `db-staging-orders-old` (mock): add owner
- `eipalloc-0123456789abc0004` (mock): add owner, team, env

## 🏆 Impact so far

- Cost savings captured: **$0.00/mo** ($0/yr) from 0 resolved resources
- Cost savings still available: $533.00/mo
- Reliability alerts raised early: 3 · Scans run: 1

---
_infralens is read-only: it changes nothing unless a person approves a fix. Costs are list-price estimates._
