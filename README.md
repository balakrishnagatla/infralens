# infralens

[![ci](https://github.com/balakrishnagatla/infralens/actions/workflows/ci.yml/badge.svg)](https://github.com/balakrishnagatla/infralens/actions/workflows/ci.yml)
[![codeql](https://github.com/balakrishnagatla/infralens/actions/workflows/codeql.yml/badge.svg)](https://github.com/balakrishnagatla/infralens/actions/workflows/codeql.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![python](https://img.shields.io/badge/python-3.11%20|%203.12%20|%203.13-blue)
![MCP](https://img.shields.io/badge/MCP-stdio%20%2B%20streamable%20HTTP-14b8a6)

**Discover cloud cost savings and catch reliability issues early, across any cloud, through any AI.**

infralens is an open-source, vendor-neutral platform layer. You plug clouds in on one side
(AWS, Azure, Kubernetes, more via plugins) and AI clients on the other (Claude, ChatGPT, Cursor, local models via
Ollama), speaking the open [Model Context Protocol](https://modelcontextprotocol.io). It is
**read-only by design**: it discovers and explains, and a human takes the suggested action.

![infralens architecture: any cloud → infralens → any AI over MCP](docs/images/architecture.png)

## Why

Every platform team has two big opportunities hiding in plain sight:

1. **Cost savings waiting to be captured.** Idle instances, unattached volumes, databases with zero connections,
   unused IPs and old snapshots. Once each one has an owner and a one-line action, the money comes back.
2. **Knowing first.** Error rates creep up after a deploy, a disk fills up over a week. Spot it early and
   answer *what changed?* in seconds instead of 40 minutes across consoles.

AI assistants can reason about this, but they can't *see* your cloud. infralens gives them safe,
structured, read-only eyes, and a standard so the same tools work on every cloud and with every model.

## What it does

| | Checks (v0.1) |
|---|---|
| 💰 **Cost savings opportunities** | Unattached volumes/disks · idle VMs (CPU below threshold over N days) · idle databases (0 connections) · unused public IPs · old snapshots · stopped-but-still-billing instances |
| 🛡️ **Reliability alerts** | Firing alarms · log error spikes vs. baseline · capacity running out · **"what changed?"**: every incident is correlated with deploys/API writes (CloudTrail, Azure Activity Log) just before it started |
| ☸️ **Kubernetes** | Reliability alerts for CrashLoopBackOff, OOMKilled, pods stuck Pending and NotReady nodes, each matched to the Deployment rollout that preceded it · cost savings from unmounted volume claims, Released volumes and LoadBalancers with no ready backends · ownership gaps for workloads missing labels |
| 🏷️ **Ownership gaps** | Resources that need ownership tags (`owner`, `team`, `env`) so discoveries reach the right team |
| 📈 **Proof of value** | Every finding has a stable ID and lifecycle (new → open → acknowledged/suppressed → resolved). Resolved cost savings opportunities are counted as **realised savings** |

### See it run

An AI client calling the MCP server against a simulated AWS account (`docker compose up`, no cloud needed):

![MCP scan output: cost savings opportunities and reliability alerts](docs/images/mcp-scan.png)

The daily discoveries report (built-in demo scenario). Note the **likely cause** pinned to the deploy that
changed `DB_POOL_MAX`, and the masked password in the log line:

![Daily discoveries report](docs/images/daily-discoveries.png)

In short (from [`docs/sample-report.md`](docs/sample-report.md)):

> 🔴 **payment-api errors up 14.2x in the last 60 min**
> Log: `ERROR psycopg2.OperationalError: connection pool exhausted (max=20)`
> **Likely cause:** `RegisterTaskDefinition` on `payment-api:149 (env DB_POOL_MAX 50 -> 20)` by
> `role/github-actions-deployer`, 6 min before it started ⬅ same service
>
> 💰 **$533/mo ($6,396/yr) of cost savings available** across 5 resources, each with an owner and a ready-to-run action.

## Quick start (no cloud account needed)

```bash
pip install "infralens-mcp[aws]"      # or: pip install -e ".[aws,dev]" from a clone
infralens scan                         # scans the built-in mock environment
```

**Full local demo against a simulated AWS account** (Docker, nothing to sign up for):

```bash
docker compose up --build -d          # simulated AWS → seeded with cost savings opportunities + a reliability alert → MCP server on :8080
curl localhost:8080/healthz
python demo/mcp_client_demo.py http://localhost:8080/mcp change-me-local-demo   # talk to it like an AI would
docker compose run --rm infralens scan                                             # Markdown report
```

## Connect your AI

**Claude Desktop** (`claude_desktop_config.json`), local stdio:

```json
{ "mcpServers": { "infralens": { "command": "infralens", "args": ["serve"],
    "env": { "INFRALENS_PROVIDERS": "aws", "AWS_PROFILE": "readonly" } } } }
```

**Claude Code**

```bash
claude mcp add infralens -- infralens serve                                   # local
claude mcp add --transport http infralens https://<your-host>/mcp \
  --header "Authorization: Bearer $INFRALENS_API_TOKEN"                       # hosted
```

**ChatGPT:** host it (see below), then add it as a custom connector in Developer Mode using the `/mcp` URL.
ChatGPT only talks to remote (HTTPS) MCP servers, and write-capable tools depend on your plan. If the connector
UI can't send a bearer header, set `INFRALENS_ALLOW_QUERY_TOKEN=1` and use `https://<host>/mcp?token=...`
(demo use only).

**Local models (Ollama):** Ollama itself isn't an MCP client, so use one in front of it, such as
[`ollmcp`](https://github.com/jonigl/mcp-client-for-ollama), Goose or Open WebUI, with a tool-capable model
(e.g. `qwen2.5`, `llama3.1`). Point it at `infralens serve` (stdio) or the HTTP URL.

Then just ask:

- *"Where can we save money on AWS? Group it by team."*
- *"Why is payment-api failing? What changed right before it started?"*
- *"Search the payment-api logs for 'pool exhausted' in the last 30 minutes."*
- *"Suppress the snapshot finding; it's our legal-hold backup."*
- *"How much have we saved since we started using infralens?"*

### MCP tools

| Tool | Purpose |
|---|---|
| `scan` | All discoveries: reliability alerts, cost savings opportunities, ownership gaps, new/resolved since last scan |
| `find_cost_savings` | Cost savings opportunities, totals by team |
| `find_incidents` | Reliability alerts: alarms, log spikes, capacity risks, each with suspected changes |
| `what_changed` | Deploys and write events in the last N hours |
| `search_logs` | Free-text log search (secrets masked) |
| `list_findings` | Tracked findings with lifecycle status |
| `acknowledge_finding` / `suppress_finding` | Triage. Changes infralens state only, **never the cloud** |
| `savings_report` | Cost savings captured, cost savings still available, reliability alerts raised |
| `list_providers` | Installed and enabled cloud plugins |

Plus prompts `morning_check` and `investigate(service)`, and resource `infralens://policy`.

## Watch mode (proactive)

```bash
infralens daily --model anthropic/claude-sonnet-5-5 --github-repo you/ops-reports   # or openai/..., ollama/...
```

Scans, asks **any** LLM (via LiteLLM) for a 150-word triage summary, and publishes the report to a file,
a GitHub Issue or Slack. The report ships even if the LLM is unavailable. Schedule it with:

- **AWS:** Lambda + EventBridge Scheduler (included in the OpenTofu module), state kept in S3
- **GitHub Actions:** [`.github/workflows/daily-scan.yml`](.github/workflows/daily-scan.yml), using OIDC → read-only role with no stored keys
- **Anywhere else:** cron + `infralens daily`

## Deploy to AWS with OpenTofu

[`deploy/aws`](deploy/aws) creates: ECR repos, the MCP server on **App Runner** (HTTPS + bearer token
from Secrets Manager), the daily **Lambda** + **EventBridge Scheduler**, an encrypted S3 state bucket and a
**least-privilege read-only IAM policy** ([`iam_policy.json`](deploy/aws/iam_policy.json): only
`Describe*`, `GetMetricStatistics`, `FilterLogEvents`, `LookupEvents`). See
[`deploy/aws/README.md`](deploy/aws/README.md).

Want real findings in a sandbox account? [`demo/sandbox-tofu`](demo/sandbox-tofu) creates a few cheap,
idle resources to discover (`tofu destroy` when done).

## Kubernetes

```bash
pip install "infralens-mcp[k8s]"
kubectl apply -f deploy/kubernetes/rbac.yaml     # read-only ClusterRole (get/list only)
infralens -p kubernetes scan                      # uses your current kubeconfig context
```

Try it on a throwaway cluster with the deliberately broken demo:

```bash
kind create cluster
kubectl apply -f demo/k8s/broken-shop.yaml && ./demo/k8s/make-it-interesting.sh
python demo/k8s/verify.py                         # waits for the crash loop and OOM kill, then prints the report
```

Options (in `infralens.yaml` under `provider_options.kubernetes`): `context`, `namespaces` (allowlist),
`exclude_namespaces` (default: system namespaces), `pending_minutes`, and `prices` for volume and load-balancer
estimates.

## Policy as code

Teams tune behaviour in `infralens.yaml` without touching code (see
[`infralens.example.yaml`](infralens.example.yaml)): idle thresholds, error-spike sensitivity, correlation
window, required tags, and tag-based ignore rules (`env: sandbox` is ignored by default).

## Safety model

- **Read-only.** Providers only call `Describe/List/Get/Filter/Lookup` APIs. The IAM policy enforces it.
- **Suggest, never apply.** Fixes are returned as commands for a human to run.
- **Secrets never reach the AI.** Passwords, tokens, keys, JWTs and connection strings are masked in
  evidence, logs and LLM prompts.
- **Everything is audited.** Every tool call is logged as JSON lines (`~/.infralens/audit.jsonl`).
- **HTTP refuses to start without a token.** The bearer token is compared in constant time, and the server binds
  to `127.0.0.1` unless you ask for more (containers pass `--host 0.0.0.0`).
- **Supply chain.** CodeQL, Bandit, pip-audit and Trivy run on every PR, and Dependabot keeps dependencies current.
  See [SECURITY.md](SECURITY.md) for private vulnerability reporting.
- **One broken cloud never breaks the scan.** Errors are reported per provider.

## Add a cloud (contributions welcome)

Implement four read-only methods and return standard `Finding`s:

```python
from infralens.providers.base import Provider

class GCPProvider(Provider):
    name = "gcp"
    def find_cost_savings(self): ...        # -> list[Finding]
    def find_incidents(self): ...      # -> list[Finding]
    def recent_changes(self, since): ...  # -> list[Change]
    def list_resources(self): ...      # optional, for ownership gaps
```

Register it in `providers/__init__.py`, or ship it as a separate package via the `infralens.providers`
entry point. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Roadmap

- [x] AWS: cost savings opportunities, alarms, log spikes, CloudTrail correlation, ownership gaps
- [x] Azure (beta): unattached disks, stopped-not-deallocated VMs, unused IPs, alerts, Activity Log
- [x] MCP over stdio + Streamable HTTP, watch mode, Lambda/GitHub Actions, OpenTofu
- [x] Kubernetes provider: crash loops, OOMKills, Pending pods, NotReady nodes, rollout correlation, unused volumes, idle load balancers (tested on a real kind cluster in CI, with read-only RBAC)
- [ ] GCP provider · Kubernetes idle-workload detection from metrics-server
- [ ] OAuth 2.1 for hosted MCP (in addition to bearer tokens)
- [ ] Cost Explorer / Azure Cost Management actuals alongside list-price estimates
- [ ] Azure deploy module (Container Apps + job) · Slack interactive triage

## Development

```bash
pip install -e ".[aws,dev]"
pytest -q            # 35 tests: core, AWS (moto), Azure + Kubernetes (API fakes), MCP stdio + HTTP, Lambda
ruff check src tests demo
```

Costs are on-demand list-price estimates for ranking cost savings opportunities, not invoices. MIT licensed.
