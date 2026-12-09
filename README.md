# infralens

<!-- mcp-name: io.github.balakrishnagatla/infralens -->

[![ci](https://github.com/balakrishnagatla/infralens/actions/workflows/ci.yml/badge.svg)](https://github.com/balakrishnagatla/infralens/actions/workflows/ci.yml)
[![codeql](https://github.com/balakrishnagatla/infralens/actions/workflows/codeql.yml/badge.svg)](https://github.com/balakrishnagatla/infralens/actions/workflows/codeql.yml)
[![release](https://img.shields.io/github/v/release/balakrishnagatla/infralens)](https://github.com/balakrishnagatla/infralens/releases)
[![PyPI](https://img.shields.io/pypi/v/infralens-mcp)](https://pypi.org/project/infralens-mcp/)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![python](https://img.shields.io/badge/python-3.11%20|%203.12%20|%203.13-blue)
![MCP](https://img.shields.io/badge/MCP-server-14b8a6)
[![infralens MCP server](https://glama.ai/mcp/servers/balakrishnagatla/infralens/badges/score.svg)](https://glama.ai/mcp/servers/balakrishnagatla/infralens)
[![listed on mcpservers.org](https://img.shields.io/badge/mcpservers.org-listed-0a7cff)](https://mcpservers.org/servers/balakrishnagatla/infralens)

**An open-source MCP server that lets any AI agent discover cloud cost savings and catch reliability issues
early, across AWS, Azure and Kubernetes. Read-only by design; any fix needs a person's approval.**

<sub>infralens by [balakrishnagatla](https://github.com/balakrishnagatla) · PyPI `infralens-mcp` · MCP Registry `io.github.balakrishnagatla/infralens`. Not affiliated with other projects named "InfraLens".</sub>

![infralens: discover cloud cost savings and catch reliability issues early](docs/images/social-preview.png)

Plug clouds in on one side and AI clients on the other: Claude, ChatGPT, Cursor, or a local model through
Ollama, all over the open [Model Context Protocol](https://modelcontextprotocol.io). infralens discovers and
explains; a human takes the suggested action.

🚀 **[infralens in 15 minutes: the quickstart](docs/QUICKSTART.md)**: install, deploy the read-only role with OpenTofu,
scan, see billed costs, prove it only read. One AWS account first, a whole Organization if you like.

📖 **[Documentation wiki](https://github.com/balakrishnagatla/infralens/wiki)** ·
[Quickstart](docs/QUICKSTART.md) · [Getting started](#quick-start) · [Connect your AI](#connect-your-ai) · [Safety model](#safety-model) ·
[Real-account results](#tested-on-real-infrastructure)

## Why

Every platform team has two opportunities hiding in plain sight:

1. **Cost savings waiting to be captured.** Idle instances, unattached volumes, databases with zero
   connections, unused IPs, old snapshots. Give each one an owner and a one-line action, and the money comes back.
2. **Knowing first.** Error rates creep up after a deploy; a disk fills over a week. Spot it early and answer
   *"what changed?"* in seconds instead of 40 minutes across consoles.

AI assistants can reason about this, but they can't *see* your infrastructure. infralens gives them safe,
structured, read-only eyes, with one standard that works on every cloud and with every model.

## What it discovers

| | AWS | Azure (beta) | Kubernetes |
|---|---|---|---|
| 💰 **Cost savings** | Idle EC2 and RDS, unattached EBS, unused Elastic IPs, old snapshots, long-stopped instances, plus the top cost drivers (idle NAT gateways and load balancers, gp2 volumes cheaper as gp3, log groups with no retention, S3 buckets without lifecycle rules or with leftover multipart uploads) | Unattached disks, stopped-but-billing VMs, unused public IPs | Unmounted volume claims, Released volumes, LoadBalancers with no ready backends |
| 🛡️ **Reliability alerts** | Firing alarms, log error spikes vs. baseline | Fired alerts | CrashLoopBackOff, OOMKilled, pods stuck Pending, NotReady nodes |
| 🔎 **"What changed?"** | CloudTrail write events | Activity Log | Deployment rollouts |
| 🏷️ **Ownership gaps** | Missing `owner` / `team` / `env` tags | | Missing labels on workloads |

Every discovery has an estimated **$/month**, an **owner** (from tags), **evidence** and a **ready-to-run
action**. Each one is tracked over time (new → open → acknowledged/suppressed → resolved), so the report
shows only what changed, and resolved cost savings are counted as **savings captured**.

## Tested on real infrastructure

**AWS (real account, us-east-2).** Planted 5 resources with [`demo/sandbox-tofu`](demo/sandbox-tofu), then
scanned:

| Planted | Discovered |
|---|---|
| CloudWatch alarm in ALARM | ✅ reliability alert, traced to the `PutMetricAlarm` that created it |
| 60 errors in a log group | ✅ reliability alert with the actual log lines |
| Unused Elastic IP | ✅ $3.65/mo, with the release command |
| Unattached 20 GiB volume | ✅ $1.60/mo, owner read from tags |
| Untagged volume | ✅ ownership gap |

After `tofu destroy`, the next scan reported **5 resolved** and **$5.25/mo of cost savings captured**. The run
also found two bugs that simulated data couldn't: CloudShell heartbeats being reported as "likely causes", and
misleading timing labels. Both are fixed, with regression tests built from the real events.

**Kubernetes (real cluster in every CI run).** CI creates a [kind](https://kind.sigs.k8s.io) cluster, deploys
the deliberately broken [`demo/k8s`](demo/k8s) namespace and scans it **using only the read-only RBAC role**:
7 of 7 discoveries, no false positives, and the crash loop traced to the rollout that caused it.

## See it run

An AI client calling the MCP server (simulated AWS account, `docker compose up`):

![MCP scan output: cost savings opportunities and reliability alerts](docs/images/mcp-scan.png)

The daily discoveries report. Note the **likely cause** pinned to the deploy that changed `DB_POOL_MAX`, and
the password masked in the log line:

![Daily discoveries report](docs/images/daily-discoveries.png)

## Quick start

No cloud account needed, one command:

```bash
pip install "infralens-mcp[aws,k8s]"
infralens scan                  # built-in demo environment: 10 discoveries, $533/mo of cost savings
```

As a container (multi-arch, non-root, with SBOM):

```bash
docker run -p 127.0.0.1:8080:8080 -e INFRALENS_API_TOKEN=change-me ghcr.io/balakrishnagatla/infralens:latest
```

From source: `git clone https://github.com/balakrishnagatla/infralens && cd infralens && pip install -e ".[aws]"`.

**Full local demo against a simulated AWS account** (Docker only):

```bash
docker compose up --build -d    # simulated AWS → seeded discoveries → MCP server on localhost:8080
python demo/mcp_client_demo.py http://localhost:8080/mcp change-me-local-demo   # talk to it like an AI would
docker compose run --rm infralens scan
docker compose down             # when done
```

**Your own infrastructure** (read-only):

```bash
INFRALENS_PROVIDERS=aws INFRALENS_REGIONS=us-east-1 infralens scan     # uses your AWS credentials/profile
infralens -p kubernetes scan                                           # uses your current kubeconfig context
```

Trying it in **AWS CloudShell**? CloudShell's built-in Python is older than 3.10 and the home folder holds only
1 GB, so install into `/tmp` (cleared when the session ends):

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh && export PATH="$HOME/.local/bin:$PATH"
export UV_CACHE_DIR=/tmp/uv UV_PYTHON_INSTALL_DIR=/tmp/uv-python
uv venv --python 3.12 /tmp/il && source /tmp/il/bin/activate && uv pip install "infralens-mcp[aws]"
INFRALENS_PROVIDERS=aws INFRALENS_REGIONS=$AWS_REGION infralens scan
```

**Try it before installing:** infralens is listed on [Glama](https://glama.ai/mcp/servers/balakrishnagatla/infralens).
There you can browse its tools, see its quality score, and test it online with the
[MCP Inspector](https://glama.ai/mcp/inspector).

## Connect your AI

**Claude Desktop** (`claude_desktop_config.json`):

```json
{ "mcpServers": { "infralens": { "command": "infralens", "args": ["serve"],
    "env": { "INFRALENS_PROVIDERS": "aws", "AWS_PROFILE": "readonly" } } } }
```

**Claude Code:**

```bash
claude mcp add infralens -- infralens serve                                  # local
claude mcp add --transport http infralens https://<your-host>/mcp \
  --header "Authorization: Bearer $INFRALENS_KEY"                            # hosted, a named key
```

**ChatGPT:** host it ([Deploy](#deploy)), then add the `/mcp` URL as a custom connector in Developer Mode.
**Local models:** Ollama isn't an MCP client itself, so put one in front of it, such as
[`ollmcp`](https://github.com/jonigl/mcp-client-for-ollama), Goose or Open WebUI, with a tool-capable model.

Then ask:

- *"Where can we save money? Group it by team."*
- *"Why is payment-api failing? What changed right before it started?"*
- *"Search the payment-api logs for 'pool exhausted' in the last 30 minutes."*
- *"Suppress the snapshot finding; it's our legal-hold backup."*
- *"How much have we saved since we started using infralens?"*

| MCP tool | Purpose |
|---|---|
| `scan` | Full discovery scan: reliability alerts, cost savings and ownership gaps, plus what is new or resolved |
| `find_cost_savings` | Idle and unused resources you can reclaim, sorted by monthly savings, with totals by team |
| `find_incidents` | Firing alarms, log error spikes and capacity risks, each with the changes just before it |
| `what_changed` | Deploy and write events from the audit trails in the last 1-720 hours |
| `search_logs` | Log search with secrets masked, over the last 1-1440 minutes |
| `list_findings` | Tracked findings with status (new, open, acknowledged, suppressed, resolved) |
| `acknowledge_finding` · `suppress_finding` | Triage. Changes infralens' own state, **never the cloud** |
| `savings_report` | Cost savings captured and still available |
| `cloud_costs` | Billed cost per service (or per account with `group_by="account"`) from AWS Cost Explorer, with source, as-of time and a stale flag; empty with a clear message unless [Cost Explorer is on](#real-costs-cost-explorer) |
| `list_providers` | Installed and enabled providers |
| `exit_report` | Lock-in score and one-time egress estimate |
| `propose_fix` · `list_fixes` | Ask a person to approve a fix, and follow its status ([approved fixes](#approved-fixes-off-by-default)) |
| `service_context` · `list_services` · `who_owns` | Owner, resources, findings, savings and runbooks for a service, each with source and as-of time ([details](#ops-context-for-agents)) |

Every tool has a title and read-only / state-changing annotations, and every parameter has a description and
limits, so an agent can call them correctly without guessing.

### Output schemas

Every tool also advertises an `outputSchema` and returns `structuredContent` that validates against it, next to the
same JSON as text (so clients that only read text keep working). Each schema documents every field and carries a short
example; [docs/TOOLS.md](docs/TOOLS.md) lists all tools with their inputs, output fields and examples, and is generated
from the server (`python scripts/gen_tools_doc.py`). A refused or failed call returns only `{"error": "..."}`, so
read `error` first. The end-to-end tests validate every tool's real response against its schema.

Plus the prompts `morning_check` and `investigate(service)`.

## Scale

A CI test runs a full scan of a simulated AWS Organization (moto): 10 member accounts x 3 regions, about 3,800
resources (instances, gp2/gp3 volumes, Elastic IPs, snapshots, log groups, S3 buckets, NAT gateways and ALBs), and
fails if it breaks a budget. Measured on one developer machine, with the budget in brackets:

| | Measured | Budget |
|---|---|---|
| Scan time (4 accounts in parallel) | 22 s | 70 s |
| AWS API calls (all read-only) | 1,484 (about 44 per account and region) | 1,850 |
| Peak memory | 43 MB | 90 MB |

API calls grow with accounts x regions, not with resources: the same org with 60% fewer resources makes the same
number of calls, because CloudWatch metrics and volume lookups are batched. What stays per item is what AWS offers no
bulk call for: S3 bucket settings, load balancer target health, and error-spike searches (at most 25 log groups per
region). Simulated time is not real AWS latency; treat these as regression budgets, not a promise. Run it with
`pytest -m scale`.

## Watch mode

```bash
infralens daily --model anthropic/claude-sonnet-5-5 --github-repo you/ops-reports   # or openai/..., ollama/...
```

Scans, asks **any** LLM (via LiteLLM) for a short triage summary, and publishes the report to a file, a GitHub
Issue or Slack. The report still ships if the LLM is unavailable. Schedule it with Lambda + EventBridge
(included in the OpenTofu module), [GitHub Actions](.github/workflows/daily-scan.yml) (OIDC, no stored keys)
or cron.

## Deploy

- **AWS:** [`deploy/aws`](deploy/aws) (OpenTofu) creates the MCP server on App Runner (HTTPS + bearer token from
  Secrets Manager), the daily Lambda + EventBridge Scheduler, an encrypted state bucket and a
  [least-privilege read-only IAM policy](https://github.com/balakrishnagatla/infralens-modules/tree/main/modules/aws-readonly-role) (shared module, with an explicit Deny on data reads).
- **Kubernetes:** [`deploy/kubernetes/rbac.yaml`](deploy/kubernetes/rbac.yaml) is a read-only ClusterRole
  (`get`/`list` only).
- **Container:** non-root, multi-arch image `ghcr.io/balakrishnagatla/infralens` (with SBOM and provenance), published on every release.

## Agent Guard: review infrastructure PRs

AI agents now open infrastructure pull requests. `infralens guard` reviews the OpenTofu/Terraform plan before it
merges, with stricter rules when an agent wrote the change. Offline, no API keys.

```yaml
# .github/workflows/agent-guard.yml
on: pull_request
permissions: { contents: read, pull-requests: write }
jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with: { fetch-depth: 0 }
      - uses: balakrishnagatla/infralens-agent-guard@v1.0.0
        with: { working-directory: infra }
```

| Rule | Level | What it catches |
| --- | --- | --- |
| `iam-wildcard`, `iam-admin` | block | `"Action": "*"` or AdministratorAccess |
| `s3-public` | block | Public access block turned off, public ACLs, `Principal: *` policies |
| `open-ingress` | block | SSH, RDP, database ports or all ports open to `0.0.0.0/0` |
| `destroy-stateful`, `destroy-prod` | block | Destroying or replacing databases, buckets, volumes, or prod-tagged resources |
| `iam-service-wildcard`, `destroy`, `module-source`, `provider-lock`, `cost-increase` | warn, **block for agents** | `s3:*` on `*`, other deletes, changed module or provider sources, cost above the limit |
| `missing-owner` | warn | New resources without an `owner` or `team` tag |

A change counts as agent-written when an AI tool opened it, a commit is co-authored by one, the description says
so, or it carries the `ai-generated` label. A maintainer can accept blocking findings with the
`agent-guard-approved` label. Locally: `tofu show -json plan.out > plan.json && infralens guard --plan plan.json`.
Full docs: [infralens-agent-guard](https://github.com/balakrishnagatla/infralens-agent-guard).

## Top AWS cost drivers

Six checks for the line items that usually dominate an AWS bill. All read-only, all part of `find_cost_savings`
and `scan` (so multi-account scans and per-agent account rules apply), each with an estimated monthly cost at
list price and the numbers behind it in `evidence`.

| Check | What it finds | Estimate |
| --- | --- | --- |
| `idle_nat_gateway` | Available NAT gateway that moved under 1 MB (`BytesOutToDestination` + `BytesInFromSource`) over the lookback (default 7 days) | Hourly charge x 730 |
| `idle_load_balancer` | ALB with about 0 `RequestCount`, NLB with about 0 `NewFlowCount`, or any ALB/NLB whose target groups have no healthy target | Hourly charge x 730 |
| `gp2_to_gp3` | In-use gp2 volume (**approved fix available**; unattached ones are counted once, by `unattached_volume`) | Size x ($0.10 - $0.08), less gp3 IOPS needed above the 3,000 included |
| `log_group_no_retention` | CloudWatch log group that keeps logs forever, biggest `storedBytes` first | Stored GiB x $0.03 |
| `s3_no_lifecycle` | Bucket with no lifecycle configuration | Its S3 Standard storage cost (from `BucketSizeBytes`) |
| `s3_incomplete_multipart` | Incomplete multipart uploads older than 7 days | Their part bytes x $0.023 |

- **S3 is scanned once per account**, not per region; each bucket is checked in its own region. A bucket that cannot
  be read is skipped and named in the scan's errors.
- **A new NAT gateway or load balancer with no metrics yet** is not called idle until it is older than the lookback.
- **An error in one check** (AccessDenied, throttling) is reported in the scan's errors as `<check> (<region>): <reason>`
  and the other checks still run; stored findings of a partly scanned account are not marked resolved.
- **gp2 to gp3** is the one with an [approved fix](#approved-fixes-off-by-default). gp3 includes 3,000 IOPS; a gp2
  volume over 1,000 GiB earns more, so the fix (and the estimate) keeps its IOPS. Throughput above gp3's 125 MB/s
  is not provisioned: check big, busy volumes before approving.
- **IAM:** the [aws-readonly-role](https://github.com/balakrishnagatla/infralens-modules/tree/main/modules/aws-readonly-role)
  module now includes `ec2:DescribeNatGateways`, `elasticloadbalancing:Describe*` (load balancers, target groups,
  target health, tags), `s3:GetLifecycleConfiguration`, `s3:ListBucketMultipartUploads`,
  `s3:ListMultipartUploadParts`, `s3:GetBucketTagging` and the S3 bucket list and location reads. Apply the new
  module version before upgrading, or the new checks report AccessDenied (the rest of the scan is unaffected).
- Moving a gp2 volume to gp3 needs `ec2:ModifyVolume` in the `aws-remediation-role` module (`allow_modify_volume`,
  on by default).

## Real costs (Cost Explorer)

By default every dollar figure is a list-price estimate. Turn on Cost Explorer to see what AWS actually billed.

- **Opt-in, off by default.** Set `INFRALENS_COST_EXPLORER=1` (or `costs: {cost_explorer: true}` in the policy).
  With it off, infralens makes zero Cost Explorer calls.
- **It costs money.** AWS charges about **$0.01 per Cost Explorer API request**. infralens caches results in its
  SQLite store and fetches at most once per 24 hours per account. MCP tools (`cloud_costs`, `scan`, ...) never
  force a refresh; only a person running `infralens costs --refresh` does. A failed fetch is cached for the same
  24 hours, so a missing permission cannot cause repeated charges.
- **What it reads:** `UnblendedCost` for the last 30 days, daily, grouped by service (one paginated call, region
  us-east-1), shown by `infralens costs [--days N] [--refresh] [--json]` and the `cloud_costs` tool.
- **Findings:** each finding keeps `est_monthly_cost_usd` (list price) and gets `cost_basis` (`list-price
  estimate`, or `billed`) and `billed_monthly_usd` when a billed figure exists. `find_cost_savings` and
  `savings_report` say which basis each number uses.
- **Resource-level note:** billed cost per resource (last 14 days, scaled to 30) only works if you enabled
  resource-level data in Cost Explorer (Billing > Cost Explorer > Preferences; it covers 14 days and has its own
  charge). If it is not enabled, infralens records a note and keeps service-level costs and list-price
  estimates for resources. It never fails a scan.
- **IAM:** the [aws-readonly-role](https://github.com/balakrishnagatla/infralens-modules/tree/main/modules/aws-readonly-role)
  module grants only `ce:GetCostAndUsage`, `ce:GetCostAndUsageWithResources` and `ce:GetDimensionValues` when you
  set `allow_cost_explorer = true`.
- **Try it without AWS:** `INFRALENS_PROVIDERS=mock infralens costs` shows clearly labelled mock data.

## Multiple AWS accounts

One scan can cover every account in an AWS Organization. infralens assumes a read-only role in each account,
scans them in parallel, and tags every finding with the account id and name.

| Setting | Default | Meaning |
|---|---|---|
| `INFRALENS_AWS_ACCOUNTS` | unset | unset = the current credentials only (unchanged behaviour). `organization` = every ACTIVE account from `organizations:ListAccounts`. Or a comma list of 12-digit account ids |
| `INFRALENS_AWS_ROLE_NAME` | `infralens-readonly` | Role to assume in each account (a path is fine: `security/infralens-scanner`) |
| `INFRALENS_AWS_EXTERNAL_ID` | none | `ExternalId` for `sts:AssumeRole` (recommended; the module's `external_id`) |
| `INFRALENS_AWS_MAX_PARALLEL` | `4` | Accounts scanned at the same time |
| `INFRALENS_AWS_INCLUDE_CURRENT` | `true` | Also scan the calling account with the current credentials, without assuming a role |

The same keys work in the policy file under `provider_options.aws` (`accounts`, `role_name`, `external_id`,
`max_parallel`, `include_current`); the environment wins.

```bash
INFRALENS_PROVIDERS=aws INFRALENS_REGIONS=us-east-1,eu-west-1 \
INFRALENS_AWS_ACCOUNTS=organization INFRALENS_AWS_EXTERNAL_ID=... infralens scan
```

- **Run it from the management account** (or a delegated administrator for AWS Organizations). That identity needs
  `organizations:ListAccounts` (the `aws-readonly-role` module: `allow_organization_read = true`) and permission to
  assume the role in the member accounts (`sts:AssumeRole` on `arn:aws:iam::*:role/infralens-readonly`).
  Everything else runs as the member role.
- **Deploy the role to every account** with the
  [`organization` example](https://github.com/balakrishnagatla/infralens-modules/tree/main/modules/aws-readonly-role/examples/organization)
  in `infralens-modules` (OpenTofu provider aliases assuming `OrganizationAccountAccessRole`, trusting your scanning
  principal). For many accounts, use the same module from a CloudFormation StackSet or your account-vending pipeline.
- **Findings** carry `account` (id) and `account_name` (from Organizations, else the id). Finding ids already include the
  account, so the same resource id in two accounts never collides, and single-account ids do not change.
- **A failed account never fails the scan.** An account whose role cannot be assumed (AccessDenied, role missing) is
  listed in the scan's `errors` as `<account id> (<name>): <reason>`, and the rest of the scan completes. Findings
  already stored for that account are kept (not marked resolved) until it can be read again.
- **Parallelism and throttling.** At most `INFRALENS_AWS_MAX_PARALLEL` accounts at once; every AWS client retries
  throttling with botocore's adaptive mode (up to 10 attempts). Assumed-role sessions are reused for about an hour
  (one `AssumeRole` per account per scan, not per check).
- **Per-agent account rules.** `accounts` and `deny_accounts` (see [agent policies](#agent-policies-and-sign-in)) hide findings,
  changes and billed costs from other accounts and recompute the totals. A hidden finding can't be acknowledged or fixed.
- **Costs.** With [Cost Explorer](#real-costs-cost-explorer) on, infralens fetches **once** from the calling account,
  grouped by service and linked account, cached 24 hours like single-account (about $0.01 per API request, one
  paginated fetch however many accounts). `cloud_costs` accepts `group_by="account"`, and `infralens costs
  --group-by account` prints the same. Resource-level billed cost is not fetched in multi-account mode.
- **Fixes stay single-account.** An approved fix only runs in the account the remediation role belongs to; a finding
  from another account is refused with the account named. Use the recommended command in that account.
- **Read-only proof.** The CI gate now accepts `sts:AssumeRole`, `sts:GetCallerIdentity` and
  `organizations:List*/Describe*` as non-mutating and still fails on any other write. `infralens prove-readonly`
  checks the CloudTrail of the account its credentials belong to, so for a member account run it with that account's
  credentials; the default principals now include `role/infralens-readonly`. `AssumeRole` events in the management
  account are STS housekeeping and are skipped.
- **Limits.** A real Organization is not in CI (moto simulates 10 accounts); it is checked on the maintainer's own
  account for v1.0. Scanning many accounts multiplies CloudWatch and CloudTrail read calls: keep `regions` short.

## Cloud exit report

"How hard would it be to leave this cloud?" `infralens exit-report` (or the `exit_report` MCP tool) answers from
the live account, not a questionnaire:

```text
Lock-in score: 41/100 (medium) across 16 resources: 9 portable, 1 moderate, 6 provider-specific.
Data to move: 9,385 GB · one-time egress at list price: $835.65
```

- Every service is placed as **portable** (VMs, disks, Kubernetes, PostgreSQL/MySQL, Redis, S3-compatible
  storage), **moderate** (Aurora, ECS, Kinesis) or **provider-specific** (DynamoDB, Lambda, SQS, SNS, Step
  Functions, API Gateway, Cognito), with what each would become elsewhere.
- Data volume from disks, databases, DynamoDB and S3, and a one-time internet egress estimate at list price
  (after the free 100 GB). AWS waives this fee for customers moving off AWS, on request through AWS Support.
- List-only permissions: included in the `aws-readonly-role` module from v0.2.0. Lambda is counted without
  reading function configurations, which hold environment variables.

## Approved fixes (off by default)

infralens is read-only unless you opt in. With approved fixes on, an AI agent can **propose** a fix for a savings
finding; nothing changes until **a person approves it**.

| Finding | Fix |
| --- | --- |
| Unassociated Elastic IP | Release it |
| Unattached EBS volume | Snapshot it, then delete it |
| Idle EC2 instance | Stop it (it can be started again) |
| gp2 EBS volume | Change it to gp3 (online, no detach, no downtime; keeps the IOPS it had) |

1. Create the separate write role with the
   [`aws-remediation-role`](https://github.com/balakrishnagatla/infralens-modules/tree/main/modules/aws-remediation-role)
   module: four EC2 actions only, and never on resources tagged `infralens-protect = true`.
2. Where infralens runs: `INFRALENS_FIXES=1`, `INFRALENS_FIX_ROLE_ARN=<role>` (and `INFRALENS_FIX_EXTERNAL_ID`).
3. The agent calls `propose_fix`. A person approves with `infralens fixes approve <id>`, or in Slack:
   set `SLACK_WEBHOOK_URL`, point a Slack app's Interactivity URL at `https://<host>/slack/actions`, and set
   `SLACK_SIGNING_SECRET` and `INFRALENS_FIX_APPROVERS` (Slack user IDs).

There is no MCP tool to approve, so an agent can't approve its own proposal. Proposals expire after 24 hours.
Right before acting, infralens re-checks the resource is still unused and not protected. Every proposal, decision
and result is in the audit log.

## Agent policies and sign-in

Decide what each agent may do, in `infralens.yaml`. The first rule whose `match` fits the caller applies:

```yaml
agents:
  - match: "intern-*"             # a named key, an OAuth client (oauth:...), or "local" for stdio
    envs: [dev, staging]          # only sees findings in these environments
    max_scope: read
  - match: "oauth:ci-*"
    allow_tools: [scan, find_cost_savings, savings_report]
  - match: "*"
    deny_envs: [prod]             # never sees or acts on production
    deny_tools: [propose_fix]
  - match: "oauth:team-data"
    accounts: ["111122223333"]    # only this AWS account (ids are compared as text; quote them in YAML)
    deny_accounts: ["999988887777"]  # never this one (see "Multiple AWS accounts")
```

Rules can allow or deny tools, cap the scope, limit clouds, and hide findings by environment or account. Hidden findings
can't be acknowledged, suppressed or fixed by that agent either. Every refusal is in the audit log with the rule
that caused it.

**Sign in with your identity provider (OAuth 2.1 / OIDC).** Instead of static keys, the HTTP server can accept
access tokens from Okta, Entra ID, Auth0, Keycloak or any OIDC provider, as the MCP authorization spec describes:

```bash
pip install "infralens-mcp[aws,oauth]"
export INFRALENS_OAUTH_ISSUER=https://login.example.com
export INFRALENS_OAUTH_AUDIENCE=https://infralens.example.com/mcp
```

Tokens need the `infralens:read` scope (`infralens:state` to change state). The OAuth client becomes the agent
(`oauth:<client>`) and the signed-in person becomes `on_behalf_of`, both taken from the signed token. MCP clients
find the provider through `/.well-known/oauth-protected-resource`. Named keys keep working alongside.

## Ops context for agents

One MCP call, `service_context`, gives an agent everything about a service: who owns it, its resources, open
findings, cost savings captured and still available, reliability alerts from the last 30 days, and the runbooks
that apply. **Every item carries its source** (a file path, or `infralens store`) **and an as-of time.** An agent
can cite where a fact came from, and see when the owner record or runbook was last touched, so a 2-year-old
catalog entry is flagged `stale` instead of being trusted blindly. Provenance first, then freshness.

Inputs are local and read-only, with no new dependencies. Point the policy at a service catalog in
[Backstage](https://backstage.io) format (`catalog-info.yaml`, so an existing catalog works as is) and a folder of
markdown runbooks:

```yaml
context:
  catalog_paths: [catalog]        # every *.yaml / *.yml below, multi-document files fine
  runbook_paths: [runbooks]       # every *.md below
  stale_after_days: 180           # sources older than this are marked stale
```

Relative paths are resolved against the policy file's folder (the current directory if there is no policy file).
Files are read with limits: symlinks and files that resolve outside the folder are skipped, at most 1000 files per
folder and 256 KB per file; unreadable or invalid files are listed in the result's `notes`, never an error.

- Backstage `Component`, `System` and `Resource` entities become services (`spec.owner`, `spec.system`,
  `spec.lifecycle`). A service maps to cloud resources by the `infralens.io/selector` annotation, for example
  `"team=payments,env=prod"` (comma = AND, exact tag match); without it the selector is `service=<name>`.
- A runbook matches a service by `services: [..]` in its YAML front matter, a file name equal to the service name,
  or the service's `infralens.io/runbooks` annotation. `checks: [alarm_firing, ...]` in the front matter attaches
  it to findings with that check. Excerpts have secrets masked.
- Owner comes from the catalog, else the most common `owner` tag on the service's resources, else it says there is
  none.

| Tool | What it returns |
|---|---|
| `service_context` | Owner, resources, open findings, savings captured and available, alerts in 30 days, runbooks, with sources |
| `list_services` | Catalog services plus any `service` tag seen, with owner and open findings |
| `who_owns` | Owner and team of one resource, and the catalog services it belongs to |

The per-agent rules above apply: an agent with `deny_envs: [prod]` gets no prod findings, resources or totals
from these tools. The `investigate` prompt now starts with `service_context`.

```bash
INFRALENS_PROVIDERS=mock INFRALENS_POLICY=demo/infralens.context.yaml infralens context payment-api
infralens services                   # every service with owner and open findings
infralens owner payment-api-5xx-rate # who owns one resource, and where that answer came from
infralens context payment-api --json
```

## Automation levels

The CNCF TAG Operational Resilience initiative is drafting a framework of "levels of service reliability
automation" ([cncf/toc#1984](https://github.com/cncf/toc/issues/1984); it is a draft and may change):
0 manual, 1 rule-book automation, 2 reactive assistants, 3 proactive guidance, 4 human-in-the-loop autonomy,
5 full autonomy. Where infralens sits:

| Level | infralens |
|---|---|
| 2-3 reactive assistants and proactive guidance | `scan`, `find_cost_savings`, `find_incidents`, `what_changed`, `search_logs`: read-only discovery and diagnosis |
| 3 proactive guidance | `service_context`, `list_services`, `who_owns`: owners, runbooks and history so an agent can act on the right thing |
| 4 human-in-the-loop autonomy | `propose_fix` plus a person's approval, executed by a separate narrow role (off by default) |
| 5 full autonomy | Deliberately not offered: infralens never changes infrastructure without a person's approval |

## Audit log and keys

Give each agent or team its own key, so the audit log can tell them apart:

```bash
infralens keys create claude-desktop             # read-only tools (default scope)
infralens keys create sre-team --scope state     # can also acknowledge/suppress findings
infralens keys list
infralens keys revoke claude-desktop
```

The key is shown once; only its SHA-256 hash is stored (`~/.infralens/keys.json`, or the same JSON in
`INFRALENS_KEYS` for containers). Clients send it as `Authorization: Bearer <key>`, and may add
`X-Infralens-On-Behalf-Of: <person>` to name the human they act for. The shared `INFRALENS_API_TOKEN` still
works as a key named `default`. A read-scope key that calls a state-changing tool is refused, and the refusal is
logged.

```bash
infralens audit                          # who called what, newest last
infralens audit --actor claude-desktop --since 24h
infralens audit --denied                 # calls refused for lack of scope
infralens audit verify                   # OK: 1,204 records, chain intact. Last hash: 74d9…
infralens audit export > audit.jsonl     # JSON lines for your SIEM
```

Each record carries the previous record's hash. Editing, deleting or reordering a line breaks the chain at that
line. To also catch the newest lines being cut off, keep the last hash from `verify` somewhere else (a ticket, a
daily report) or ship the log to append-only storage.

## Safety model

- **Read-only, and proven.** Providers only call describe/list/get APIs, and the shipped IAM policy and RBAC role
  enforce it. CI proves the Kubernetes role can't delete anything, and records every AWS API call a full scan makes:
  any write call fails the build. On a live account, `infralens prove-readonly` checks CloudTrail for write events
  by infralens's own roles and exits 1 if it finds any (see [Read-only proof](#read-only-proof)).
- **Suggest by default; act only with approval.** Actions are commands for a human to run. With approved fixes
  turned on, an agent can only propose; a person approves, and a separate narrow role carries it out.
- **Secrets never reach the AI.** Passwords, tokens, keys, JWTs and connection strings are masked in evidence,
  log results and LLM prompts.
- **Everything is audited, and you know which agent did it.** Every tool call is written to
  `~/.infralens/audit.jsonl` with the key name, the MCP client and its version, and an optional on-behalf-of
  person. Records are hash-chained, so `infralens audit verify` catches any edit or deleted line.
  See [Audit log and keys](#audit-log-and-keys).
- **Locked-down HTTP.** Refuses to start without a key, compares keys in constant time, stores only their
  hashes, and binds to `127.0.0.1` unless told otherwise.
- **Supply chain.** CodeQL, Bandit, pip-audit and Trivy on every PR; third-party Actions pinned to commit SHAs;
  Dependabot; protected `main`. See [SECURITY.md](SECURITY.md).

### Read-only proof

A tool described as read-only is only as read-only as the identity it runs as. So infralens checks what it
actually did:

```bash
infralens prove-readonly            # last 24h, roles infralens-server-* and infralens-agent-*
infralens prove-readonly --hours 168 --principal role/my-infralens-role --json
```

It asks CloudTrail for write (`ReadOnly=false`) events made by those roles. Exit code `0` = no writes,
`1` = writes found (each one is listed), `2` = CloudTrail could not be read in some region. `role/<name>`
also matches a role with a path (`role/managed/<name>`). Sign-in, STS and CloudShell session events are not
infrastructure changes, so they are skipped and counted (`--include-housekeeping` keeps them). Run it on a schedule
or in CI next to the daily scan. Writes by the separate remediation role used for [approved fixes](#approved-fixes-off-by-default)
are a different principal and are not counted. Limits: CloudTrail management events only (not S3 object or
other data events), 90 days back, and events can take about 15 minutes to appear. The caller needs
`cloudtrail:LookupEvents`.

## Proof file for your security reviewer

One command produces what a reviewer asks for, from a real scan of your account(s):

```bash
infralens prove                       # writes ./infralens-proof-<UTC timestamp>/
infralens prove --out ./proof --hours 168 --no-cloudtrail --json
infralens prove --verify ./proof      # re-check a proof folder later (or on the reviewer's machine)
```

The folder holds `proof.json`, `proof.html` (one self-contained page, no external assets) and `MANIFEST.sha256`
(`sha256sum -c MANIFEST.sha256` works). Inside:

- every AWS API call the scan made (account, service, operation, region, count), each classified as a read or not.
  The scan runs with your current policy and multi-account settings, and calls through assumed-role sessions are
  recorded too. One non-read call fails the proof
- the CloudTrail check from `prove-readonly` (write events by the read-only roles, per account); if CloudTrail
  cannot be read this is recorded and the proof still completes
- the audit log's hash-chain verification (an edited or removed record fails the proof) and the last record's hash
- the per-agent policies in force, who infralens runs as (caller ARN per account, read-only role, remediation role,
  whether fixes are enabled) and the infralens and Python versions
- no secrets: no keys, tokens or webhook URLs, and the external ID shows only as `set` or `unset`

Exit code `0` = PASS, `1` = FAIL, `2` = usage error. `--verify` exits `1` if a file was changed or is missing, or if
the verdict does not follow from the data. Limits: the manifest is not signed (signing is planned after v1.0), so
someone who can rewrite all three files can forge a consistent proof; keep the manifest's hash somewhere else if that
matters. A hash chain cannot show records cut off the end of the audit log, so compare the recorded last hash with
a later one. Only AWS calls are recorded.

## Configuration

Teams tune behaviour in `infralens.yaml` ([example](infralens.example.yaml)) without code changes: idle
thresholds, error-spike sensitivity, the "what changed?" window, required tags, tag-based ignore rules
(`env: sandbox` is ignored by default), namespaces, and price overrides.

## Contributing

Adding a cloud means implementing four read-only methods that return standard discoveries:

```python
class GCPProvider(Provider):
    name = "gcp"
    def find_cost_savings(self): ...      # -> list[Finding]
    def find_incidents(self): ...         # -> list[Finding]
    def recent_changes(self, since): ...  # -> list[Change]
    def list_resources(self): ...         # optional, for ownership gaps
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and the wiki's
[Adding a provider](https://github.com/balakrishnagatla/infralens/wiki/Adding-a-Provider) page. A GCP provider
is a great first PR.

```bash
pip install -e ".[aws,k8s,dev]" && pytest -q && ruff check src tests demo
```

`pytest -m scale` runs the scale test (a few minutes; CI runs it as a separate job). After changing a tool's return
model in `src/infralens/schemas.py`, run `python scripts/gen_tools_doc.py` to refresh `docs/TOOLS.md`.

## Roadmap

- [x] AWS, Azure (beta) and Kubernetes providers
- [x] MCP over stdio and Streamable HTTP; watch mode; OpenTofu deploy
- [x] Tested on a real AWS account and a real Kubernetes cluster
- [x] Agent-aware, tamper-evident audit log with named keys (v0.3)
- [x] Agent Guard: plan review for AI-written infrastructure PRs (v0.4)
- [x] Approved fixes: agent proposes, a person approves in Slack or the CLI (v0.5)
- [x] Cloud exit report: lock-in score and egress cost (v0.6)
- [x] Per-agent policies and OAuth / OIDC sign-in (v0.7)
- [x] Read-only proof: CI gate on every AWS call, CloudTrail check on a live account
- [x] Ops context: owners, runbooks and history for a service, each with source and as-of time (v0.8)
- [x] Tool definitions for agents: documented parameters, titles and end-to-end MCP tests (v0.9.0)
- [x] Listed on Glama (A coherence) and mcpservers.org, with glama.json
- [ ] Real-user feedback round (first 3-5 teams)
- [ ] OpenCost MCP guardrails proposal (read-only scopes and an audit log)
- [ ] Automation-level metadata per tool
- [x] Real AWS costs: opt-in Cost Explorer, cached 24 hours, billed vs estimated on every finding (v0.10, real-account test pending)
- [x] Multi-account AWS: assume a read-only role per account via Organizations (v0.11, real-Organization test pending)
- [x] Top AWS cost drivers: idle NAT gateways and load balancers, gp2 to gp3 (with approved fix), log retention, S3 lifecycle and multipart (v0.12)
- [x] Proof file for security reviewers: `infralens prove` and `prove --verify` (v0.13)
- [x] Output schemas for every MCP tool, and a scale test in CI (v0.14)
- [x] 15-minute [quickstart](docs/QUICKSTART.md)
- [ ] **v1.0 AWS complete**: tried end to end on the maintainer's own AWS account (single account and Organization), then release ([plan](docs/ROADMAP-v1.md))
- [ ] Azure Cost Management alongside list-price estimates
- [ ] GCP provider · Kubernetes idle workloads from metrics-server

Costs are on-demand list-price estimates for ranking opportunities, not invoices. MIT licensed.
