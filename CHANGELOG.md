# Changelog

## [Unreleased]

## [1.0.0] - UNRELEASED

**AWS complete.** One AWS account or a whole Organization, in about 15 minutes ([quickstart](docs/QUICKSTART.md)): real billed
costs next to list-price estimates (opt-in Cost Explorer), multi-account scans through AWS Organizations, the top AWS cost
drivers (idle NAT gateways and load balancers, gp2 to gp3, log retention, S3 lifecycle), a proof file a security reviewer can
verify, typed output schemas for every MCP tool, and a scale test with budgets in CI. This release rolls up the previously
unpublished v0.10 to v0.14. Nothing was renamed or removed; see the upgrade notes in
[docs/RELEASE-NOTES-1.0.md](docs/RELEASE-NOTES-1.0.md).

### Added

- **Real costs from AWS Cost Explorer (opt-in).** New `cloud_costs` MCP tool and `infralens costs [--days N]
  [--refresh] [--json]` show billed cost per service for the last 30 days, with source, as-of time and a stale
  flag. Off unless `INFRALENS_COST_EXPLORER=1` or policy `costs.cost_explorer: true`. Results are cached in the
  store and fetched at most once per 24 hours per account (each Cost Explorer API request costs about $0.01);
  MCP tools never force a refresh
  - Findings gain `cost_basis` ("list-price estimate" or "billed") and `billed_monthly_usd` when resource-level
    billed data exists; existing fields are unchanged. `find_cost_savings` and `savings_report` show which basis
    each number uses
  - Resource-level data not enabled in the account is a note, not an error: service-level costs are used
  - The mock provider ships labelled mock billed costs; the read-only proof gate records and accepts `ce:Get*`
  - IAM: `allow_cost_explorer` in the aws-readonly-role module

- **Multiple AWS accounts (AWS Organizations).** `INFRALENS_AWS_ACCOUNTS=organization` (or a comma list of
  12-digit ids) scans every account by assuming a read-only role in each one (`INFRALENS_AWS_ROLE_NAME`, default
  `infralens-readonly`; optional `INFRALENS_AWS_EXTERNAL_ID`), `INFRALENS_AWS_MAX_PARALLEL` accounts at a time
  (default 4), and `INFRALENS_AWS_INCLUDE_CURRENT` (default true) for the calling account. Also under
  `provider_options.aws` in the policy file. Unset = unchanged single-account behaviour
  - Findings and changes carry `account_name` next to `account`. Finding ids already included the account, so
    existing ids are unchanged and the same resource id in two accounts never collides
  - A failed account (AccessDenied, missing role) is reported in the scan's errors as `<account>: <reason>` and
    the rest of the scan completes; its stored findings are not marked resolved
  - Every AWS client now retries throttling (botocore adaptive mode, 10 attempts)
  - Agent rules gain `accounts` and `deny_accounts`; hidden findings, changes, ownership gaps and billed costs
    are removed and the totals recomputed (`scan` ownership gaps are now filtered by agent rules too)
  - Cost Explorer in multi-account mode: one fetch grouped by service and linked account, same 24 hour cache and
    opt-in; `cloud_costs` accepts `group_by="account"` and `infralens costs --group-by account`
  - Read-only proof gate: `sts:AssumeRole`, `sts:GetCallerIdentity` and `organizations:List*/Describe*` are
    allowed as non-mutating; every other write still fails. `prove-readonly` also checks `role/infralens-readonly`
  - Approved fixes refuse a finding from an account other than the remediation role's own
  - The mock provider reports two accounts so demos and tests show the account fields
  - IAM and example: `allow_organization_read` and `examples/organization` in the aws-readonly-role module

- **Top AWS cost drivers (v0.12).** Six new cost savings checks in `find_cost_savings` and `scan`, with list-price
  estimates and evidence: `idle_nat_gateway` (about no bytes over the lookback), `idle_load_balancer` (ALB with about
  no requests, NLB with about no new flows, or no healthy targets in any target group), `gp2_to_gp3`,
  `log_group_no_retention` (biggest stored bytes first), `s3_no_lifecycle` and `s3_incomplete_multipart` (uploads older
  than 7 days)
  - S3 is scanned once per account (buckets are checked in their own region); an unreadable bucket is skipped and
    reported. Multi-account scans and agent account rules apply to the new checks like any other
  - A check that fails (AccessDenied, throttling) is recorded in the scan's errors and the other checks still run.
    In multi-account scans a failure inside an account is reported as `<account>: <check> (<region>): <reason>`, and
    that account's stored findings are not marked resolved for that run
  - **Approved fix: gp2 to gp3** through the existing propose, approve, execute flow and audit log: `ModifyVolume`
    (online, non-destructive). Re-checks the volume is still gp2, refuses `infralens-protect=true`, keeps the IOPS a
    large gp2 volume earned, and only runs in the account of the remediation role
  - Read-only proof gate: every new scan call is a Describe/Get/List; `ModifyVolume` appears only in the fix path
    (a test enforces it)
  - IAM: `aws-readonly-role` gains the NAT, load balancer, S3 lifecycle, multipart and bucket-list reads;
    `aws-remediation-role` gains `allow_modify_volume`

- **Proof file for your security reviewer (v0.13).** `infralens prove [--out DIR] [--hours N] [--no-scan]
  [--no-cloudtrail] [--json]` runs a full scan (current policy, multi-account included) with a recorder on every AWS
  session, assumed-role sessions too, and writes `proof.json`, a self-contained `proof.html` and a
  sha256sum-compatible `MANIFEST.sha256`. It lists every API call (account, service, operation, region, count), the
  CloudTrail check, the audit-log chain verification, the per-agent policies in force and who infralens runs as
  (secrets are never included; the external ID shows only as set or unset). Verdict `PASS` (exit 0) or `FAIL`
  (exit 1): any non-read call in the scan, a CloudTrail write by a read-only identity, or a broken audit chain fails
  it; CloudTrail being unavailable is recorded as a caveat, not a crash
  - `infralens prove --verify DIR` recomputes the hashes and re-derives the verdict from the data; any changed or
    missing file, or a verdict that does not follow from the data, exits 1
  - `prove-readonly` is unchanged

- **Output schemas for every tool and a scale test (v0.14).** All 17 MCP tools now return a typed model
  (`src/infralens/schemas.py`), so the server advertises an `outputSchema` for each and every call returns
  `structuredContent` next to the same JSON as text. Nothing was renamed or dropped: fields are the ones agents already
  got, all optional at the top level because a tool can answer `{"error": "..."}` instead, and unknown keys pass
  through. Each model has a docstring, field descriptions and an example; [docs/TOOLS.md](docs/TOOLS.md) is generated
  from them (`python scripts/gen_tools_doc.py`, and a test fails when it is stale)
  - e2e tests call every tool over stdio and validate each response against its advertised `outputSchema`
    (`jsonschema` joins the `dev` extras); the HTTP test checks the schemas and a few calls too
  - Scale test (`pytest -m scale`, its own CI job): a simulated Organization of 10 accounts x 3 regions and about
    3,800 resources, with budgets for scan time, AWS API calls and peak memory, and a check that API calls do not
    grow with the number of resources. The normal `pytest` run skips it

### Changed

- Every AWS client retries throttling (botocore adaptive mode, up to 10 attempts)
- Findings gain `cost_basis` ("list-price estimate" or "billed") and `billed_monthly_usd` when billed data exists; existing
  fields are unchanged. `find_cost_savings` and `savings_report` show which basis each number uses
- Findings and changes carry `account_name` next to `account`; finding ids are unchanged
- `scan` ownership gaps are now filtered by per-agent rules too (`accounts`, `deny_accounts`, `deny_envs`, ...)
- Read-only proof gate accepts `sts:AssumeRole`, `sts:GetCallerIdentity`, `organizations:List*/Describe*` and `ce:Get*` as
  non-mutating; every other write still fails. `prove-readonly` also checks `role/infralens-readonly`
- Scans make far fewer AWS API calls: CloudWatch metrics are batched (`GetMetricData`), stopped instances' disks are
  described in one call, and RDS instances are paged
- IAM (modules repo): the new `aws-readonly-role` release adds NAT, load balancer, S3 lifecycle and multipart reads and
  `cloudwatch:GetMetricData`, plus the optional `allow_cost_explorer` and `allow_organization_read`;
  `aws-remediation-role` adds `allow_modify_volume`. Apply them before upgrading (see the release notes)

### Fixed

- Found by the scale test: CloudWatch was read with one `GetMetricStatistics` call per instance, database, NAT gateway and
  load balancer, so API calls grew with the number of resources. Now batched into `GetMetricData` calls (500 queries each).
  A read-only role without `cloudwatch:GetMetricData` still works: on AccessDenied infralens falls back to the old
  per-resource calls; add the action to the role to get the batching
- Found by the scale test: every member account's session kept its own copy of the AWS service models, so memory grew by
  about 30 MB per account (10 accounts: 303 MB at peak). Member sessions now share one loader (43 MB)

## 0.9.0 (2026-12-08)

- **Tools agents can use correctly.** Every tool parameter now has a description and limits (`hours` 1-720,
  `minutes` 1-1440, `min_monthly_usd` >= 0, non-empty ids and reasons), choice sets for `list_findings` and
  `list_fixes` status and `list_findings` category, and examples. Tool names and parameter names are unchanged
  - Every tool has a human-readable title and a description in one shape: what it does, when to use it, what it
    returns, side effects, and the natural next tool
  - Annotations: tools that only read infralens's own store or local files are marked as not reaching an open
    world; `propose_fix` is marked as not idempotent
  - `what_changed` now accepts up to 720 hours (was silently capped at 168)
- Tests: schema quality checks for all 16 tools, and end-to-end tests that start a real `infralens serve`
  (stdio and HTTP) and call every tool with the MCP SDK client
- README: tool table, and a section mapping infralens to the CNCF draft levels of service reliability automation

## 0.8.0 (2026-12-08)

- **Ops context for agents.** `service_context`, `list_services` and `who_owns` (MCP tools) and
  `infralens context|services|owner` (CLI) answer "who owns this, what is it running on, what is open, which
  runbook applies" in one call. Every item carries its source (file path or "infralens store") and as-of time,
  and sources older than `context.stale_after_days` are flagged stale
  - Reads a Backstage-format `catalog-info.yaml` (Component, System, Resource; `infralens.io/selector` and
    `infralens.io/runbooks` annotations) and markdown runbooks with optional `services` / `checks` front matter
  - Local and read-only: symlinks and files outside the configured folder are skipped, 1000 files per folder,
    256 KB per file, bad files reported in `notes`; runbook excerpts have secrets masked
  - Agent rules (`deny_envs`, ...) apply, so hidden findings never leak through counts or resources
  - New policy section `context:`; the `investigate` prompt starts with `service_context`
- **Read-only proof.** A tool is only as read-only as the identity behind it, so infralens now checks what it did:
  - CI records every AWS API call a full scan makes (savings, incidents, changes, log search, exit report) and
    fails if any of them is not a read (`Describe`/`Get`/`List`/`Lookup`/`Filter`/`Search`/`BatchGet`)
  - `infralens prove-readonly` looks up CloudTrail write events made by infralens's own roles (default
    `role/infralens-server-` and `role/infralens-agent-`, or `--principal` / `INFRALENS_READONLY_PRINCIPALS`)
    and exits 1 if there are any, 2 if CloudTrail can't be read. Writes by the approved-fixes remediation role
    are a different principal and are not counted
- **From the first run on a real account:** `prove-readonly` reported a false PASS because the role had a path
  (`role/managed/AccountFullAccessRole`); `role/<name>` now also matches roles with a path. Run from CloudShell,
  it then flagged CloudShell's own session writes (CreateSession, PutCredentials, SendHeartBeat); sign-in, STS
  and CloudShell housekeeping is now skipped and counted (`--include-housekeeping` keeps it). The scan's own
  CloudTrail events were all reads

## 0.7.1 (2026-11-30)

From the first live test on a real AWS account (scan, exit report, Agent Guard and an approved fix all worked):

- A cloud whose optional package is missing now says how to install it (e.g. `pip install "infralens-mcp[aws]"`)
  instead of a bare `ModuleNotFoundError`
- Agent Guard wording: "Destroys this aws_ebs_volume" (was "a aws_ebs_volume")
- README: how to run in AWS CloudShell (Python too old, 1 GB home folder)

## 0.7.0 (2026-11-30)

- **Per-agent policies** (`agents:` in `infralens.yaml`): match an agent by key name, OAuth client or `local`
  (globs allowed), then allow or deny tools, cap the scope at read, limit clouds, and only show findings in some
  environments or never in others (e.g. prod). Hidden findings can't be acknowledged, suppressed or fixed, totals
  stay consistent, and every refusal is audited with the rule that caused it
- **OAuth 2.1 / OIDC sign-in** for the HTTP server (`[oauth]` extra): validates JWT access tokens from your
  identity provider (issuer, audience, expiry, signature via JWKS discovery, HTTPS only, asymmetric algorithms
  only), requires `infralens:read` / `infralens:state` scopes, and serves RFC 9728 protected resource metadata
  with a `resource_metadata` challenge on 401
- The OAuth client is recorded as the agent (`oauth:<client>`) and the person as a **verified** `on_behalf_of`,
  which a client-supplied header can no longer override
- Fix: the state store now gives each worker thread its own SQLite connection and serializes writes, so tool
  calls landing on different threads (or running at the same time) no longer fail

## 0.6.0 (2026-11-30)

- **Cloud exit report** (`infralens exit-report`, `exit_report` MCP tool): a 0-100 lock-in score from the live
  account, every service placed as portable / moderate / provider-specific with what it would become elsewhere,
  the data volume, and a one-time internet egress estimate at list price after the free 100 GB (AWS waives it for
  customers moving off AWS, on request)
- AWS inventory across EC2, EBS, RDS (instances and clusters, by engine), DynamoDB, ElastiCache, Lambda (counted
  via account settings, never `ListFunctions`), SQS, SNS, Kinesis, EKS, ECS, Step Functions, API Gateway, Cognito
  and S3 (size from CloudWatch); a missing permission is reported, not fatal
- AWS deploy uses `aws-readonly-role/v0.2.0`, which adds those list-only permissions
- Optional `inventory()` in the provider contract; the demo provider has a sample company

## 0.5.0 (2026-11-30)

- **Approved fixes** (off by default, `INFRALENS_FIXES=1`): the `propose_fix` MCP tool lets an agent propose
  releasing an unused Elastic IP, snapshotting then deleting an unattached volume, or stopping an idle instance.
  Nothing runs until a person approves with `infralens fixes approve` or a signed Slack button from an allow-listed
  user. There is no MCP tool to approve
- Proposals expire after 24 hours; a fix runs once even if two people approve at the same moment; right before
  acting, infralens re-checks the resource and skips anything tagged `infralens-protect=true`
- Runs with separate credentials (`INFRALENS_FIX_ROLE_ARN`), never the read-only scan credentials; see the
  `aws-remediation-role` module in infralens-modules
- `list_fixes` MCP tool, `infralens fixes list|show|approve|reject`, and `/slack/actions` (Slack request signing)
- Every proposal, decision and result is in the audit log

## 0.4.0 (2026-11-30)

- **Agent Guard** (`infralens guard`): reviews an OpenTofu/Terraform plan JSON before merge. Blocks wildcard IAM,
  AdministratorAccess, public S3, SSH/RDP/database ports open to the internet, and destroying or replacing
  stateful or prod-tagged resources. Warns on service-wide IAM, other deletes, module/provider source changes,
  missing owner tags and monthly cost above a limit (list-price estimate, or Infracost when provided)
- **Stricter for AI agents**: detects agent-written PRs (AI tool authors, co-author trailers, "generated with"
  descriptions, an `ai-generated` label) and turns selected warnings into blocks; `agent-guard-approved` label
  lets a maintainer accept them
- Folds in Checkov and Infracost JSON when available; writes the GitHub step summary and outputs
- GitHub Action: [infralens-agent-guard](https://github.com/balakrishnagatla/infralens-agent-guard)

## 0.3.0 (2026-11-30)

- **Agent-aware audit log.** Every tool call records who made it: the key name and its scope, the MCP client's
  name and version, the transport, and an optional `X-Infralens-On-Behalf-Of` person
- **Named API keys** with scopes (`infralens keys create|list|revoke`): `read` for read-only tools, `state` to
  also acknowledge or suppress findings. Only SHA-256 hashes are stored. A read key calling a state-changing tool
  is refused and the refusal logged. `INFRALENS_API_TOKEN` keeps working as the `default` key
- **Tamper-evident.** Records are hash-chained; `infralens audit verify` reports the first edited, missing or
  reordered line. Records from earlier versions are counted, not failed
- `infralens audit` to filter by actor, tool, time or refusals, and `audit export` as JSON lines for a SIEM

## 0.2.1 (2026-11-30)

- **Listed in the official [MCP Registry](https://registry.modelcontextprotocol.io)** as
  `io.github.balakrishnagatla/infralens`: `server.json`, README ownership marker, and a release job that publishes
  each version with GitHub OIDC (no token). CI validates `server.json` on every PR
- `infralens-mcp` command alias, so MCP clients can run `uvx infralens-mcp serve`

## 0.2.0 (2026-11-30)

- **Release pipeline**: publishing a GitHub Release builds, tests and publishes `infralens-mcp` to PyPI (trusted
  publishing, no stored token) and a multi-arch image with SBOM/provenance to `ghcr.io/balakrishnagatla/infralens`
- **AWS deploy uses the shared [`aws-readonly-role`](https://github.com/balakrishnagatla/infralens-modules) module**
  (pinned to `aws-readonly-role/v0.1.0`): same read-only permissions plus an explicit Deny on data reads, with only
  infralens's own secrets and state file exempt. `deploy/aws/iam_policy.json` is removed.
- **Kubernetes provider**: reliability alerts (CrashLoopBackOff, OOMKilled, Pending pods, NotReady nodes) with
  Deployment-rollout correlation; cost savings (unmounted volume claims, Released volumes, LoadBalancers with no
  ready backends); ownership gaps for unlabelled workloads; pod log search
- Read-only RBAC (`deploy/kubernetes/rbac.yaml`) and a broken demo namespace (`demo/k8s`)
- CI runs a real kind cluster and scans it using only the read-only role

## 0.1.0 (2026-11-29)

First release.

- **Discoveries** across clouds through one schema: cost savings opportunities, reliability alerts, ownership gaps
- AWS provider (idle EC2/RDS, unattached EBS, unused IPs, old snapshots, alarms, log error spikes, CloudTrail
  "what changed?" correlation); Azure provider (beta); mock provider for credential-free demos
- MCP server over stdio and Streamable HTTP (bearer token, constant-time compare, refuses to start without one)
- Watch mode: daily discoveries report with an optional summary from any LLM, published to GitHub Issues or Slack
- Policy as code, discovery lifecycle and deduplication, cost savings tracking
- Secret masking, audit log, least-privilege read-only IAM
- OpenTofu deploy for AWS (App Runner, Lambda, EventBridge Scheduler), Docker demo, CI with security scanning
