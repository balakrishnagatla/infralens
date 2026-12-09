# infralens 1.0: AWS complete

Draft release notes. One AWS account or a whole Organization, in about 15 minutes:
start with the [quickstart](QUICKSTART.md).

## What is in 1.0

- **Billed costs, not only estimates.** Opt-in AWS Cost Explorer: `infralens costs` and the `cloud_costs` tool show
  billed cost per service (and per account). Cached 24 hours, fetched at most once a day per account (AWS charges about
  $0.01 per request). Findings show whether each dollar figure is a list-price estimate or billed.
- **Whole AWS Organization.** `INFRALENS_AWS_ACCOUNTS=organization` assumes a read-only role in every member account,
  scans in parallel, and tags every finding with the account id and name. A failed account is reported, never fails the
  scan. Per-agent rules can allow or deny accounts.
- **Top AWS cost drivers.** Idle NAT gateways and load balancers, gp2 volumes cheaper as gp3, log groups with no
  retention, S3 buckets without lifecycle rules and leftover multipart uploads, each with an estimated $/month and
  evidence. New approved fix: gp2 to gp3 (online, no downtime).
- **Proof file for your security reviewer.** `infralens prove` writes JSON, a self-contained HTML page and a SHA-256
  manifest: every AWS API call a scan made (all reads), the CloudTrail check, the audit-log chain verification and the
  policies in force. `infralens prove --verify DIR` re-checks it.
- **Typed output schemas.** Every MCP tool advertises an `outputSchema` and returns `structuredContent`
  ([TOOLS.md](TOOLS.md)); e2e tests validate every response against it.
- **Scale tested in CI.** A simulated Organization (10 accounts x 3 regions, about 3,800 resources) with budgets for scan
  time, API calls and memory. CloudWatch reads are batched, so API calls grow with accounts and regions, not resources.

## Upgrade notes

Nothing is breaking for existing single-account users: no tool, parameter or field was renamed or removed, single-account
behaviour is unchanged when `INFRALENS_AWS_ACCOUNTS` is unset, finding ids are unchanged, and Cost Explorer and
multi-account are off by default. Two things to expect:

1. **Update the IAM roles first.** Apply the new module releases from
   [infralens-modules](https://github.com/balakrishnagatla/infralens-modules) (`aws-readonly-role/v0.3.0`,
   `aws-remediation-role/v0.2.0`). Until you do, the new checks report AccessDenied in the scan's errors and the rest of
   the scan is unaffected. New permissions on the read-only role:
   - `ec2:DescribeNatGateways`
   - `elasticloadbalancing:Describe*` (load balancers, target groups, target health, tags)
   - S3: `GetLifecycleConfiguration`, `ListBucketMultipartUploads`, `ListMultipartUploadParts`, `GetBucketTagging`, and
     the bucket list and location reads
   - `cloudwatch:GetMetricData`. Without it infralens falls back to many per-resource calls, which still works but is slower
   - Optional, off by default: `allow_organization_read` (`organizations:ListAccounts`, `DescribeOrganization`) for the
     management account, and `allow_cost_explorer` (`ce:GetCostAndUsage`, `ce:GetCostAndUsageWithResources`,
     `ce:GetDimensionValues`)
   - Remediation role: new `allow_modify_volume` (`ec2:ModifyVolume`, on by default; never on resources tagged
     `infralens-protect = true`). Set it to `false` if you do not want gp2 to gp3 fixes
2. **More findings.** The six new cost-driver checks add findings and savings to your totals, so a CI gate such as
   `infralens scan --fail-on savings` may start failing on a scan that used to pass.

Smaller behaviour changes: `scan` ownership gaps are now filtered by per-agent `accounts` / `deny_envs` rules like other
findings, and `prove-readonly` also checks `role/infralens-readonly` by default.

## Known limits

- A real AWS Organization and Cost Explorer resource-level data are covered by simulation in CI; they are checked on the
  maintainer's own account before the release is published.
- Approved fixes run only in the account the remediation role belongs to.
- The proof manifest is not signed yet (keyless signing is planned after 1.0).
- Azure stays in beta; Kubernetes is unchanged.

Full list: [CHANGELOG](../CHANGELOG.md).
