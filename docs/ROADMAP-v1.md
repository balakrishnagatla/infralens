# infralens v1.0: AWS complete

Goal: one cloud done end to end, so a real team can adopt infralens on AWS without caveats.
After v1.0, the same checklist is repeated for Azure, then Kubernetes. No new clouds before v1.0.

**Done means:** a team with many AWS accounts installs infralens in 15 minutes, sees cost savings
in billed dollars (not only list-price estimates), can approve fixes safely, and can hand its security
reviewer a proof file. Verified at scale in CI and on the maintainer's own AWS account (real bill, real Organization).

## Releases and checklist

v0.10 to v0.14 are merged to `main` as they land but not published. v1.0 is published once,
everywhere: GitHub release, PyPI, container image, MCP Registry and Glama. External users are invited after v1.0.

### v0.10 Real costs (Cost Explorer)
- [x] `aws-readonly-role` module: optional `allow_cost_explorer` (ce:GetCostAndUsage, ce:GetCostAndUsageWithResources, ce:GetDimensionValues)
- [x] Daily billed cost per service and account, cached (Cost Explorer charges per API request, so fetch once a day, never per tool call)
- [x] Resource-level billed cost when the account has resource-level data enabled; otherwise service-level, clearly labelled
- [x] Findings show "estimated" vs "billed" and the savings report uses billed dollars where available
- [x] Tests: moto/stubbed Cost Explorer responses, cache behaviour, e2e MCP call returns billed fields
- [ ] Real-account test (Cost Explorer and resource-level data on a real AWS account; issue #43)

### v0.11 Multi-account (AWS Organizations)
- [x] `aws-readonly-role` deployable to every account (OpenTofu, StackSets-style example)
- [x] Discover accounts via Organizations, assume the read-only role per account, scan in parallel with rate limits
- [x] Every finding carries account id and name; per-agent policies can allow or deny accounts
- [x] A failed account is reported, never fails the whole scan
- [x] Tests: 10 simulated accounts in CI, one denied role, throttling retries
- [ ] Real Organization test: deferred to the v1.0 own-account test (member accounts can't be removed quickly,
  so a throwaway Organization is not practical); moto covers the logic in CI

### v0.12 Top AWS cost drivers
- [x] Idle NAT gateways (bytes processed), idle ALB/NLB (requests, healthy targets)
- [x] gp2 volumes that would be cheaper as gp3
- [x] CloudWatch log groups with no retention, by stored bytes
- [x] S3 buckets without lifecycle rules and incomplete multipart uploads
- [x] Approved fix: gp2 to gp3 (non-destructive) through the remediation role
- [x] Tests: each check with seeded resources; read-only proof gate still passes

### v0.13 Proof file (`infralens prove`)
- [x] One file (JSON + readable HTML) a team can give its security reviewer:
      every AWS API call a scan made (all reads), CloudTrail check result, audit-log chain verification,
      per-agent policies in force, infralens version and role ARNs
- [x] Integrity: SHA-256 manifest, checked by `infralens prove --verify DIR`
- [x] Tests: generated against the simulated account; tampering is detected

### v0.14 Scale and output schemas
- [x] Simulated organisation in CI: 10 accounts x 3 regions x a few hundred resources per account (enough to show it scales; CI stays fast)
- [x] Budgets enforced in CI: full scan time, API calls, memory
- [x] Output schemas for all MCP tools (agents know exactly what each tool returns), with a short example each
- [x] e2e MCP tests validate every tool response against its schema

### v1.0 Quickstart and release
- [x] 15-minute quickstart: deploy the role(s), scan, see billed savings, generate the proof file
- [x] Tried end to end on the maintainer's own AWS account, single account (Dec 9, CloudShell, us-east-2): role deployed
      with OpenTofu, scan, billed costs (1 real Cost Explorer request, then served from cache), `prove` PASS
      (33 calls, all reads, 0 CloudTrail writes), `--verify` caught a tampered file, `s3_no_lifecycle` fired on a real
      bucket, everything destroyed afterwards. Fixed: the role modules failed on OpenTofu 1.6-1.8 with a sensitive
      `external_id` (infralens-modules#12); CloudShell profile note added to the quickstart
- [ ] Organization on a real account: not possible without member accounts (closed accounts stay suspended 90 days);
      covered by the 10-account simulated organisation in CI
- [ ] Docs, CHANGELOG and release notes; announce (talk, LinkedIn, CNCF Slack)

## After v1.0
- [ ] Keyless signature (cosign) for the proof file's manifest, so a reviewer can check who produced it

## Who does what
- **Claude (Sonnet builds, Opus plans):** code, tests, CI, docs, releases for every item above.
- **Bala:** one test session on his own AWS account for v0.10 and v0.11 (Cost Explorer and AWS Organizations
  need a real account); the v1.0 publish click; invite real users and companies after v1.0.

Azure and Kubernetes stay as they are (Azure beta) until v1.0 ships.
