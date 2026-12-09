# infralens in 15 minutes

Find cost savings and reliability issues in one AWS account, read-only, and see the proof that it only read.
When you are done there is a [clean-up](#clean-up) step: nothing keeps running and nothing keeps costing money.

You need: Python 3.11+, [OpenTofu](https://opentofu.org) (`tofu`), the AWS CLI, and AWS credentials that can create
an IAM role in the account (an admin or a platform role is fine for this one-time step).

| Step | Time |
|---|---|
| 1. Install | 1 min |
| 2. Deploy the read-only role | 4 min |
| 3. Point infralens at it | 2 min |
| 4. Scan, and see billed costs | 3 min |
| 5. Connect your AI client | 2 min |
| 6. Prove it only read | 2 min |
| 7. Optional: approved fixes | 5 min |

## 1. Install

```bash
pip install "infralens-mcp[aws]"
infralens --version
```

Or run the container (multi-arch, non-root). It is meant for the hosted HTTP server, see
[Deploy](../README.md#deploy); for this walkthrough the pip install is simpler:

```bash
docker run -p 127.0.0.1:8080:8080 -e INFRALENS_API_TOKEN=change-me ghcr.io/balakrishnagatla/infralens:latest
```

Not sure yet? `infralens scan` with no cloud set up runs a built-in demo environment.

## 2. Deploy the read-only role

infralens never uses your own credentials for scanning. It assumes a role that can only describe, list and get, and
that explicitly denies data reads (S3 objects, secret values, SSM parameters, KMS decrypt, DynamoDB items).
The role comes from the shared [`aws-readonly-role`](https://github.com/balakrishnagatla/infralens-modules/tree/main/modules/aws-readonly-role)
module in `infralens-modules`.

```bash
mkdir infralens-role && cd infralens-role

cat > main.tf <<'HCL'
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.0, < 7.0" }
  }
}

variable "external_id" {
  type      = string
  sensitive = true
}

provider "aws" {
  region = "us-east-1"
}

data "aws_caller_identity" "current" {}

module "infralens_readonly" {
  source = "git::https://github.com/balakrishnagatla/infralens-modules.git//modules/aws-readonly-role?ref=aws-readonly-role/v0.3.0"

  role_name              = "infralens-readonly"
  path                   = "/"
  trusted_principal_arns = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
  external_id            = var.external_id

  # Lets infralens read billed costs (step 4). Costs nothing by itself: no Cost Explorer
  # request is made unless you turn it on.
  allow_cost_explorer = true
}

output "role_arn" {
  value = module.infralens_readonly.role_arn
}
HCL

export TF_VAR_external_id=$(openssl rand -hex 16)     # keep it: step 3 needs the same value
tofu init
tofu apply
```

Read the plan before you type `yes`: one IAM policy and one IAM role, nothing else. `tofu output -raw role_arn`
prints the role ARN. To see exactly what the role may do, read the module's
[`main.tf`](https://github.com/balakrishnagatla/infralens-modules/blob/main/modules/aws-readonly-role/main.tf).

## 3. Point infralens at it

Add a profile that assumes the role (`~/.aws/config`; `source_profile` is the profile you used for step 2):

```ini
[profile infralens-readonly]
role_arn = <role_arn from step 2>
source_profile = default
external_id = <the value of TF_VAR_external_id>
```

In **AWS CloudShell** there is no `default` profile; the shell's own credentials come from the container. Use
`credential_source = EcsContainer` instead of `source_profile = default`. CloudShell also starts with only 1 GB in
your home folder, so install infralens and OpenTofu under `/tmp`.

Then:

```bash
export AWS_PROFILE=infralens-readonly
export INFRALENS_PROVIDERS=aws
export INFRALENS_REGIONS=us-east-1          # comma list; keep it short, see "Whole AWS Organization"
aws sts get-caller-identity                 # the Arn should contain role/infralens-readonly
```

## 4. Scan, and see billed costs

```bash
infralens scan
```

The report lists reliability alerts, cost savings (each with an estimated $/month, an owner from tags, evidence and a
ready-to-run action) and ownership gaps. Run it again later and it shows only what is new or resolved.

```bash
infralens scan --json       # the same, for scripts
infralens savings           # cost savings captured and still available
infralens findings          # every tracked finding and its status
```

By default every dollar figure is a list-price estimate. To compare with what AWS actually billed, turn on
[Cost Explorer](../README.md#real-costs-cost-explorer). It is opt-in because AWS charges about **$0.01 per Cost Explorer
API request**. infralens caches the result for 24 hours and fetches at most once a day per account; the MCP tools never
force a refresh, only you do:

```bash
export INFRALENS_COST_EXPLORER=1
infralens costs                        # billed cost per service, last 30 days
infralens costs --days 7 --json
infralens costs --refresh              # fetch now, even if cached (one more request)
```

Leave `INFRALENS_COST_EXPLORER` unset and infralens makes zero Cost Explorer calls.

## 5. Connect your AI client

Claude Desktop (`claude_desktop_config.json`):

```json
{ "mcpServers": { "infralens": { "command": "infralens", "args": ["serve"],
    "env": { "INFRALENS_PROVIDERS": "aws", "INFRALENS_REGIONS": "us-east-1",
             "AWS_PROFILE": "infralens-readonly", "INFRALENS_COST_EXPLORER": "1" } } } }
```

Claude Code:

```bash
claude mcp add infralens \
  -e INFRALENS_PROVIDERS=aws -e INFRALENS_REGIONS=us-east-1 -e AWS_PROFILE=infralens-readonly \
  -- infralens serve
```

Then ask: *"Where can we save money? Group it by team."* or *"What did we spend last month, by service?"*
Other clients and hosted setups: [Connect your AI](../README.md#connect-your-ai). Every tool and its output:
[TOOLS.md](TOOLS.md).

## 6. Prove it only read

This is the page your security reviewer asks for.

```bash
infralens prove            # writes ./infralens-proof-<UTC timestamp>/
```

It runs a full scan with a recorder on every AWS call and writes `proof.json`, `proof.html` (one self-contained page)
and `MANIFEST.sha256`. The verdict:

- **PASS** (exit code 0): every AWS call the scan made was a read, CloudTrail shows no write events by infralens's
  read-only role, and the audit log's hash chain is intact.
- **FAIL** (exit code 1): any non-read call, any CloudTrail write by a read-only identity, or a broken audit chain.
  The proof lists which one.
- If CloudTrail cannot be read, that is recorded as a caveat and the proof still completes.

Check a proof folder later, or on the reviewer's machine:

```bash
infralens prove --verify ./infralens-proof-<timestamp>
sha256sum -c MANIFEST.sha256          # from inside the folder
```

A narrower check on its own: `infralens prove-readonly --hours 168` (exit 0 = no writes, 1 = writes found, 2 = CloudTrail
could not be read). Details and limits: [Proof file](../README.md#proof-file-for-your-security-reviewer).

## 7. Optional: approved fixes

infralens is read-only unless you opt in. With approved fixes on, an AI agent can **propose** a fix; nothing changes
until **a person approves it**. There is no MCP tool to approve. A separate role with four narrow EC2 actions does the
work, and it never touches anything tagged `infralens-protect = true`. Example: changing a gp2 volume to gp3 (online,
no detach, no downtime, keeps the IOPS it had).

Add the [`aws-remediation-role`](https://github.com/balakrishnagatla/infralens-modules/tree/main/modules/aws-remediation-role)
module to the same `main.tf`:

```bash
cat >> main.tf <<'HCL'

module "infralens_remediation" {
  source = "git::https://github.com/balakrishnagatla/infralens-modules.git//modules/aws-remediation-role?ref=aws-remediation-role/v0.2.0"

  trusted_principal_arns = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
  external_id            = var.external_id
  regions                = ["us-east-1"]
  allow_modify_volume    = true    # gp2 to gp3 (the default)
  allow_release_ip       = false   # turn off the fixes you do not want
  allow_delete_volume    = false
  allow_stop_instance    = false
}

output "remediation_role_arn" {
  value = module.infralens_remediation.role_arn
}
HCL
tofu init -upgrade && tofu apply
```

Where infralens runs (your shell, and the `env` of your MCP client config), set:

```bash
export INFRALENS_FIXES=1
export INFRALENS_FIX_ROLE_ARN=$(tofu output -raw remediation_role_arn)
export INFRALENS_FIX_EXTERNAL_ID=$TF_VAR_external_id
```

Then, if `infralens scan` shows a `gp2_to_gp3` finding:

1. Ask your AI: *"Propose a fix for the gp2 volume finding."* It calls `propose_fix`.
2. Review and approve it yourself:

```bash
infralens fixes list --status pending
infralens fixes show <id>
infralens fixes approve <id>        # asks for confirmation; --yes skips the prompt
infralens fixes reject <id>         # or say no
```

Right before acting, infralens re-checks that the volume is still gp2 and not protected. Proposals expire after 24
hours, and every proposal, decision and result is in the audit log (`infralens audit`). Slack approvals:
[Approved fixes](../README.md#approved-fixes-off-by-default).

## Whole AWS Organization (optional)

One scan can cover every account. infralens, running from the management account (or a delegated administrator),
assumes a read-only role in each member account and tags every finding with the account id and name.

1. Deploy the role to each member account with the
   [`organization` example](https://github.com/balakrishnagatla/infralens-modules/tree/main/modules/aws-readonly-role/examples/organization)
   (copy it, set `scanner_principal_arn`, `external_id`, `member_account_a` and `member_account_b`, add one provider
   alias and module block per extra account, or run the same module from a CloudFormation StackSet). It names the role
   `infralens-readonly` with path `/`, which is what infralens assumes by default.
2. Give the scanning identity in the management account the module's policy (`allow_organization_read = true`, so it
   can call `organizations:ListAccounts`) and `sts:AssumeRole` on `arn:aws:iam::*:role/infralens-readonly`. The example
   outputs `scanner_policy_arn` and `scanner_assume_role_policy_json` for exactly this.
3. Scan:

```bash
export INFRALENS_PROVIDERS=aws INFRALENS_REGIONS=us-east-1,eu-west-1
export INFRALENS_AWS_ACCOUNTS=organization        # or a comma list of 12-digit account ids
export INFRALENS_AWS_EXTERNAL_ID=$TF_VAR_external_id
infralens scan
infralens costs --group-by account                # one Cost Explorer fetch, grouped by service and account
infralens prove                                   # recorded calls include the assumed-role sessions
```

A member account whose role cannot be assumed is listed in the scan's errors and the rest of the scan completes. Accounts
are scanned `INFRALENS_AWS_MAX_PARALLEL` at a time (default 4); scanning many accounts multiplies read calls, so keep
`INFRALENS_REGIONS` short. Approved fixes stay single-account. All the settings:
[Multiple AWS accounts](../README.md#multiple-aws-accounts).

## Clean up

```bash
unset INFRALENS_FIXES INFRALENS_FIX_ROLE_ARN INFRALENS_FIX_EXTERNAL_ID INFRALENS_COST_EXPLORER
cd infralens-role && tofu destroy
```

`tofu destroy` removes the IAM role(s) and policy(ies) it created. Nothing else was created: infralens runs on your
machine (or in your MCP client), so there is no server, no schedule and no storage left running. The only ongoing
cost is the optional Cost Explorer requests (about $0.01 each, at most one fetch a day per account), and those stop when
you stop running `infralens costs --refresh` or unset `INFRALENS_COST_EXPLORER`.

Local state lives in `~/.infralens/` (findings history, the audit log, keys). Delete the folder if you want it gone,
and remove the `infralens-readonly` profile from `~/.aws/config` and the entry from your MCP client config.

Want it hosted and scheduled instead (App Runner, a daily Lambda report)? See [`deploy/aws`](../deploy/aws).
