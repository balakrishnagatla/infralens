# Deploy infralens to AWS (OpenTofu)

Creates: 2 ECR repos · App Runner MCP server (HTTPS + bearer token) · daily Lambda + EventBridge
Scheduler · encrypted S3 state bucket · Secrets Manager secrets · a **read-only** IAM policy from the
[`aws-readonly-role`](https://github.com/balakrishnagatla/infralens-modules/tree/main/modules/aws-readonly-role) module
(describe/list/get only, with data reads such as S3 objects and secret values explicitly denied).
Rough cost: App Runner's smallest size (~$5–25/mo depending on traffic) plus pennies for Lambda/S3/Secrets.

```bash
cd deploy/aws
tofu init

# 1) Create the registries first (no services yet, since the images don't exist)
tofu apply -var deploy_server=false -var deploy_agent=false

# 2) Build and push both images (ECR tags are immutable, so use a new TAG for every release)
ACCOUNT=$(aws sts get-caller-identity --query Account --output text); REGION=us-east-1; TAG=0.7.1
aws ecr get-login-password --region $REGION | docker login --username AWS --password-stdin $ACCOUNT.dkr.ecr.$REGION.amazonaws.com
docker build -t $(tofu output -raw ecr_server_repo):$TAG -f ../../Dockerfile ../.. && docker push $(tofu output -raw ecr_server_repo):$TAG
docker build -t $(tofu output -raw ecr_agent_repo):$TAG  -f ../../Dockerfile.lambda ../.. && docker push $(tofu output -raw ecr_agent_repo):$TAG

# 3) Create the services
tofu apply -var image_tag=$TAG \
  -var 'scan_regions=["us-east-1","us-west-2"]' \
  -var llm_model=anthropic/claude-sonnet-5-5 \
  -var 'agent_secrets={ANTHROPIC_API_KEY="sk-ant-..."}'       # optional AI summary

# 4) Connect your AI
tofu output mcp_url
aws secretsmanager get-secret-value --secret-id $(tofu output -raw api_token_secret_arn) --query SecretString --output text
```

Daily reports land in `s3://$(tofu output -raw state_bucket)/infralens/latest-report.md`, plus a GitHub
Issue if you set `github_repo` and add `GITHUB_TOKEN` to `agent_secrets`.

**Multi-account:** run one stack per account, or extend the IAM role to assume a read-only role in each
member account (on the roadmap).

**Running infralens outside AWS** (laptop, CI, another cloud)? Use the same module to create a role to assume:

```hcl
module "infralens_readonly" {
  source                 = "git::https://github.com/balakrishnagatla/infralens-modules.git//modules/aws-readonly-role?ref=aws-readonly-role/v0.2.0"
  trusted_principal_arns = ["arn:aws:iam::123456789012:user/you"]
}
```

**Tear down:** `tofu destroy`.
