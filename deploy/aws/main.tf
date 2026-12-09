# infralens on AWS, deployed with OpenTofu (Terraform-compatible).
#
#   Ask mode:   App Runner runs the MCP server (HTTPS, bearer token) -> connect Claude / ChatGPT / ollmcp
#   Watch mode: EventBridge Scheduler -> Lambda runs the daily scan -> report to S3 (+ GitHub Issue / Slack)
#
# Everything infralens can touch is READ-ONLY (module aws-readonly-role from infralens-modules). Images must exist in ECR first:
#   see deploy/aws/README.md for the 3 build/push commands.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws    = { source = "hashicorp/aws", version = "~> 5.60" }
    random = { source = "hashicorp/random", version = "~> 3.6" }
  }
}

provider "aws" {
  region = var.region
}

locals {
  name = var.name
  tags = merge({ app = "infralens", managed-by = "opentofu", infralens = "ignore" }, var.tags)
}

data "aws_caller_identity" "me" {}

# ---------------------------------------------------------------- images & state
resource "aws_ecr_repository" "server" {
  name                 = "${local.name}-server"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = true
  image_scanning_configuration { scan_on_push = true }
  tags = local.tags
}

resource "aws_ecr_repository" "agent" {
  name                 = "${local.name}-agent"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = true
  image_scanning_configuration { scan_on_push = true }
  tags = local.tags
}

resource "aws_s3_bucket" "state" {
  bucket_prefix = "${local.name}-state-"
  force_destroy = true
  tags          = local.tags
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket                  = aws_s3_bucket.state.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

# ---------------------------------------------------------------- secrets
resource "random_password" "api_token" {
  length  = 48
  special = false
}

resource "aws_secretsmanager_secret" "api_token" {
  name_prefix = "${local.name}-api-token-"
  tags        = local.tags
}

resource "aws_secretsmanager_secret_version" "api_token" {
  secret_id     = aws_secretsmanager_secret.api_token.id
  secret_string = random_password.api_token.result
}

# Optional agent secrets as one JSON secret, exported as env vars by the Lambda:
# ANTHROPIC_API_KEY / OPENAI_API_KEY (AI summary), GITHUB_TOKEN (report issue), SLACK_WEBHOOK_URL.
resource "aws_secretsmanager_secret" "agent" {
  name_prefix = "${local.name}-agent-secrets-"
  tags        = local.tags
}

resource "aws_secretsmanager_secret_version" "agent" {
  secret_id     = aws_secretsmanager_secret.agent.id
  secret_string = jsonencode(var.agent_secrets)
}

# ---------------------------------------------------------------- read-only scanning permissions
# Shared, versioned module: read-only Allow + explicit Deny on data reads. infralens's own secrets
# and state objects are exempt from the Deny; the inline policies below still scope who reads them.
module "readonly" {
  source = "git::https://github.com/balakrishnagatla/infralens-modules.git//modules/aws-readonly-role?ref=aws-readonly-role/v0.3.0"

  name        = "${local.name}-readonly"
  path        = "/" # keeps the existing policy in place on upgrade
  create_role = false
  data_read_exceptions = [
    aws_secretsmanager_secret.api_token.arn,
    aws_secretsmanager_secret.agent.arn,
    "${aws_s3_bucket.state.arn}/*",
  ]
  tags = local.tags
}

# ---------------------------------------------------------------- ask mode: MCP server on App Runner
resource "aws_iam_role" "apprunner_ecr" {
  name_prefix = "${local.name}-ecr-"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "build.apprunner.amazonaws.com" } }]
  })
  tags = local.tags
}

resource "aws_iam_role_policy_attachment" "apprunner_ecr" {
  role       = aws_iam_role.apprunner_ecr.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSAppRunnerServicePolicyForECRAccess"
}

resource "aws_iam_role" "server" {
  name_prefix = "${local.name}-server-"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "tasks.apprunner.amazonaws.com" } }]
  })
  tags = local.tags
}

moved {
  from = aws_iam_policy.readonly
  to   = module.readonly.aws_iam_policy.readonly
}

resource "aws_iam_role_policy_attachment" "server_readonly" {
  role       = aws_iam_role.server.name
  policy_arn = module.readonly.policy_arn
}

resource "aws_iam_role_policy" "server_secret" {
  role = aws_iam_role.server.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = aws_secretsmanager_secret.api_token.arn }]
  })
}

resource "aws_apprunner_service" "server" {
  count        = var.deploy_server ? 1 : 0
  service_name = "${local.name}-mcp"

  source_configuration {
    auto_deployments_enabled = false
    authentication_configuration { access_role_arn = aws_iam_role.apprunner_ecr.arn }
    image_repository {
      image_identifier      = "${aws_ecr_repository.server.repository_url}:${var.image_tag}"
      image_repository_type = "ECR"
      image_configuration {
        port = "8080"
        runtime_environment_variables = {
          INFRALENS_PROVIDERS = "aws"
          INFRALENS_REGIONS   = join(",", var.scan_regions)
          AWS_REGION          = var.region
        }
        runtime_environment_secrets = {
          INFRALENS_API_TOKEN = aws_secretsmanager_secret.api_token.arn
        }
      }
    }
  }

  instance_configuration {
    cpu               = "0.25 vCPU"
    memory            = "0.5 GB"
    instance_role_arn = aws_iam_role.server.arn
  }

  health_check_configuration {
    protocol = "HTTP"
    path     = "/healthz"
  }

  tags       = local.tags
  depends_on = [aws_iam_role_policy_attachment.apprunner_ecr, aws_secretsmanager_secret_version.api_token]
}

# ---------------------------------------------------------------- watch mode: daily Lambda
resource "aws_iam_role" "agent" {
  name_prefix = "${local.name}-agent-"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
  tags = local.tags
}

resource "aws_iam_role_policy_attachment" "agent_readonly" {
  role       = aws_iam_role.agent.name
  policy_arn = module.readonly.policy_arn
}

resource "aws_iam_role_policy_attachment" "agent_logs" {
  role       = aws_iam_role.agent.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "agent_state" {
  role = aws_iam_role.agent.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = "${aws_s3_bucket.state.arn}/*" },
      { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = aws_secretsmanager_secret.agent.arn }
    ]
  })
}

resource "aws_lambda_function" "agent" {
  count         = var.deploy_agent ? 1 : 0
  function_name = "${local.name}-daily"
  role          = aws_iam_role.agent.arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.agent.repository_url}:${var.image_tag}"
  timeout       = 300
  memory_size   = 512
  environment {
    variables = {
      INFRALENS_STATE_S3    = "s3://${aws_s3_bucket.state.bucket}/infralens/state.db"
      INFRALENS_PROVIDERS   = "aws"
      INFRALENS_REGIONS     = join(",", var.scan_regions)
      INFRALENS_MODEL       = var.llm_model
      INFRALENS_SECRETS_ARN = aws_secretsmanager_secret.agent.arn
      INFRALENS_GITHUB_REPO = var.github_repo
    }
  }
  tags = local.tags
}

resource "aws_iam_role" "scheduler" {
  name_prefix = "${local.name}-sched-"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "scheduler.amazonaws.com" } }]
  })
  tags = local.tags
}

resource "aws_iam_role_policy" "scheduler" {
  count = var.deploy_agent ? 1 : 0
  role  = aws_iam_role.scheduler.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.agent[0].arn }]
  })
}

resource "aws_scheduler_schedule" "daily" {
  count                        = var.deploy_agent ? 1 : 0
  name                         = "${local.name}-daily"
  schedule_expression          = var.schedule
  schedule_expression_timezone = var.schedule_timezone
  flexible_time_window { mode = "OFF" }
  target {
    arn      = aws_lambda_function.agent[0].arn
    role_arn = aws_iam_role.scheduler.arn
  }
}
