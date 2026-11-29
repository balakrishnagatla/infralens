output "mcp_url" {
  description = "Paste this into Claude (custom connector), ChatGPT (Developer Mode) or ollmcp."
  value       = var.deploy_server ? "https://${aws_apprunner_service.server[0].service_url}/mcp" : null
}

output "api_token_secret_arn" {
  description = "Read the bearer token with: aws secretsmanager get-secret-value --secret-id <arn> --query SecretString --output text"
  value       = aws_secretsmanager_secret.api_token.arn
}

output "ecr_server_repo" {
  value = aws_ecr_repository.server.repository_url
}

output "ecr_agent_repo" {
  value = aws_ecr_repository.agent.repository_url
}

output "state_bucket" {
  description = "Daily reports land at s3://<bucket>/infralens/latest-report.md"
  value       = aws_s3_bucket.state.bucket
}
