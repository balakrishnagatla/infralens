variable "name" {
  description = "Prefix for every resource."
  type        = string
  default     = "infralens"
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "image_tag" {
  description = "Tag of the images pushed to the two ECR repositories (tags are immutable: use a new tag per release)."
  type        = string
  default     = "0.5.0"
}

variable "deploy_server" {
  description = "Create the App Runner MCP server. Set false on the first apply (before images are pushed)."
  type        = bool
  default     = true
}

variable "deploy_agent" {
  description = "Create the daily Lambda + schedule. Set false on the first apply (before images are pushed)."
  type        = bool
  default     = true
}

variable "schedule" {
  description = "When the proactive scan runs."
  type        = string
  default     = "cron(0 7 ? * MON-FRI *)"
}

variable "schedule_timezone" {
  type    = string
  default = "America/Chicago"
}

variable "llm_model" {
  description = "Optional LiteLLM model for the AI summary, e.g. anthropic/claude-sonnet-5-5, openai/gpt-4o-mini. Empty = no AI."
  type        = string
  default     = ""
}

variable "agent_secrets" {
  description = "Optional env secrets for the daily agent, e.g. { ANTHROPIC_API_KEY = \"...\", GITHUB_TOKEN = \"...\" }."
  type        = map(string)
  default     = {}
  sensitive   = true
}

variable "scan_regions" {
  description = "Regions infralens scans."
  type        = list(string)
  default     = ["us-east-1"]
}

variable "github_repo" {
  description = "Optional owner/repo to open the daily report as an issue (needs GITHUB_TOKEN)."
  type        = string
  default     = ""
}

variable "tags" {
  type    = map(string)
  default = {}
}
