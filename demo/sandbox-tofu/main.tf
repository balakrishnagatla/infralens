# Creates a few idle, unused resources (cost savings opportunities) in a SANDBOX AWS account so infralens has real
# things to find. Costs roughly $0.50/day while it exists. Destroy with `tofu destroy` afterwards.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.60" }
  }
}

provider "aws" {
  region = var.region
}

variable "region" {
  type    = string
  default = "us-east-1"
}

data "aws_availability_zones" "az" {}

resource "aws_ebs_volume" "unattached" {
  availability_zone = data.aws_availability_zones.az.names[0]
  size              = 20
  type              = "gp3"
  encrypted         = true
  tags              = { Name = "infralens-demo-unattached", team = "demo", owner = "you", env = "dev" }
}

resource "aws_ebs_volume" "untagged" {
  availability_zone = data.aws_availability_zones.az.names[0]
  size              = 10
  type              = "gp3"
  encrypted         = true
}

resource "aws_eip" "unused" {
  domain = "vpc"
  tags   = { Name = "infralens-demo-unused-ip" }
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/demo/payment-api"
  retention_in_days = 1
}

resource "aws_cloudwatch_metric_alarm" "always_firing" {
  alarm_name          = "demo-payment-api-errors-critical"
  namespace           = "AWS/EC2"
  metric_name         = "CPUUtilization"
  statistic           = "Average"
  period              = 300
  evaluation_periods  = 1
  threshold           = -1
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "breaching"
}

output "next" {
  value = "Push some ERROR lines: python demo/push_errors.py /demo/payment-api   then run: infralens -p aws scan"
}
