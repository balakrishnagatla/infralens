# Changelog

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
