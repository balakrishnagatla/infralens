# LinkedIn launch post (draft)

Fill in the [brackets] with your own numbers once you've run it on a real account. Real numbers beat demo numbers.

---

Every platform team has two opportunities hiding in plain sight:
💰 cloud cost savings waiting to be captured
🛡️ reliability issues you could catch before customers notice

So I built **infralens**, an open-source platform layer that lets *any* AI agent discover both, on *any* cloud. It's read-only by design.

🔌 **Any cloud on one side:** AWS today, Azure in beta, GCP/Kubernetes as plugins
🤖 **Any AI on the other:** Claude, ChatGPT, Cursor, or a local Llama via Ollama, all over the open Model Context Protocol (MCP)

What it does:
→ Discovers cost savings opportunities (idle VMs, unattached disks, zero-connection databases, unused IPs, old snapshots), each with an owner, a $/month estimate and a ready-to-run action
→ Raises reliability alerts on log error spikes and firing alarms, then answers the question that matters at 2 AM: **"what changed right before this?"** (it correlates incidents with deploys from CloudTrail)
→ Runs every morning on its own and shares one discoveries report: what's new, what got resolved, how much we've saved

On the demo environment it discovered $533/mo in cost savings and traced a payment-api outage to a deploy that cut the DB pool from 50 to 20, 6 minutes before errors started. [On my own account: $___/mo across ___ resources.]

The part I care most about as a platform engineer is guardrails. AI touching infrastructure needs them:
✅ least-privilege, read-only IAM
✅ secrets masked before anything reaches a model
✅ every AI tool call written to an audit log
✅ it suggests fixes; humans apply them

Built with Python, MCP, OpenTofu (App Runner + Lambda + EventBridge), Docker and GitHub Actions. You can try it in 30 seconds with no cloud account.

⭐ Repo: [github.com/<you>/infralens]
Contributors welcome; a GCP or Kubernetes provider is a great first PR.

#PlatformEngineering #MCP #AIAgents #FinOps #SRE #AWS #OpenSource #DevOps

---

**Attach:** (1) a screenshot of Claude answering "Why is payment-api failing?", (2) the daily report as a GitHub Issue, (3) the architecture diagram from the README.
