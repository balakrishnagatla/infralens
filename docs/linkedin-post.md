# LinkedIn launch post

Image: `docs/images/linkedin-hero.png` (1200×1200). Numbers come from the docker-compose demo
(simulated AWS account). Swap in numbers from your own account when you have them.

---

I've open-sourced infralens: a way to let any AI agent look after any cloud, safely. 👇

Every platform team has two opportunities hiding in plain sight:
💰 cloud cost savings waiting to be captured
🛡️ reliability issues you could catch before customers notice

infralens is a vendor-neutral platform layer:
🔌 Any cloud on one side: AWS today, Azure in beta, GCP and Kubernetes next
🤖 Any AI on the other: Claude, ChatGPT, Cursor or a local model via Ollama, all over the open Model Context Protocol (MCP)

What it does:
→ Discovers cost savings opportunities (idle VMs, unattached disks, quiet databases, unused IPs), each with an owner, a $/month estimate and a ready-to-run action
→ Raises reliability alerts on error spikes and alarms, and answers the 2 AM question: "what changed right before this?"
→ Shares a daily discoveries report: what's new, what got resolved, and the cost savings captured

On the demo account it surfaced $489.80/month in cost savings, 2 reliability alerts and 3 ownership gaps in seconds.

The part I care most about as a platform engineer is guardrails, because AI touching infrastructure needs them:
✅ read-only, least-privilege IAM
✅ secrets masked before anything reaches a model
✅ every AI action written to an audit log
✅ it suggests; humans decide

Built with Python, MCP, OpenTofu (App Runner, Lambda, EventBridge), Docker and GitHub Actions with CodeQL, Trivy, Bandit and pip-audit. Try it in 30 seconds with no cloud account: docker compose up.

⭐ github.com/balakrishnagatla/infralens
Contributions welcome: a GCP or Kubernetes provider is a great first PR.

#PlatformEngineering #MCP #AIAgents #FinOps #SRE #AWS #OpenSource #DevOps
