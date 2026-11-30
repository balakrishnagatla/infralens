# LinkedIn launch post

Image: `docs/images/linkedin-hero.png` (1200×1200). Updated for v0.2.0 (PyPI + GHCR release, shared read-only
IAM module). Post the main text, then put the links in the first comment (LinkedIn shows posts with links less).

---

AI agents are getting access to production. The question every platform team should ask first: what are they allowed to touch?

I built infralens to answer that: an open-source MCP server that lets any AI agent look after any cloud, safely. v0.2.0 is out today. 👇

Every platform team has two opportunities hiding in plain sight:
💰 cloud cost savings waiting to be captured
🛡️ reliability issues you could catch before customers notice

infralens is a vendor-neutral platform layer:
🔌 Any cloud on one side: AWS, Kubernetes, and Azure in beta
🤖 Any AI on the other: Claude, ChatGPT, Cursor or a local model, all over the open Model Context Protocol (MCP)

What it does:
→ Discovers cost savings opportunities (idle VMs, unattached disks, quiet databases, unused IPs, unmounted Kubernetes volumes), each with an owner, a $/month estimate and a ready-to-run action
→ Raises reliability alerts (error spikes, alarms, crash loops, OOM kills) and answers the 2 AM question: "what changed right before this?"
→ Shares a daily discoveries report: what's new, what got resolved, and the cost savings captured

I tested it on real infrastructure, not just mocks:
✅ Real AWS account: planted 5 issues, it found 5/5. After cleanup it reported $5.25/month in cost savings captured
✅ Real Kubernetes cluster on every PR: 7/7 discoveries using only a read-only role
The real account also caught 2 bugs simulated data never would, like CloudShell heartbeats posing as a "likely cause". Both fixed, with regression tests.

Guardrails, because AI touching infrastructure needs them:
✅ read-only IAM and RBAC, with an explicit deny on reading your data (S3 objects, secret values, database rows), shipped as a reusable OpenTofu module: infralens-modules
✅ secrets masked before anything reaches a model
✅ every AI action written to an audit log
✅ it suggests; humans decide

Try it in one line, no cloud account needed:
pip install "infralens-mcp[aws]" && infralens scan

Or run the MCP server as a container: ghcr.io/balakrishnagatla/infralens

Built with Python, MCP, OpenTofu, Docker and GitHub Actions (CodeQL, Trivy, Bandit, pip-audit). Every release is published automatically with trusted publishing, so no secrets are stored anywhere.

If you run a platform or SRE team, I'd love your feedback: what would you need before letting an AI agent near your cloud?

Contributions welcome: a GCP provider is a great first PR.

#PlatformEngineering #MCP #AIAgents #FinOps #SRE #AWS #Kubernetes #OpenSource

---

**First comment (links):**

⭐ Code: github.com/balakrishnagatla/infralens
📦 PyPI: pypi.org/project/infralens-mcp
🧱 Read-only IAM module (OpenTofu): github.com/balakrishnagatla/infralens-modules
📖 Docs: github.com/balakrishnagatla/infralens/wiki
