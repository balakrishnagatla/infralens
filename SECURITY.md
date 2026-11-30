# Security policy

infralens is designed to be **read-only** against your cloud accounts and to keep secrets away from AI models.
We take reports about either promise seriously.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead:
**Security → Report a vulnerability** on this repository. You'll get an acknowledgement within 3 business
days and a status update within 7 days.

Especially in scope:
- any code path that can **change** cloud resources without a person approving it, or outside the three approved-fix actions
- an agent approving its own fix, a forged or replayed Slack approval, or a fix running twice
- secrets (keys, tokens, passwords, connection strings) reaching an LLM, a report, or the audit log unmasked
- bypassing the HTTP key check or OAuth token validation, a read-scope caller changing state, or the server starting without a key
- an agent policy rule being bypassed (a denied tool running, a hidden environment's findings being returned or changed)
- forging, editing or removing audit records without `infralens audit verify` noticing
- IAM permissions in the `aws-readonly-role` module (infralens-modules) broader than the code needs

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | ✅ |

## How the project protects itself

- CodeQL, Bandit, pip-audit and a Trivy container scan run on every pull request
- Dependabot keeps Python packages, GitHub Actions and the base image current
- `main` is protected: pull requests and passing checks are required
- Container runs as a non-root user; local demo ports bind to `127.0.0.1` only
