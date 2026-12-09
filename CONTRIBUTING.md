# Contributing to infralens

Thanks for helping! The easiest high-impact contributions:

- **A new provider** (GCP, Kubernetes, OCI, DigitalOcean, ...): subclass `infralens.providers.base.Provider`.
- **A new check** for an existing provider (e.g. unused Elastic Load Balancer listeners, idle EKS clusters, oversized DynamoDB capacity).
- **Real-world validation** of the Azure (beta) provider on your subscription.

## Rules every provider follows

1. **Read-only.** Only describe/list/get/query APIs. A PR that adds a write call will not be merged.
2. **Return the standard models** (`Finding`, `Change`); never raw SDK objects.
3. **Put the numbers in `evidence`** (sizes, ages, CPU averages, error counts) so an AI can reason about them.
4. **Fill `tags`** so owner/team/env and ignore rules work.
5. **Give a `recommendation`** a human can copy-paste.
6. **Estimate `est_monthly_cost_usd`** for cost savings opportunities, using `providers/pricing.py` (list prices; overridable).
7. **Test without real credentials**: moto for AWS, SDK-shaped fakes for others (see `tests/test_azure.py`).

## Dev loop

```bash
pip install -e ".[aws,dev]"
pytest -q
ruff check src tests demo
```

Out-of-tree plugins can register through the `infralens.providers` entry-point group:

```toml
[project.entry-points."infralens.providers"]
gcp = "infralens_gcp:GCPProvider"
```
