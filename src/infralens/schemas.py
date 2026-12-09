"""Output schemas for every MCP tool.

Each tool's return annotation is one of the models below, so the server advertises an `outputSchema` and
returns `structuredContent` next to the human-readable text. The models describe the JSON infralens has
always returned; they never rename or drop a field. Two rules keep that promise:

* Only the keys a tool actually produced are serialized (see `_Shape`), so structured output is the same
  JSON the text content carries.
* Every top-level field is optional, because a tool can instead answer `{"error": "..."}` (a refused call,
  approved fixes switched off, an unknown finding). Read `error` first; when it is absent the documented
  fields of the tool are present.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_serializer

Category = Literal["savings", "incident", "ownership"]
Severity = Literal["low", "medium", "high", "critical"]
Status = Literal["new", "open", "acknowledged", "suppressed", "resolved"]
FixStatus = Literal["pending", "running", "executed", "rejected", "failed", "expired"]


class _Shape(BaseModel):
    """Base for all output models: unknown keys are kept and only keys that were present are serialized."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    @model_serializer(mode="wrap")
    def _present_keys_only(self, handler: Any) -> dict:
        data = handler(self)
        fields = type(self).model_fields
        present = {(fields[n].alias or n) for n in self.model_fields_set if n in fields}
        present |= set(self.model_extra or {})
        return {k: v for k, v in data.items() if k in present}


class ToolOutput(_Shape):
    """Fields every tool result can carry."""

    error: str | None = Field(None, description="Set instead of the normal fields when the call was refused or "
                                                "could not be done. Explains why and what to do next.")
    hidden_by_agent_policy: int | None = Field(
        None, description="How many items the agent policy removed from this result (present only then).")


def _ex(*examples: dict) -> dict:
    return {"examples": list(examples)}


# --- findings -----------------------------------------------------------------------------------------
class FindingView(_Shape):
    """One discovery (cost savings opportunity, reliability alert or ownership gap) in the cloud-neutral format.
    The same shape for every cloud. Tracked findings (list_findings) add the lifecycle fields."""

    id: str | None = Field(None, description="Stable fingerprint; pass it to acknowledge_finding, "
                                             "suppress_finding or propose_fix.")
    cloud: str = Field(description="aws, azure, kubernetes or mock.")
    account: str = Field("default", description="Account, subscription or project id.")
    account_name: str | None = Field(None, description="Friendly account name when known (AWS Organizations).")
    region: str = Field("global", description="Cloud region, or global.")
    category: Category = Field(description="savings, incident (reliability alert) or ownership (ownership gap).")
    check: str = Field(description="Which check raised it, e.g. unattached_volume or log_error_spike.")
    resource_type: str = Field(description="Kind of resource, e.g. ebs_volume or log_group.")
    resource_id: str = Field(description="Cloud resource id or name.")
    title: str = Field(description="One-line summary.")
    severity: Severity | None = Field(None, description="low, medium, high or critical.")
    est_monthly_cost_usd: float | None = Field(
        None, description="US dollars per month you get back (list-price estimate), 0 for alerts.")
    cost_basis: str | None = Field(None, description='"list-price estimate", or "billed" when '
                                                     "billed_monthly_usd came from Cost Explorer.")
    billed_monthly_usd: float | None = Field(None, description="30-day billed cost of this resource, when known.")
    evidence: dict[str, Any] | None = Field(None, description="Check-specific facts that justify the finding.")
    recommendation: str | None = Field(None, description="Suggested fix, for a human to run. infralens never "
                                                         "applies it.")
    owner: str | None = Field(None, description="Owner from resource tags, when known.")
    team: str | None = Field(None, description="Team from resource tags, when known.")
    env: str | None = Field(None, description="Environment, e.g. prod or dev.")
    detected_at: str | None = Field(None, description="When this scan detected it (ISO 8601, UTC).")
    status: Status | None = Field(None, description="Lifecycle status (tracked findings only).")
    first_seen: str | None = Field(None, description="First scan that saw it (tracked findings only).")
    last_seen: str | None = Field(None, description="Latest scan that saw it (tracked findings only).")
    resolved_at: str | None = Field(None, description="When it stopped appearing (tracked findings only).")
    note: str | None = Field(None, description="Acknowledge note or suppress reason (tracked findings only).")


class OwnershipGap(_Shape):
    """A resource missing required tags."""

    resource_id: str = Field(description="Cloud resource id or name.")
    cloud: str = Field(description="Cloud the resource lives in.")
    account: str | None = Field(None, description="Account, subscription or project id.")
    account_name: str | None = Field(None, description="Friendly account name when known.")
    env: str | None = Field(None, description="Environment, when tagged.")
    missing: list[str] | str | None = Field(None, description="Which required tags are missing.")


class ChangeView(_Shape):
    """A write or deploy event from an audit trail."""

    cloud: str = Field(description="Cloud the event came from.")
    account: str | None = Field(None, description="Account, subscription or project id.")
    account_name: str | None = Field(None, description="Friendly account name when known.")
    region: str | None = Field(None, description="Region of the event.")
    at: str = Field(description="When it happened (ISO 8601, UTC).")
    actor: str = Field(description="Who or what did it, e.g. role/github-actions-deployer.")
    action: str = Field(description="API action, e.g. UpdateService.")
    resource: str | None = Field(None, description="Resource the action touched.")
    source: str | None = Field(None, description="cloudtrail, activity_log, ci or mock.")


class LogLine(_Shape):
    """One matching log line, secrets already masked."""

    cloud: str | None = Field(None, description="Cloud the line came from.")
    source: str | None = Field(None, description="Log group or source name.")
    region: str | None = Field(None, description="Region, when the provider reports it.")
    account: str | None = Field(None, description="Account, when the provider reports it.")
    message: str | None = Field(None, description="The log line, truncated and masked.")


# --- scan, savings, incidents -------------------------------------------------------------------------
class ScanSummary(_Shape):
    """Totals for one scan."""

    discoveries: int = Field(description="All findings.")
    reliability_alerts: int = Field(description="Reliability alerts (incidents).")
    savings_opportunities: int = Field(description="Cost savings opportunities.")
    monthly_savings_usd: float = Field(description="Sum of estimated savings, US dollars per month.")
    annual_savings_usd: float = Field(description="monthly_savings_usd x 12, rounded.")
    ownership_gaps: int = Field(description="Resources missing required tags.")
    new_since_last_scan: int = Field(description="Findings not seen in the previous scan.")
    resolved_since_last_scan: int = Field(description="Findings that went away since the previous scan.")


class ScanOutput(ToolOutput):
    """Result of a full discovery scan."""

    model_config = ConfigDict(json_schema_extra=_ex({
        "clouds": ["aws"],
        "summary": {"discoveries": 2, "reliability_alerts": 0, "savings_opportunities": 1,
                    "monthly_savings_usd": 8.0, "annual_savings_usd": 96, "ownership_gaps": 1,
                    "new_since_last_scan": 2, "resolved_since_last_scan": 0},
        "incidents": [],
        "savings": [{"id": "fnd_0a1b2c3d4e5f", "cloud": "aws", "account": "111122223333", "region": "us-east-1",
                     "category": "savings", "check": "unattached_volume", "resource_type": "ebs_volume",
                     "resource_id": "vol-0abc123", "title": "100 GB gp2 volume unattached for 30 days",
                     "severity": "medium", "est_monthly_cost_usd": 8.0, "cost_basis": "list-price estimate",
                     "recommendation": "Snapshot it, then delete the volume."}],
        "ownership": [{"resource_id": "i-0abc", "cloud": "aws", "account": "111122223333",
                       "account_name": None, "env": None, "missing": ["owner", "team"]}],
        "errors": []}))

    clouds: list[str] | None = Field(None, description="Providers that were scanned.")
    summary: ScanSummary | None = Field(None, description="Totals.")
    incidents: list[FindingView] | None = Field(None, description="Reliability alerts with suspected changes.")
    savings: list[FindingView] | None = Field(None, description="Cost savings opportunities.")
    ownership: list[OwnershipGap] | None = Field(None, description="Ownership gaps.")
    errors: list[str] | None = Field(None, description="Providers or accounts that could not be scanned, and why. "
                                                       "A failed account never fails the whole scan.")


class CostBasisSummary(_Shape):
    """How much of the savings total is billed versus estimated."""

    billed_findings: int = Field(description="Findings that carry a billed cost.")
    estimate_findings: int = Field(description="Findings that only have a list-price estimate.")
    billed_monthly_usd: float = Field(description="Sum of billed_monthly_usd over the billed findings.")
    note: str | None = Field(None, description="How to read the totals.")


class SavingsOutput(ToolOutput):
    """Cost savings opportunities, largest first."""

    model_config = ConfigDict(json_schema_extra=_ex({
        "monthly_savings_usd": 8.0, "annual_savings_usd": 96, "by_team": {"unowned": 8.0},
        "cost_basis": {"billed_findings": 0, "estimate_findings": 1, "billed_monthly_usd": 0.0,
                       "note": "monthly_savings_usd sums est_monthly_cost_usd (list-price estimates)."},
        "findings": [{"id": "fnd_0a1b2c3d4e5f", "cloud": "aws", "account": "111122223333",
                      "region": "us-east-1", "category": "savings", "check": "unattached_volume",
                      "resource_type": "ebs_volume", "resource_id": "vol-0abc123",
                      "title": "100 GB gp2 volume unattached for 30 days", "severity": "medium",
                      "est_monthly_cost_usd": 8.0, "cost_basis": "list-price estimate"}],
        "errors": []}))

    monthly_savings_usd: float | None = Field(None, description="Sum of estimated savings, US dollars per month.")
    annual_savings_usd: float | None = Field(None, description="monthly_savings_usd x 12, rounded.")
    by_team: dict[str, float] | None = Field(None, description="Monthly savings per team; unowned for no team.")
    cost_basis: CostBasisSummary | None = Field(None, description="Billed versus estimated split.")
    findings: list[FindingView] | None = Field(None, description="Opportunities, largest first.")
    errors: list[str] | None = Field(None, description="Providers or accounts that could not be scanned.")


class IncidentsOutput(ToolOutput):
    """Reliability alerts."""

    model_config = ConfigDict(json_schema_extra=_ex({
        "incidents": [{"id": "fnd_8d546627c31f", "cloud": "aws", "account": "111122223333",
                       "region": "us-east-1", "category": "incident", "check": "log_error_spike",
                       "resource_type": "log_group", "resource_id": "/ecs/payment-api",
                       "title": "payment-api errors up 14.2x in the last 60 min", "severity": "critical",
                       "evidence": {"ratio": 14.2, "suspected_changes": []}}],
        "errors": []}))

    incidents: list[FindingView] | None = Field(None, description="Alerts; evidence.suspected_changes lists the "
                                                                  "deploys and writes shortly before each.")
    errors: list[str] | None = Field(None, description="Providers or accounts that could not be scanned.")


class ChangesOutput(ToolOutput):
    """Recent write and deploy events."""

    model_config = ConfigDict(json_schema_extra=_ex({
        "hours": 6, "count": 1,
        "changes": [{"cloud": "aws", "account": "111122223333", "region": "us-east-1",
                     "at": "2026-12-09T13:50:31Z", "actor": "role/github-actions-deployer",
                     "action": "UpdateService", "resource": "ecs/prod/payment-api", "source": "cloudtrail"}]}))

    hours: int | None = Field(None, description="Look-back window used.")
    count: int | None = Field(None, description="Events found (changes holds at most 100).")
    changes: list[ChangeView] | None = Field(None, description="Events, newest first.")


class LogSearchOutput(ToolOutput):
    """Matching log lines."""

    model_config = ConfigDict(json_schema_extra=_ex({
        "query": "timeout", "minutes": 60, "count": 1,
        "lines": [{"cloud": "aws", "source": "/ecs/payment-api", "region": "us-east-1",
                   "message": "ERROR POST /v1/charge 503 upstream timeout"}]}))

    query: str | None = Field(None, description="The search text used.")
    minutes: int | None = Field(None, description="Look-back window used.")
    count: int | None = Field(None, description="Lines returned.")
    lines: list[LogLine] | None = Field(None, description="Matching lines with their source.")


class FindingsListOutput(ToolOutput):
    """Findings tracked from previous scans."""

    model_config = ConfigDict(json_schema_extra=_ex({
        "count": 1,
        "findings": [{"id": "fnd_0a1b2c3d4e5f", "cloud": "aws", "account": "111122223333", "region": "us-east-1",
                      "category": "savings", "check": "unattached_volume", "resource_type": "ebs_volume",
                      "resource_id": "vol-0abc123", "title": "100 GB gp2 volume unattached for 30 days",
                      "severity": "medium", "est_monthly_cost_usd": 8.0, "status": "open",
                      "first_seen": "2026-12-01T08:00:00+00:00", "last_seen": "2026-12-09T08:00:00+00:00",
                      "resolved_at": None, "note": None}]}))

    count: int | None = Field(None, description="Findings matching the filter (findings holds at most 200).")
    findings: list[FindingView] | None = Field(None, description="Tracked findings with lifecycle fields.")


# --- triage -------------------------------------------------------------------------------------------
class AcknowledgeOutput(ToolOutput):
    """Whether a finding was acknowledged."""

    model_config = ConfigDict(json_schema_extra=_ex({"finding_id": "fnd_0a1b2c3d4e5f", "acknowledged": True}))

    finding_id: str | None = Field(None, description="The finding id that was sent.")
    acknowledged: bool | None = Field(None, description="False when no such finding exists.")


class SuppressOutput(ToolOutput):
    """Whether a finding was suppressed."""

    model_config = ConfigDict(json_schema_extra=_ex({"finding_id": "fnd_0a1b2c3d4e5f", "suppressed": True}))

    finding_id: str | None = Field(None, description="The finding id that was sent.")
    suppressed: bool | None = Field(None, description="False when no such finding exists.")


class BasisBucket(_Shape):
    """Findings and dollars for one cost basis."""

    findings: int = Field(description="Open findings on this basis.")
    monthly_usd: float = Field(description="US dollars per month.")


class BasisSplit(_Shape):
    """Open savings split by billed versus list-price estimate."""

    billed: BasisBucket | None = Field(None, description="Findings with a billed cost (Cost Explorer, 30 days).")
    list_price_estimate: BasisBucket | None = Field(None, alias="list-price estimate",
                                                    description="Findings with only a list-price estimate.")
    total_monthly_usd: float | None = Field(None, description="Billed plus estimated dollars per month.")
    note: str | None = Field(None, description="How to read the split.")


class SavingsReportOutput(ToolOutput):
    """Proof of value from infralens's own store."""

    model_config = ConfigDict(json_schema_extra=_ex({
        "realised_monthly_savings_usd": 8.0, "realised_annual_savings_usd": 96.0,
        "captured_savings_findings": 1, "open_monthly_savings_usd": 40.0,
        "open_monthly_savings_by_basis": {"billed": {"findings": 0, "monthly_usd": 0.0},
                                          "list-price estimate": {"findings": 2, "monthly_usd": 40.0},
                                          "total_monthly_usd": 40.0},
        "incidents_detected_total": 3, "scans_run": 12, "as_of": "2026-12-09T08:32:31"}))

    realised_monthly_savings_usd: float | None = Field(None, description="Monthly cost of savings findings that "
                                                                         "were resolved.")
    realised_annual_savings_usd: float | None = Field(None, description="realised_monthly_savings_usd x 12.")
    captured_savings_findings: int | None = Field(None, description="How many savings findings were resolved.")
    open_monthly_savings_usd: float | None = Field(None, description="Still-available savings, list-price estimate.")
    open_monthly_savings_by_basis: BasisSplit | None = Field(None, description="Open savings, billed versus estimated.")
    incidents_detected_total: int | None = Field(None, description="Reliability alerts ever raised.")
    scans_run: int | None = Field(None, description="Scans recorded in the store.")
    as_of: str | None = Field(None, description="When this report was computed.")


# --- costs --------------------------------------------------------------------------------------------
class ServiceCost(_Shape):
    """Billed cost of one service."""

    service: str = Field(description="Cloud service name as billed.")
    usd: float = Field(description="Billed US dollars over the period.")
    share_percent: float | None = Field(None, description="Share of the total, 0 to 100.")


class CostPeriod(_Shape):
    """The days a cost total covers."""

    start: str = Field(description="First day (YYYY-MM-DD).")
    end: str = Field(description="Last day (YYYY-MM-DD).")
    days: int = Field(description="Number of days.")


class AccountCost(_Shape):
    """Billed cost of one account."""

    cloud: str | None = Field(None, description="Cloud name.")
    account: str | None = Field(None, description="Account id.")
    account_name: str | None = Field(None, description="Friendly account name when known.")
    as_of: str | None = Field(None, description="When the cached data was fetched.")
    stale: bool | None = Field(None, description="True when the cache is older than 48 hours.")
    currency: str | None = Field(None, description="Currency code, e.g. USD.")
    period: CostPeriod | None = Field(None, description="Days covered.")
    total: float | None = Field(None, description="Billed total for the account.")
    services: list[ServiceCost] | None = Field(None, description="Per-service billed cost, largest first.")
    notes: list[str] | None = Field(None, description="Caveats from the provider.")
    mock: bool | None = Field(None, description="True for demo data, not a real bill.")


class AccountShare(_Shape):
    """One account's slice of the billed total (group_by account)."""

    account: str = Field(description="Account id.")
    account_name: str | None = Field(None, description="Friendly name, or the id when unknown.")
    usd: float = Field(description="Billed US dollars over the period.")
    share_percent: float | None = Field(None, description="Share of the total, 0 to 100.")


class CloudCostsOutput(ToolOutput):
    """Billed cloud costs from AWS Cost Explorer (cached)."""

    model_config = ConfigDict(json_schema_extra=_ex({
        "group_by": "service", "source": "AWS Cost Explorer", "as_of": "2026-12-09T06:00:00+00:00",
        "stale": False, "currency": "USD", "period": {"start": "2026-11-10", "end": "2026-12-09", "days": 30},
        "total": 1200.5,
        "services": [{"service": "Amazon Elastic Compute Cloud - Compute", "usd": 800.25, "share_percent": 66.7}],
        "accounts": [], "notes": [], "basis": "billed (AWS UnblendedCost); not a list-price estimate",
        "cost_per_api_request_usd": 0.01, "message": None, "enabled": True}))

    group_by: Literal["service", "account"] | None = Field(None, description="Grouping that was asked for.")
    source: str | None = Field(None, description="Where the numbers come from.")
    as_of: str | None = Field(None, description="Oldest fetch time across accounts; null if nothing cached.")
    stale: bool | None = Field(None, description="True when any account's cache is older than 48 hours.")
    currency: str | None = Field(None, description="Currency code.")
    period: CostPeriod | None = Field(None, description="Days covered; null if nothing cached.")
    total: float | None = Field(None, description="Billed total over the period; null if nothing cached.")
    services: list[ServiceCost] | None = Field(None, description="Billed cost per service, all accounts merged.")
    accounts: list[AccountCost] | None = Field(None, description="Per-account detail.")
    by_account: list[AccountShare] | None = Field(None, description="Billed total per account (group_by "
                                                                    "account only).")
    notes: list[str] | None = Field(None, description="Caveats.")
    basis: str | None = Field(None, description="What kind of number this is.")
    cost_per_api_request_usd: float | None = Field(None, description="What each Cost Explorer request costs.")
    message: str | None = Field(None, description="Why there is no data, or a caveat; null otherwise.")
    enabled: bool | None = Field(None, description="Whether Cost Explorer is turned on and fetched.")


# --- providers, exit report ---------------------------------------------------------------------------
class ProvidersOutput(ToolOutput):
    """Provider plugins."""

    model_config = ConfigDict(json_schema_extra=_ex({"installed": ["aws", "azure", "kubernetes", "mock"],
                                                     "enabled": ["aws"]}))

    installed: list[str] | None = Field(None, description="Provider plugins that are installed.")
    enabled: list[str] | None = Field(None, description="Providers enabled by policy; use these names in "
                                                        "the providers argument.")


class ServiceGroup(_Shape):
    """A group of resources of one kind and portability tier."""

    service: str = Field(description="Service or resource kind, e.g. dynamodb_table.")
    tier: Literal["portable", "moderate", "specific"] = Field(description="How hard it is to move.")
    count: int = Field(description="Number of resources.")
    data_gb: float = Field(description="Data volume in GB.")
    becomes: str = Field(description="What it would become elsewhere.")
    examples: list[str] = Field(description="Up to a few example resource names.")


class ExitReportOutput(ToolOutput):
    """How locked in an account is and what leaving would cost."""

    model_config = ConfigDict(json_schema_extra=_ex({
        "lock_in_score": 41, "level": "medium", "resources": 16,
        "by_tier": {"portable": 9, "moderate": 1, "specific": 6}, "data_gb": 9385.0,
        "egress_list_price_usd": 835.65,
        "hardest_to_move": [{"service": "dynamodb_table", "tier": "specific", "count": 1, "data_gb": 35.0,
                             "becomes": "Cassandra/ScyllaDB or a relational model", "examples": ["sessions"]}],
        "portable": [{"service": "s3_bucket", "tier": "portable", "count": 2, "data_gb": 8000.0,
                      "becomes": "Any S3-compatible object store", "examples": ["acme-assets"]}],
        "notes": [], "egress_note": "List price for moving the data out once, after the free 100 GB."}))

    lock_in_score: int | None = Field(None, description="0 (free to leave) to 100 (deeply locked in).")
    level: str | None = Field(None, description="low, medium or high.")
    resources: int | None = Field(None, description="Resources inventoried.")
    by_tier: dict[str, int] | None = Field(None, description="Resource count per tier: portable, moderate, "
                                                             "specific.")
    data_gb: float | None = Field(None, description="Total data volume in GB.")
    egress_list_price_usd: float | None = Field(None, description="One-time egress estimate at list price.")
    hardest_to_move: list[ServiceGroup] | None = Field(None, description="Up to 10 non-portable groups.")
    portable: list[ServiceGroup] | None = Field(None, description="Portable groups.")
    notes: list[str] | None = Field(None, description="Inventory problems, per provider.")
    egress_note: str | None = Field(None, description="How the egress estimate is computed.")


# --- fixes --------------------------------------------------------------------------------------------
class FixProposal(_Shape):
    """An approved-fix proposal and what happened to it."""

    id: str = Field(description="Proposal id, e.g. fix-3f9a1c2b7e.")
    finding_id: str | None = Field(None, description="The finding it fixes.")
    action: str | None = Field(None, description="The AWS action that would run once approved.")
    description: str | None = Field(None, description="Plain-language description of the change.")
    cloud: str | None = Field(None, description="Cloud name.")
    account: str | None = Field(None, description="Account id.")
    region: str | None = Field(None, description="Region.")
    resource_id: str | None = Field(None, description="Resource that would change.")
    monthly_savings_usd: float | None = Field(None, description="Estimated savings per month.")
    status: FixStatus | None = Field(None, description="Where the proposal stands.")
    proposed_by: str | None = Field(None, description="Agent or key that proposed it.")
    created: str | None = Field(None, description="When it was proposed (ISO 8601).")
    expires: str | None = Field(None, description="When an undecided proposal expires.")
    result: Any | None = Field(None, description="Outcome details once executed or failed.")


class ProposeFixOutput(ToolOutput):
    """A proposal waiting for a person's approval."""

    model_config = ConfigDict(json_schema_extra=_ex({
        "fix": {"id": "fix-3f9a1c2b7e", "finding_id": "fnd_0a1b2c3d4e5f", "action": "ec2:ReleaseAddress",
                "description": "Release Elastic IP eipalloc-0abc", "cloud": "aws", "account": "111122223333",
                "region": "us-east-1", "resource_id": "eipalloc-0abc", "monthly_savings_usd": 3.65,
                "status": "pending", "proposed_by": "claude-desktop", "created": "2026-12-09T08:00:00+00:00",
                "expires": "2026-12-10T08:00:00+00:00", "result": None},
        "status": "waiting for a person to approve", "approve_with": "Slack"}))

    fix: FixProposal | None = Field(None, description="The proposal.")
    status: str | None = Field(None, description="Always says it is waiting for a person to approve.")
    approve_with: str | None = Field(None, description='"Slack", or the CLI command a person runs to approve.')


class FixesOutput(ToolOutput):
    """Fix proposals."""

    model_config = ConfigDict(json_schema_extra=_ex({"count": 0, "fixes": []}))

    count: int | None = Field(None, description="Proposals matching the filter.")
    fixes: list[FixProposal] | None = Field(None, description="Proposals, newest first.")


# --- service context ----------------------------------------------------------------------------------
class Attributed(_Shape):
    """A value with where it came from and how fresh it is."""

    value: str | None = Field(None, description="The value, or null when unknown.")
    source: str | None = Field(None, description="Where it came from: a catalog file or resource tags.")
    as_of: str | None = Field(None, description="When that source was last updated.")


class Source(_Shape):
    """A data source consulted, with its age."""

    source: str = Field(description="File path or store name.")
    as_of: str | None = Field(None, description="When it was last updated.")
    stale: bool | None = Field(None, description="True when older than the configured staleness limit.")


class ContextFinding(_Shape):
    """An open finding as shown in service context."""

    id: str | None = Field(None, description="Finding id.")
    category: Category | None = Field(None, description="Kind of finding.")
    check: str | None = Field(None, description="Check that raised it.")
    severity: Severity | None = Field(None, description="Severity.")
    status: Status | None = Field(None, description="Lifecycle status.")
    title: str | None = Field(None, description="One-line summary.")
    resource_id: str | None = Field(None, description="Resource id.")
    resource_type: str | None = Field(None, description="Resource kind.")
    est_monthly_cost_usd: float | None = Field(None, description="Estimated savings per month.")
    owner: str | None = Field(None, description="Owner.")
    team: str | None = Field(None, description="Team.")
    env: str | None = Field(None, description="Environment.")
    cloud: str | None = Field(None, description="Cloud.")
    first_seen: str | None = Field(None, description="First seen.")
    last_seen: str | None = Field(None, description="Last seen.")
    recommendation: str | None = Field(None, description="Suggested fix.")
    source: str | None = Field(None, description="Always the infralens store.")
    as_of: str | None = Field(None, description="Freshness of the data.")
    runbooks: list[str] | None = Field(None, description="Paths of runbooks matching this check.")


class Runbook(_Shape):
    """A runbook matched to the service."""

    title: str = Field(description="Runbook title.")
    path: str = Field(description="File path.")
    matched_by: list[str] | None = Field(None, description="Why it matched.")
    excerpt: str | None = Field(None, description="Start of the runbook, secrets masked.")
    as_of: str | None = Field(None, description="When the file was last modified.")


class ServiceSavings(_Shape):
    """Savings for one service."""

    available_monthly_usd: float = Field(description="Open savings per month.")
    captured_monthly_usd: float = Field(description="Savings already captured per month.")
    resolved_count: int = Field(description="Savings findings resolved.")


class ServiceContextOutput(ToolOutput):
    """Everything known about one service."""

    model_config = ConfigDict(json_schema_extra=_ex({
        "service": "payment-api", "found_in_catalog": True, "description": "Card payments API",
        "owner": {"value": "group:payments", "source": "catalog-info.yaml", "as_of": "2026-12-08T15:17:17+00:00"},
        "system": "checkout", "lifecycle": "production", "selector": {"service": "payment-api"},
        "resources": ["/ecs/payment-api"], "findings": [],
        "savings": {"available_monthly_usd": 0, "captured_monthly_usd": 0, "resolved_count": 0},
        "incidents_last_30d": 2, "runbooks": [],
        "sources": [{"source": "infralens store", "as_of": "2026-12-09T08:00:00+00:00", "stale": False}],
        "notes": []}))

    service: str | None = Field(None, description="Service name.")
    found_in_catalog: bool | None = Field(None, description="Whether the catalog lists it.")
    description: str | None = Field(None, description="Catalog description.")
    owner: Attributed | None = Field(None, description="Owner with source and as-of time.")
    system: str | None = Field(None, description="Catalog system.")
    lifecycle: str | None = Field(None, description="Catalog lifecycle.")
    selector: dict[str, str] | None = Field(None, description="Tags that tie resources to the service.")
    resources: list[str] | None = Field(None, description="Resource ids that belong to it.")
    findings: list[ContextFinding] | None = Field(None, description="Open findings.")
    savings: ServiceSavings | None = Field(None, description="Savings available and captured.")
    incidents_last_30d: int | None = Field(None, description="Reliability alerts first seen in 30 days.")
    runbooks: list[Runbook] | None = Field(None, description="Matching runbooks.")
    sources: list[Source] | None = Field(None, description="Where each part came from, with age. Cite them.")
    notes: list[str] | None = Field(None, description="Gaps, e.g. no owner found.")


class ServiceEntry(_Shape):
    """One service in the listing."""

    service: str = Field(description="Service name.")
    in_catalog: bool | None = Field(None, description="Whether the catalog lists it.")
    owner: str | None = Field(None, description="Owner, when known.")
    owner_source: str | None = Field(None, description="Where the owner came from.")
    open_findings: int | None = Field(None, description="Open findings for it.")


class ServicesOutput(ToolOutput):
    """Known services."""

    model_config = ConfigDict(json_schema_extra=_ex({
        "count": 1, "services": [{"service": "payment-api", "in_catalog": True, "owner": "group:payments",
                                  "owner_source": "catalog-info.yaml", "open_findings": 2}]}))

    count: int | None = Field(None, description="Services listed.")
    services: list[ServiceEntry] | None = Field(None, description="Services with owner and open findings.")


class WhoOwnsOutput(ToolOutput):
    """Owner of one resource."""

    model_config = ConfigDict(json_schema_extra=_ex({
        "resource_id": "vol-0abc123", "found": True,
        "owner": {"value": "sam", "source": "resource tags", "as_of": "2026-12-09T08:00:00+00:00"},
        "team": {"value": "ml", "source": "resource tags", "as_of": "2026-12-09T08:00:00+00:00"},
        "env": "dev", "services": [],
        "sources": [{"source": "infralens store", "as_of": "2026-12-09T08:00:00+00:00"}], "notes": []}))

    resource_id: str | None = Field(None, description="The resource id that was asked about.")
    found: bool | None = Field(None, description="False when no finding mentions it (run scan first).")
    message: str | None = Field(None, description="Explains why nothing was found.")
    owner: Attributed | None = Field(None, description="Owner with source and as-of time.")
    team: Attributed | None = Field(None, description="Team with source and as-of time.")
    env: str | None = Field(None, description="Environment.")
    services: list[dict[str, Any]] | None = Field(None, description="Catalog services it belongs to, each with "
                                                                    "owner, source and as_of.")
    sources: list[dict[str, Any]] | None = Field(None, description="Data sources used, with as_of.")
    notes: list[str] | None = Field(None, description="Gaps, e.g. no owner tag.")
