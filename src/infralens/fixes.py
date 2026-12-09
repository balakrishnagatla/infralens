"""Approved fixes: an agent proposes, a person approves, a bounded executor acts.

infralens stays read-only unless you turn this on (INFRALENS_FIXES=1) AND give it separate remediation
credentials (INFRALENS_FIX_ROLE_ARN, ideally the aws-remediation-role module, or INFRALENS_FIX_PROFILE).

- Agents can only *propose* (MCP tool `propose_fix`). There is no MCP tool to approve.
- People approve in Slack (signed, allow-listed users) or with `infralens fixes approve <id>`.
- A proposal expires after 24 hours. Before acting, the executor re-checks the resource is still in the state
  the finding described and is not tagged `infralens-protect=true`.
- Every proposal, decision and result goes into the audit log.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import time
import urllib.request
from collections.abc import Callable
from datetime import timedelta
from typing import Any

from .models import utcnow
from .providers.pricing import gp2_baseline_iops, gp3_extra_iops
from .safety import write_audit
from .store import default_db

TTL = timedelta(hours=24)
PROTECT_TAG = "infralens-protect"

# finding check -> (action, human description)
CATALOG: dict[str, tuple[str, str]] = {
    "unassociated_ip": ("release_ip", "Release the unused Elastic IP {rid}"),
    "unattached_volume": ("snapshot_and_delete_volume", "Snapshot, then delete the unattached volume {rid}"),
    "idle_instance": ("stop_instance", "Stop the idle instance {rid} (it can be started again)"),
    "gp2_to_gp3": ("gp2_to_gp3", "Change the gp2 volume {rid} to gp3 (online, no detach, can be changed back)"),
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS fixes (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL,
  action TEXT NOT NULL,
  description TEXT NOT NULL,
  cloud TEXT NOT NULL,
  account TEXT,
  region TEXT,
  resource_id TEXT NOT NULL,
  monthly_savings_usd REAL NOT NULL DEFAULT 0,
  status TEXT NOT NULL,
  proposed_by TEXT,
  created TEXT NOT NULL,
  expires TEXT NOT NULL,
  decided_by TEXT,
  decided_via TEXT,
  decided_at TEXT,
  result TEXT
);
"""


class FixError(Exception):
    pass


def enabled() -> bool:
    return os.environ.get("INFRALENS_FIXES") == "1"


class Fixes:
    def __init__(self, path: str | None = None):
        self.db = sqlite3.connect(str(path or default_db()))
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    # -- proposals -----------------------------------------------------------
    def propose(self, finding: dict[str, Any], proposed_by: str) -> dict[str, Any]:
        check, rid = finding.get("check"), finding.get("resource_id")
        if check not in CATALOG or finding.get("cloud") != "aws":
            raise FixError(f"No approved fix exists for '{check}' on {finding.get('cloud')}. "
                           "Give the person the recommended command instead.")
        if finding.get("status") in ("resolved", "suppressed"):
            raise FixError(f"Finding is {finding['status']}; nothing to fix.")
        self.expire()
        open_row = self.db.execute("SELECT id FROM fixes WHERE finding_id=? AND status='pending'",
                                   (finding["id"],)).fetchone()
        if open_row:
            return self.get(open_row["id"])
        action, desc = CATALOG[check]
        now = utcnow()
        fid = "fix-" + hashlib.sha256(f"{finding['id']}{now.isoformat()}".encode()).hexdigest()[:10]
        self.db.execute(
            "INSERT INTO fixes (id, finding_id, action, description, cloud, account, region, resource_id, "
            "monthly_savings_usd, status, proposed_by, created, expires) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (fid, finding["id"], action, desc.format(rid=rid), "aws", finding.get("account"),
             finding.get("region"), rid, float(finding.get("est_monthly_cost_usd") or 0), "pending",
             proposed_by, now.isoformat(), (now + TTL).isoformat()))
        self.db.commit()
        return self.get(fid)

    def get(self, fid: str) -> dict[str, Any]:
        row = self.db.execute("SELECT * FROM fixes WHERE id=?", (fid,)).fetchone()
        if not row:
            raise FixError(f"No fix proposal {fid}.")
        d = dict(row)
        d["result"] = json.loads(d["result"]) if d.get("result") else None
        return d

    def list(self, status: str | None = None) -> list[dict[str, Any]]:
        self.expire()
        sql, args = "SELECT id FROM fixes", []
        if status:
            sql += " WHERE status=?"
            args.append(status)
        return [self.get(r["id"]) for r in self.db.execute(sql + " ORDER BY created DESC", args).fetchall()]

    def expire(self) -> int:
        cur = self.db.execute("UPDATE fixes SET status='expired' WHERE status='pending' AND expires < ?",
                              (utcnow().isoformat(),))
        self.db.commit()
        return cur.rowcount

    # -- decisions -----------------------------------------------------------
    def decide(self, fid: str, approve: bool, by: str, via: str,
               executor: Callable[[dict[str, Any]], dict[str, Any]] | None = None) -> dict[str, Any]:
        self.expire()
        fix = self.get(fid)
        if fix["status"] != "pending":
            raise FixError(f"{fid} is {fix['status']}, not pending.")
        now = utcnow().isoformat()
        if not approve:
            self._finish(fid, "rejected", by, via, now, {"rejected": True})
        else:
            # Claim it first, so two approvers clicking at once can't both run it.
            cur = self.db.execute("UPDATE fixes SET status='running', decided_by=?, decided_via=?, decided_at=? "
                                  "WHERE id=? AND status='pending'", (by, via, now, fid))
            self.db.commit()
            if cur.rowcount != 1:
                raise FixError(f"{fid} was already decided.")
            try:
                result = (executor or aws_executor())(fix)
                self._finish(fid, "executed", by, via, now, result)
            except Exception as exc:  # noqa: BLE001 - record any failure
                self._finish(fid, "failed", by, via, now, {"error": str(exc)})
        out = self.get(fid)
        write_audit({"tool": "fix_decision", "actor": by, "transport": via, "scope": "approver",
                     "args": {"fix_id": fid, "action": fix["action"], "resource_id": fix["resource_id"]},
                     "ok": out["status"] in ("executed", "rejected"), "decision": out["status"],
                     "result": out["result"]})
        return out

    def _finish(self, fid, status, by, via, at, result) -> None:
        self.db.execute("UPDATE fixes SET status=?, decided_by=?, decided_via=?, decided_at=?, result=? WHERE id=?",
                        (status, by, via, at, json.dumps(result, default=str), fid))
        self.db.commit()


# --- executor -----------------------------------------------------------------------------------------
def fix_session():
    """Separate credentials for writes. Never the read-only scan credentials by accident."""
    import boto3

    role = os.environ.get("INFRALENS_FIX_ROLE_ARN")
    profile = os.environ.get("INFRALENS_FIX_PROFILE")
    if role:
        kw: dict[str, Any] = {"RoleArn": role, "RoleSessionName": "infralens-fix", "DurationSeconds": 900}
        if os.environ.get("INFRALENS_FIX_EXTERNAL_ID"):
            kw["ExternalId"] = os.environ["INFRALENS_FIX_EXTERNAL_ID"]
        c = boto3.client("sts").assume_role(**kw)["Credentials"]
        return boto3.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                             aws_session_token=c["SessionToken"])
    if profile:
        return boto3.Session(profile_name=profile)
    raise FixError("No remediation credentials: set INFRALENS_FIX_ROLE_ARN (see the aws-remediation-role module) "
                   "or INFRALENS_FIX_PROFILE.")


def _protected(tags: list[dict] | None) -> bool:
    return any(t.get("Key") == PROTECT_TAG and str(t.get("Value", "")).lower() == "true" for t in tags or [])


def aws_executor(session=None) -> Callable[[dict[str, Any]], dict[str, Any]]:
    def run(fix: dict[str, Any]) -> dict[str, Any]:
        sess = session or fix_session()
        # Fixes run with the remediation role of ONE account. A finding from another account (multi-account
        # scans) must never be applied here, where the same resource id could mean something else.
        acct = sess.client("sts", region_name=fix["region"]).get_caller_identity()["Account"]
        if fix.get("account") and fix["account"] != acct:
            raise FixError(f"This fix is for account {fix['account']} but the remediation role is in account "
                           f"{acct}. Fixes only run in the account the remediation role belongs to; use the "
                           "recommended command in the right account instead.")
        ec2 = sess.client("ec2", region_name=fix["region"])
        rid, action = fix["resource_id"], fix["action"]
        if action == "release_ip":
            addrs = ec2.describe_addresses(AllocationIds=[rid])["Addresses"]
            a = addrs[0]
            if a.get("AssociationId") or a.get("InstanceId") or a.get("NetworkInterfaceId"):
                raise FixError("The IP is associated now; not releasing it.")
            if _protected(a.get("Tags")):
                raise FixError(f"Tagged {PROTECT_TAG}=true; not releasing it.")
            ec2.release_address(AllocationId=rid)
            return {"released": rid, "public_ip": a.get("PublicIp")}
        if action == "snapshot_and_delete_volume":
            v = ec2.describe_volumes(VolumeIds=[rid])["Volumes"][0]
            if v.get("State") != "available" or v.get("Attachments"):
                raise FixError(f"The volume is {v.get('State')} now; not deleting it.")
            if _protected(v.get("Tags")):
                raise FixError(f"Tagged {PROTECT_TAG}=true; not deleting it.")
            snap = ec2.create_snapshot(
                VolumeId=rid, Description=f"infralens {fix['id']}: before deleting {rid}",
                TagSpecifications=[{"ResourceType": "snapshot",
                                    "Tags": [{"Key": "infralens-fix", "Value": fix["id"]}]}])
            ec2.get_waiter("snapshot_completed").wait(SnapshotIds=[snap["SnapshotId"]],
                                                      WaiterConfig={"Delay": 15, "MaxAttempts": 40})
            ec2.delete_volume(VolumeId=rid)
            return {"deleted": rid, "snapshot": snap["SnapshotId"]}
        if action == "stop_instance":
            inst = ec2.describe_instances(InstanceIds=[rid])["Reservations"][0]["Instances"][0]
            if inst["State"]["Name"] != "running":
                raise FixError(f"The instance is {inst['State']['Name']} now; not stopping it.")
            if _protected(inst.get("Tags")):
                raise FixError(f"Tagged {PROTECT_TAG}=true; not stopping it.")
            ec2.stop_instances(InstanceIds=[rid])
            return {"stopped": rid}
        if action == "gp2_to_gp3":
            v = ec2.describe_volumes(VolumeIds=[rid])["Volumes"][0]
            if v.get("VolumeType") != "gp2":
                raise FixError(f"The volume is {v.get('VolumeType')} now, not gp2; not changing it.")
            if v.get("State") not in ("in-use", "available"):
                raise FixError(f"The volume is {v.get('State')} now; not changing it.")
            if _protected(v.get("Tags")):
                raise FixError(f"Tagged {PROTECT_TAG}=true; not changing it.")
            # Keep the IOPS the volume earned as gp2 (3 per GiB); gp3 includes 3,000, so only big volumes need extra.
            iops = gp2_baseline_iops(v["Size"])
            kw: dict[str, Any] = {"Iops": iops} if gp3_extra_iops(v["Size"]) else {}
            ec2.modify_volume(VolumeId=rid, VolumeType="gp3", **kw)
            return {"modified": rid, "from": "gp2", "to": "gp3", "size_gb": v["Size"], **kw}
        raise FixError(f"Unknown action {action}.")

    return run


# --- Slack ----------------------------------------------------------------------------------------------
def slack_message(fix: dict[str, Any]) -> dict[str, Any]:
    text = (f"*infralens proposes a fix* (`{fix['id']}`, proposed by {fix.get('proposed_by') or 'an agent'})\n"
            f"{fix['description']} in {fix.get('region')}. Saves about ${fix['monthly_savings_usd']:,.2f}/month.\n"
            f"Expires {fix['expires'][:16].replace('T', ' ')} UTC. Or run `infralens fixes approve {fix['id']}`.")
    return {"text": text, "blocks": [
        {"type": "section", "text": {"type": "mrkdwn", "text": text}},
        {"type": "actions", "elements": [
            {"type": "button", "style": "primary", "action_id": "infralens_approve", "value": fix["id"],
             "text": {"type": "plain_text", "text": "Approve"},
             "confirm": {"title": {"type": "plain_text", "text": "Run this fix?"},
                         "text": {"type": "plain_text", "text": fix["description"]},
                         "confirm": {"type": "plain_text", "text": "Approve and run"},
                         "deny": {"type": "plain_text", "text": "Cancel"}}},
            {"type": "button", "style": "danger", "action_id": "infralens_reject", "value": fix["id"],
             "text": {"type": "plain_text", "text": "Reject"}}]}]}


def _post(url: str, body: dict[str, Any]) -> None:
    if not url.startswith("https://hooks.slack.com/"):
        raise FixError("Slack URLs must start with https://hooks.slack.com/")
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    # Scheme and host are checked above.
    urllib.request.urlopen(req, timeout=10).read()  # nosec B310


def notify_slack(fix: dict[str, Any]) -> bool:
    url = os.environ.get("SLACK_WEBHOOK_URL")
    if not url:
        return False
    _post(url, slack_message(fix))
    return True


def verify_slack(headers: dict[str, str], body: bytes, secret: str | None = None, now: float | None = None) -> bool:
    """Slack request signing: v0=HMAC-SHA256(secret, 'v0:<ts>:<body>'), timestamp within 5 minutes."""
    secret = secret or os.environ.get("SLACK_SIGNING_SECRET", "")
    ts = headers.get("x-slack-request-timestamp", "")
    sig = headers.get("x-slack-signature", "")
    if not secret or not ts.isdigit() or abs((now or time.time()) - int(ts)) > 300:
        return False
    mac = hmac.new(secret.encode(), f"v0:{ts}:".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(f"v0={mac}", sig)


def approvers() -> set[str]:
    return {a.strip() for a in os.environ.get("INFRALENS_FIX_APPROVERS", "").split(",") if a.strip()}


def handle_slack_action(payload: dict[str, Any], fixes: Fixes,
                        executor: Callable[[dict[str, Any]], dict[str, Any]] | None = None) -> str:
    """Apply one button click. Returns the text to show back in Slack."""
    user = (payload.get("user") or {}).get("id", "")
    name = (payload.get("user") or {}).get("username") or user
    action = ((payload.get("actions") or [{}])[0])
    fid, kind = action.get("value", ""), action.get("action_id", "")
    if user not in approvers():
        write_audit({"tool": "fix_decision", "actor": f"slack:{name}", "transport": "slack", "scope": "none",
                     "args": {"fix_id": fid}, "ok": False, "denied": True, "error": "not an approver"})
        return f"<@{user}> is not on the approver list (INFRALENS_FIX_APPROVERS)."
    if kind not in ("infralens_approve", "infralens_reject"):
        return "Unknown action."
    try:
        out = fixes.decide(fid, kind == "infralens_approve", by=f"slack:{name}", via="slack", executor=executor)
    except FixError as exc:
        return str(exc)
    verb = {"executed": "Done", "rejected": "Rejected", "failed": "Failed"}.get(out["status"], out["status"])
    return f"{verb}: {out['description']} (by <@{user}>). Result: {json.dumps(out['result'])}"
