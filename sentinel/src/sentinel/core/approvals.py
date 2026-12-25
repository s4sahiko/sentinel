"""Bind, verify and consume approvals (APPROVAL_SECURITY_MODEL.md)."""
import json
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sentinel.core import audit
from sentinel.core.db import Database
from sentinel.core.policy import keys
from sentinel.core.policy.models import Approval

DOMAIN = "sentinel.approval.v2"


def draft(assessment_id: str, check_id: str, check_hash: str, target: str, method: str, path: str, category: str,
          accounts: list[str], max_requests: int, side_effect: str, scope_hash: str, plan_hash: str, approver: str,
          previous_audit_hash: str, installation_id: str, ttl_minutes: int = 60) -> dict:
    now = datetime.now(timezone.utc)
    return Approval(approval_id=f"AP-{secrets.token_hex(8)}", installation_id=installation_id, assessment_id=assessment_id,
                    check_id=check_id, check_hash=check_hash, target=target, http_method=method, path=path, category=category,
                    account_refs=accounts, max_requests=max_requests, side_effect=side_effect, scope_hash=scope_hash,
                    plan_hash=plan_hash, issued_at=now.isoformat(), expires_at=(now + timedelta(minutes=ttl_minutes)).isoformat(),
                    approver=approver, previous_audit_hash=previous_audit_hash).model_dump()


def sign(home: Path, key, record: dict) -> dict:
    return {"record": record, "signature": keys.sign(key, DOMAIN, record)}


class ApprovalError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def accept(db: Database, home: Path, installation_id: str, signed: dict) -> None:
    """Verify and store. Does not consume: consumption happens atomically with the send (`consume`)."""
    record = Approval.model_validate(signed["record"]).model_dump()
    if not keys.verify(home, DOMAIN, record, signed["signature"]):
        raise ApprovalError("APPROVAL_INVALID")
    if record["installation_id"] != installation_id:
        raise ApprovalError("APPROVAL_INVALID")
    if datetime.now(timezone.utc) > datetime.fromisoformat(record["expires_at"]):
        raise ApprovalError("APPROVAL_INVALID")
    with db.transaction() as c:
        if c.execute("SELECT 1 FROM approvals WHERE approval_id=?", (record["approval_id"],)).fetchone():
            raise ApprovalError("APPROVAL_INVALID")
        c.execute("INSERT INTO approvals(approval_id, assessment_id, check_id, record) VALUES(?,?,?,?)",
                 (record["approval_id"], record["assessment_id"], record["check_id"], json.dumps(record, sort_keys=True)))
        audit.append(c, "approval_accepted", approval_id=record["approval_id"], assessment=record["assessment_id"])


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def consume(c, assessment_id: str, check_id: str, scope_hash: str, plan_hash: str) -> dict:
    """Call inside the caller's open transaction, atomically with journal.intend. Returns the approval record."""
    rows = c.execute("SELECT approval_id, record, used_requests FROM approvals WHERE assessment_id=? AND check_id=?",
                     (assessment_id, check_id)).fetchall()
    now = datetime.now(timezone.utc)
    saw_expired_or_mismatch = False
    for approval_id, raw_record, used in rows:
        record = json.loads(raw_record)
        if record.get("scope_hash") != scope_hash or record.get("plan_hash") != plan_hash:
            saw_expired_or_mismatch = True
            continue
        if now > _parse_iso(record["expires_at"]):
            saw_expired_or_mismatch = True
            continue
        if used >= record["max_requests"]:
            continue
        updated = c.execute("UPDATE approvals SET used_requests=used_requests+1 WHERE approval_id=? AND used_requests=?",
                            (approval_id, used)).rowcount
        if updated == 1:
            return record
    raise ApprovalError("APPROVAL_INVALID" if saw_expired_or_mismatch else "APPROVAL_REQUIRED")
