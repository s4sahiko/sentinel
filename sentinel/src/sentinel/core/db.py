"""SQLite storage. Every write runs inside an immediate transaction so checks and writes are atomic."""
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS assessments(id TEXT PRIMARY KEY, parent_id TEXT, kind TEXT NOT NULL DEFAULT 'assessment',
  state TEXT NOT NULL, phase TEXT NOT NULL DEFAULT 'none', budget INTEGER NOT NULL CHECK(budget>0), scope TEXT, plan TEXT,
  data_mode TEXT NOT NULL DEFAULT 'local_only', finding_id TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS journal(seq INTEGER PRIMARY KEY AUTOINCREMENT, assessment_id TEXT NOT NULL REFERENCES assessments(id),
  check_id TEXT NOT NULL, side_effect TEXT NOT NULL, outcome TEXT);
CREATE TABLE IF NOT EXISTS indeterminate(assessment_id TEXT NOT NULL, check_id TEXT NOT NULL, PRIMARY KEY(assessment_id, check_id));
CREATE TABLE IF NOT EXISTS approvals(approval_id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL, check_id TEXT NOT NULL,
  record TEXT NOT NULL, used_requests INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS findings(finding_id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL, rule_id TEXT NOT NULL,
  location TEXT, line INTEGER, status TEXT NOT NULL, evidence TEXT NOT NULL DEFAULT '[]');
CREATE TABLE IF NOT EXISTS reports(report_id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL, partial INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY, entry TEXT NOT NULL, hash TEXT NOT NULL);
"""


class Database:
    def __init__(self, path: str | Path):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.close(os.open(path, os.O_CREAT, 0o600))
        # check_same_thread=False: the MCP server dispatches each call via asyncio.to_thread onto a
        # worker thread, one call at a time per Orchestrator. All writes still serialize through
        # transaction()'s BEGIN IMMEDIATE, so this does not weaken the atomicity guarantees above.
        self.conn = sqlite3.connect(path, isolation_level=None, timeout=10, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")  # an intent must survive power loss before we send
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(SCHEMA)

    @contextmanager
    def transaction(self):
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield self.conn
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        self.conn.execute("COMMIT")

    def close(self) -> None:
        self.conn.close()
