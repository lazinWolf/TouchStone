"""SQLite storage and chronological event log for TouchStone."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "touchstone.db"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS owners (
    owner_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    approved INTEGER NOT NULL DEFAULT 1,
    is_stopped INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    public_key_hex TEXT NOT NULL,
    skills_json TEXT NOT NULL,
    permissions_json TEXT NOT NULL,
    is_stopped INTEGER NOT NULL DEFAULT 0,
    is_scored INTEGER NOT NULL DEFAULT 1,
    role TEXT NOT NULL DEFAULT 'worker',
    registered_seq INTEGER NOT NULL,
    created_at REAL NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES owners(owner_id)
);

CREATE TABLE IF NOT EXISTS outcomes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    job_id TEXT,
    outcome TEXT NOT NULL, -- 'pass' | 'fail' | 'decline'
    reason TEXT NOT NULL,
    score_before REAL NOT NULL,
    score_after REAL NOT NULL,
    created_at REAL NOT NULL,
    FOREIGN KEY (agent_id) REFERENCES agents(agent_id)
);

CREATE TABLE IF NOT EXISTS used_nonces (
    nonce TEXT PRIMARY KEY,
    claimed_sender TEXT NOT NULL,
    job_id TEXT NOT NULL,
    recorded_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
    job_id TEXT PRIMARY KEY,
    seed INTEGER NOT NULL,
    has_config_cause INTEGER NOT NULL,
    incident_json TEXT NOT NULL,
    status TEXT NOT NULL, -- 'pending' | 'running' | 'passed' | 'failed' | 'declined' | 'stopped' | 'escalated'
    is_stopped INTEGER NOT NULL DEFAULT 0,
    stop_reason TEXT,
    summary TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS discovery_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL,
    step TEXT NOT NULL,
    required_skill TEXT NOT NULL,
    required_permissions_json TEXT NOT NULL,
    candidate_agent_id TEXT NOT NULL,
    decision TEXT NOT NULL, -- 'selected' | 'excluded' | 'not_chosen'
    rule TEXT NOT NULL,
    score REAL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS job_receipts (
    receipt_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    hirer_id TEXT NOT NULL,
    worker_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    receipt_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    reviewer_id TEXT NOT NULL,
    target_agent_id TEXT NOT NULL,
    rating INTEGER NOT NULL,
    comment TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT,
    event_type TEXT NOT NULL,
    actor_id TEXT,
    target_id TEXT,
    severity TEXT NOT NULL DEFAULT 'info', -- 'info' | 'ok' | 'warn' | 'error'
    message TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL
);
"""


class Store:
    """Thread-safe SQLite wrapper supporting file DBs and ':memory:'."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = str(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON;")
            self._conn.executescript(SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def reset(self) -> None:
        """Drop and recreate all tables cleanly (used for demo resets)."""
        with self._lock:
            tables = [
                "events",
                "reviews",
                "job_receipts",
                "discovery_log",
                "jobs",
                "used_nonces",
                "outcomes",
                "agents",
                "owners",
            ]
            for table in tables:
                self._conn.execute(f"DELETE FROM {table};")
            self._conn.execute("DELETE FROM sqlite_sequence;")
            self._conn.commit()

    # ------------------------------------------------------------------
    # Owners
    # ------------------------------------------------------------------

    def upsert_owner(
        self,
        owner_id: str,
        display_name: str,
        *,
        approved: bool = True,
        is_stopped: bool = False,
    ) -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO owners (owner_id, display_name, approved, is_stopped, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(owner_id) DO UPDATE SET
                    display_name=excluded.display_name,
                    approved=excluded.approved
                """,
                (owner_id, display_name, int(approved), int(is_stopped), now),
            )
            self._conn.commit()

    def get_owner(self, owner_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM owners WHERE owner_id = ?", (owner_id,)
            ).fetchone()
            return dict(row) if row else None

    def list_owners(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM owners ORDER BY created_at ASC, owner_id ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def set_owner_stopped(self, owner_id: str, stopped: bool) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE owners SET is_stopped = ? WHERE owner_id = ?",
                (int(stopped), owner_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def owner_has_failed_agent(self, owner_id: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM outcomes o
                JOIN agents a ON o.agent_id = a.agent_id
                WHERE a.owner_id = ? AND o.outcome = 'fail'
                """,
                (owner_id,),
            ).fetchone()
            return bool(row and row["cnt"] > 0)

    # ------------------------------------------------------------------
    # Agents
    # ------------------------------------------------------------------

    def next_registered_seq(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(MAX(registered_seq), 0) + 1 AS nxt FROM agents"
            ).fetchone()
            return int(row["nxt"])

    def insert_agent(
        self,
        *,
        agent_id: str,
        owner_id: str,
        public_key_hex: str,
        skills: list[str],
        permissions: list[str],
        is_scored: bool = True,
        role: str = "worker",
    ) -> None:
        now = time.time()
        with self._lock:
            seq = self.next_registered_seq()
            self._conn.execute(
                """
                INSERT INTO agents (
                    agent_id, owner_id, public_key_hex, skills_json, permissions_json,
                    is_stopped, is_scored, role, registered_seq, created_at
                ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
                """,
                (
                    agent_id,
                    owner_id,
                    public_key_hex,
                    json.dumps(skills),
                    json.dumps(permissions),
                    int(is_scored),
                    role,
                    seq,
                    now,
                ),
            )
            self._conn.commit()

    def _decode_agent(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["skills"] = json.loads(d.pop("skills_json"))
        d["permissions"] = json.loads(d.pop("permissions_json"))
        d["is_stopped"] = bool(d["is_stopped"])
        d["is_scored"] = bool(d["is_scored"])
        return d

    def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM agents WHERE agent_id = ?", (agent_id,)
            ).fetchone()
            return self._decode_agent(row) if row else None

    def list_agents(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM agents ORDER BY registered_seq ASC, agent_id ASC"
            ).fetchall()
            return [self._decode_agent(r) for r in rows]

    def set_agent_stopped(self, agent_id: str, stopped: bool) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE agents SET is_stopped = ? WHERE agent_id = ?",
                (int(stopped), agent_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Outcomes
    # ------------------------------------------------------------------

    def record_outcome(
        self,
        *,
        agent_id: str,
        job_id: str | None,
        outcome: str,
        reason: str,
        score_before: float,
        score_after: float,
    ) -> int:
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO outcomes (agent_id, job_id, outcome, reason, score_before, score_after, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (agent_id, job_id, outcome, reason, score_before, score_after, now),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_agent_outcomes(self, agent_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM outcomes WHERE agent_id = ? ORDER BY id ASC",
                (agent_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_job_outcomes(self, job_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM outcomes WHERE job_id = ? ORDER BY id ASC",
                (job_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Nonces (replay guard)
    # ------------------------------------------------------------------

    def is_nonce_used(self, nonce: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM used_nonces WHERE nonce = ?", (nonce,)
            ).fetchone()
            return row is not None

    def record_nonce(self, nonce: str, claimed_sender: str, job_id: str) -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO used_nonces (nonce, claimed_sender, job_id, recorded_at)
                VALUES (?, ?, ?, ?)
                """,
                (nonce, claimed_sender, job_id, now),
            )
            self._conn.commit()

    # ------------------------------------------------------------------
    # Jobs
    # ------------------------------------------------------------------

    def create_job(
        self,
        *,
        job_id: str,
        seed: int,
        has_config_cause: bool,
        incident_summary: dict[str, Any],
        status: str = "pending",
    ) -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO jobs (job_id, seed, has_config_cause, incident_json, status, is_stopped, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (job_id, seed, int(has_config_cause), json.dumps(incident_summary), status, now, now),
            )
            self._conn.commit()

    def update_job_status(self, job_id: str, status: str, summary: str | None = None) -> None:
        now = time.time()
        with self._lock:
            if summary is None:
                self._conn.execute(
                    "UPDATE jobs SET status = ?, updated_at = ? WHERE job_id = ?",
                    (status, now, job_id),
                )
            else:
                self._conn.execute(
                    "UPDATE jobs SET status = ?, summary = ?, updated_at = ? WHERE job_id = ?",
                    (status, summary, now, job_id),
                )
            self._conn.commit()

    def set_job_stopped(self, job_id: str, stopped: bool, reason: str | None = None) -> bool:
        now = time.time()
        with self._lock:
            if stopped:
                cur = self._conn.execute(
                    "UPDATE jobs SET is_stopped = 1, status = 'stopped', stop_reason = ?, updated_at = ? WHERE job_id = ?",
                    (reason or "Stopped by human operator", now, job_id),
                )
            else:
                cur = self._conn.execute(
                    "UPDATE jobs SET is_stopped = 0, stop_reason = NULL, updated_at = ? WHERE job_id = ?",
                    (now, job_id),
                )
            self._conn.commit()
            return cur.rowcount > 0

    def is_job_stopped(self, job_id: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT is_stopped FROM jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
            return bool(row and row["is_stopped"])

    def _decode_job(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["has_config_cause"] = bool(d["has_config_cause"])
        d["is_stopped"] = bool(d["is_stopped"])
        d["incident"] = json.loads(d.pop("incident_json"))
        return d

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
            return self._decode_job(row) if row else None

    def list_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM jobs ORDER BY created_at DESC, job_id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [self._decode_job(r) for r in rows]

    # ------------------------------------------------------------------
    # Discovery Log
    # ------------------------------------------------------------------

    def record_discovery(
        self,
        *,
        job_id: str,
        step: str,
        required_skill: str,
        required_permissions: list[str],
        candidate_agent_id: str,
        decision: str,
        rule: str,
        score: float | None = None,
    ) -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO discovery_log (
                    job_id, step, required_skill, required_permissions_json,
                    candidate_agent_id, decision, rule, score, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    step,
                    required_skill,
                    json.dumps(required_permissions),
                    candidate_agent_id,
                    decision,
                    rule,
                    score,
                    now,
                ),
            )
            self._conn.commit()

    def get_job_discovery(self, job_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM discovery_log WHERE job_id = ? ORDER BY id ASC",
                (job_id,),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["required_permissions"] = json.loads(d.pop("required_permissions_json"))
                out.append(d)
            return out

    # ------------------------------------------------------------------
    # Receipts & Reviews
    # ------------------------------------------------------------------

    def create_receipt(
        self,
        *,
        receipt_id: str,
        job_id: str,
        hirer_id: str,
        worker_id: str,
        outcome: str,
    ) -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO job_receipts (receipt_id, job_id, hirer_id, worker_id, outcome, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (receipt_id, job_id, hirer_id, worker_id, outcome, now),
            )
            self._conn.commit()

    def get_receipt(self, receipt_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM job_receipts WHERE receipt_id = ?", (receipt_id,)
            ).fetchone()
            return dict(row) if row else None

    def record_review(
        self,
        *,
        receipt_id: str,
        job_id: str,
        reviewer_id: str,
        target_agent_id: str,
        rating: int,
        comment: str,
    ) -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO reviews (receipt_id, job_id, reviewer_id, target_agent_id, rating, comment, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (receipt_id, job_id, reviewer_id, target_agent_id, rating, comment, now),
            )
            self._conn.commit()

    def count_verified_reviews(self, target_agent_id: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM reviews WHERE target_agent_id = ?",
                (target_agent_id,),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def list_reviews(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM reviews ORDER BY id DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Event log
    # ------------------------------------------------------------------

    def log_event(
        self,
        event_type: str,
        message: str,
        *,
        job_id: str | None = None,
        actor_id: str | None = None,
        target_id: str | None = None,
        severity: str = "info",
        details: dict[str, Any] | None = None,
    ) -> int:
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO events (job_id, event_type, actor_id, target_id, severity, message, details_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    event_type,
                    actor_id,
                    target_id,
                    severity,
                    message,
                    json.dumps(details or {}),
                    now,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def _decode_event(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["details"] = json.loads(d.pop("details_json"))
        return d

    def get_job_events(self, job_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM events WHERE job_id = ? ORDER BY id ASC",
                (job_id,),
            ).fetchall()
            return [self._decode_event(r) for r in rows]

    def list_recent_events(self, limit: int = 80) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [self._decode_event(r) for r in rows]
