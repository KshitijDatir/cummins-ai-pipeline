

"""
tracker.py
----------
Issue Tracking Module — persists every stage of an incident's lifecycle
to a dedicated MongoDB database so the Grafana/React dashboard can
reconstruct the full timeline.

MongoDB Document Schema (collection: `issues`):
{
    "_id":           "INC-ABC123",          # same as incident_id
    "incident_id":   "INC-ABC123",
    "target_repo":   "k8s" | "app",
    "status":        "pending" | "in_progress" | "resolved" |
                     "dos_blocked" | "sde_handoff" | "escalated",
    "is_dos_attack": false,
    "attacker_ips":  [],
    "anomaly_type":  "health_check_failure",
    "raw_log_summary": "...",               # first 500 chars of raw_log
    "pr_url":        "https://github.com/...",
    "attempt_count": 1,
    "created_at":    ISODate,
    "updated_at":    ISODate,
    "resolved_at":   ISODate | null,

    "timeline": [                           # append-only step log
        {
            "step":        "Assess_Threat_Level",
            "description": "DoS flag = False. Proceeding to normal remediation.",
            "status":      "ok",            # "ok" | "warn" | "error"
            "timestamp":   ISODate,
            "duration_ms": 12,
            "data":        {}               # optional structured output
        },
        ...
    ]
}

Usage:
    from tracker import issue_tracker
    issue_tracker.create_issue(incident_id, target_repo, raw_log, is_dos_attack)
    issue_tracker.append_step(incident_id, "Draft_Aider_Prompt", "Claude generated JSON", data={...})
    issue_tracker.update_status(incident_id, "resolved", pr_url="https://...")
"""

import os
import logging
from datetime import datetime, timezone
from typing import Any

from pymongo import MongoClient, ASCENDING
from pymongo.errors import PyMongoError
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
TRACKER_DB_URI  = os.getenv("TRACKER_DB_URI", os.getenv("LOG_DB_URI", ""))
TRACKER_DB_NAME = os.getenv("TRACKER_DB_NAME", "aiops_tracker")
TRACKER_COLL    = os.getenv("TRACKER_COLLECTION", "issues")


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# IssueTracker — singleton
# ---------------------------------------------------------------------------

class IssueTracker:
    """
    Thread-safe (for our single-process use) MongoDB-backed issue tracker.
    All write failures are logged and swallowed so they never interrupt the
    main LangGraph pipeline.
    """

    def __init__(self):
        self._client = None
        self._collection = None
        self._connected = False

    def _connect(self):
        if self._connected:
            return
        if not TRACKER_DB_URI:
            logger.warning("TRACKER_DB_URI not set — issue tracking disabled.")
            return
        try:
            self._client     = MongoClient(TRACKER_DB_URI, serverSelectionTimeoutMS=5000)
            db               = self._client[TRACKER_DB_NAME]
            self._collection = db[TRACKER_COLL]
            # Ensure index on incident_id for fast lookups
            self._collection.create_index([("incident_id", ASCENDING)], unique=True)
            self._connected  = True
            logger.info(
                "✅ Issue tracker connected → %s.%s",
                TRACKER_DB_NAME, TRACKER_COLL,
            )
        except PyMongoError as exc:
            logger.error("❌ Issue tracker connection failed: %s", exc)

    @property
    def col(self):
        self._connect()
        return self._collection  # may be None if not connected

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def create_issue(
        self,
        incident_id:   str,
        target_repo:   str,
        raw_log:       str,
        is_dos_attack: bool = False,
        attacker_ips:  list = None,
    ) -> bool:
        """
        Insert a new issue document.  Idempotent — if the document already
        exists (duplicate dispatch), it is silently ignored.

        Returns True if created, False if duplicate or DB unavailable.
        """
        if self.col is None:
            return False

        doc = {
            "_id":            incident_id,
            "incident_id":    incident_id,
            "target_repo":    target_repo,
            "status":         "pending",
            "is_dos_attack":  is_dos_attack,
            "attacker_ips":   attacker_ips or [],
            "anomaly_type":   None,
            "raw_log_summary": raw_log[:500],
            "pr_url":         None,
            "attempt_count":  0,
            "created_at":     _now(),
            "updated_at":     _now(),
            "resolved_at":    None,
            "timeline":       [
                {
                    "step":        "Incident Created",
                    "description": (
                        f"Incident {incident_id} ingested by triage gateway. "
                        f"Target repo: {target_repo}. "
                        f"DoS flag: {is_dos_attack}."
                    ),
                    "status":      "ok",
                    "timestamp":   _now(),
                    "duration_ms": 0,
                    "data":        {},
                }
            ],
        }
        try:
            self.col.insert_one(doc)
            logger.info("📋 [%s] Issue document created in tracker.", incident_id)
            return True
        except PyMongoError as exc:
            if "duplicate key" in str(exc).lower() or "E11000" in str(exc):
                logger.debug("[%s] Duplicate issue — skipping creation.", incident_id)
            else:
                logger.error("[%s] Failed to create issue: %s", incident_id, exc)
            return False

    def append_step(
        self,
        incident_id:  str,
        step_name:    str,
        description:  str,
        status:       str = "ok",     # "ok" | "warn" | "error"
        duration_ms:  int = 0,
        data:         dict[str, Any] = None,
    ) -> None:
        """
        Append a step entry to the timeline array and bump updated_at.
        This is the primary write called after each LangGraph node executes.
        """
        if self.col is None:
            return

        entry = {
            "step":        step_name,
            "description": description,
            "status":      status,
            "timestamp":   _now(),
            "duration_ms": duration_ms,
            "data":        data or {},
        }
        try:
            self.col.update_one(
                {"_id": incident_id},
                {
                    "$push":  {"timeline": entry},
                    "$set":   {"updated_at": _now()},
                },
            )
            logger.debug("[%s] Step appended: %s", incident_id, step_name)
        except PyMongoError as exc:
            logger.error("[%s] Failed to append step '%s': %s",
                         incident_id, step_name, exc)

    def update_status(
        self,
        incident_id:   str,
        status:        str,
        anomaly_type:  str  = None,
        attempt_count: int  = None,
        pr_url:        str  = None,
    ) -> None:
        """
        Update the top-level status fields of an issue document.
        Automatically sets resolved_at when status is terminal.
        """
        if self.col is None:
            return

        fields: dict[str, Any] = {"status": status, "updated_at": _now()}
        if anomaly_type  is not None:
            fields["anomaly_type"]  = anomaly_type
        if attempt_count is not None:
            fields["attempt_count"] = attempt_count
        if pr_url        is not None:
            fields["pr_url"]        = pr_url
        if status in ("resolved", "dos_blocked", "sde_handoff", "escalated"):
            fields["resolved_at"] = _now()

        try:
            self.col.update_one({"_id": incident_id}, {"$set": fields})
            logger.debug("[%s] Status updated → %s", incident_id, status)
        except PyMongoError as exc:
            logger.error("[%s] Failed to update status: %s", incident_id, exc)

    def get_issue(self, incident_id: str) -> dict | None:
        """Fetch a single issue document by ID."""
        if self.col is None:
            return None
        try:
            return self.col.find_one({"_id": incident_id}, {"_id": 0})
        except PyMongoError as exc:
            logger.error("[%s] Failed to fetch issue: %s", incident_id, exc)
            return None

    def list_issues(self, limit: int = 50) -> list[dict]:
        """Return the N most recent issues (newest first)."""
        if self.col is None:
            return []
        try:
            cursor = self.col.find(
                {}, {"_id": 0}
            ).sort("created_at", -1).limit(limit)
            return list(cursor)
        except PyMongoError as exc:
            logger.error("Failed to list issues: %s", exc)
            return []


# ---------------------------------------------------------------------------
# Global singleton — import this everywhere
# ---------------------------------------------------------------------------
issue_tracker = IssueTracker()
