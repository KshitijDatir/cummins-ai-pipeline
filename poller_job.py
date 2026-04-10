"""
poller_job.py
-------------
Background log poller that:
  1. Polls MongoDB (`ai_logging.cluster_logs`) for the latest log snapshot.
  2. Filters for actionable anomalies ("golden payloads").
  3. Deduplicates with an in-memory dict to prevent overlapping AI tasks.
  4. Forwards live incidents to the Triage API (POST /trigger-triage).

Run standalone:
    python poller_job.py

The poller runs inside a simple `while True` loop with a configurable
POLL_INTERVAL_SECONDS sleep. It is designed to run as a long-lived
background process (e.g. a systemd service or a screen/tmux session).
"""

import os
import time
import uuid
import logging
import httpx
from datetime import datetime, timezone, timedelta
from pymongo import MongoClient, DESCENDING

# ---------------------------------------------------------------------------
# Configuration (all overridable via environment variables)
# ---------------------------------------------------------------------------
MONGO_URI        = os.getenv("LOG_DB_URI", "")
DB_NAME          = os.getenv("LOG_DB_NAME", "ai_logging")
COLLECTION_NAME  = os.getenv("LOG_COLLECTION", "cluster_logs")
TRIAGE_API_URL   = os.getenv("TRIAGE_API_URL", "http://localhost:8000")
POLL_INTERVAL_S  = int(os.getenv("POLL_INTERVAL_SECONDS", "60"))

# How long to suppress repeat incidents for the same pod (seconds)
DEBOUNCE_TTL_S   = int(os.getenv("DEBOUNCE_TTL_SECONDS", "120"))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [poller] %(levelname)s %(message)s",
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# In-memory debounce cache
# { pod_name + anomaly_type  →  datetime of last trigger }
# ---------------------------------------------------------------------------
_debounce_cache: dict[str, datetime] = {}


def _is_debounced(key: str) -> bool:
    """Return True if this key was triggered within the last DEBOUNCE_TTL_S."""
    last = _debounce_cache.get(key)
    if last is None:
        return False
    elapsed = (datetime.now(timezone.utc) - last).total_seconds()
    return elapsed < DEBOUNCE_TTL_S


def _mark_triggered(key: str) -> None:
    _debounce_cache[key] = datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Anomaly detection — maps chaos signals to (anomaly_type, target_repo)
# ---------------------------------------------------------------------------
_ANOMALY_RULES = [
    # (substring_to_match,         anomaly_type,           target_repo)
    ("CHAOS: Simulated 500",       "app_500_error",        "app"),
    ("CHAOS: Simulated 400",       "app_400_error",        "app"),
    ("CHAOS: Health check",        "health_check_failure", "app"),
    ("CHAOS: CPU Loop",            "cpu_loop",             "app"),
    ("OOMKilled",                  "oom_killed",           "k8s"),
    ("CrashLoopBackOff",           "crash_loop",           "k8s"),
    ("ImagePullBackOff",           "image_pull",           "k8s"),
]


def _detect_anomaly(log_entry: dict):
    """
    Scan the latest log entry for golden-payload anomaly signals.

    Returns (anomaly_type, target_repo, pod_name, raw_log_str)
    or None if the entry is normal noise.
    """
    # Build a single string to search in
    backend_logs  = "\n".join(log_entry.get("backendLogs", []))
    pod_states    = log_entry.get("podState", [])
    pod_state_str = str(pod_states)

    combined = backend_logs + "\n" + pod_state_str

    for signal, anomaly_type, target_repo in _ANOMALY_RULES:
        if signal in combined:
            # Find which pod is most relevant
            pod_name = "unknown-pod"
            for pod in pod_states:
                pname = pod.get("Pod_Name") or pod.get("name", "")
                if pname:
                    pod_name = pname
                    break

            # Build a compact raw_log string to pass to LangGraph
            raw_log = (
                f"Timestamp: {log_entry.get('timestamp', 'N/A')}\n"
                f"Pod: {pod_name}\n"
                f"Anomaly signal: {signal}\n\n"
                f"--- Backend Logs ---\n{backend_logs}\n\n"
                f"--- Pod State ---\n{pod_state_str}"
            )
            return anomaly_type, target_repo, pod_name, raw_log

    return None


# ---------------------------------------------------------------------------
# Triage API dispatch
# ---------------------------------------------------------------------------

def _dispatch_to_triage(
    anomaly_type: str,
    target_repo: str,
    pod_name: str,
    raw_log: str,
) -> None:
    incident_id = f"INC-{uuid.uuid4().hex[:6].upper()}"
    payload = {
        "incident_id":  incident_id,
        "target_repo":  target_repo,
        "raw_log":      raw_log,
        "is_dos_attack": False,   # future threat detector sets this
        "attacker_ips": [],
    }
    logger.info(
        "📤 Dispatching %s → %s (pod=%s) to triage API",
        incident_id, anomaly_type, pod_name,
    )
    try:
        resp = httpx.post(
            f"{TRIAGE_API_URL}/trigger-triage",
            json=payload,
            timeout=30.0,
        )
        resp.raise_for_status()
        logger.info("✅ Triage API accepted %s: %s", incident_id, resp.json())
    except Exception as exc:
        logger.error("❌ Failed to dispatch %s: %s", incident_id, exc)


# ---------------------------------------------------------------------------
# Main poll loop
# ---------------------------------------------------------------------------

def poll_once(collection) -> None:
    """Fetch the single most-recent log entry and check for anomalies."""
    try:
        latest = collection.find_one(sort=[("timestamp", DESCENDING)])
    except Exception as exc:
        logger.error("MongoDB read error: %s", exc)
        return

    if not latest:
        logger.debug("No documents found in collection.")
        return

    result = _detect_anomaly(latest)
    if result is None:
        logger.debug("Latest entry (%s) — no anomaly detected.", latest.get("timestamp"))
        return

    anomaly_type, target_repo, pod_name, raw_log = result
    debounce_key = f"{pod_name}::{anomaly_type}"

    if _is_debounced(debounce_key):
        logger.info(
            "🔇 Debounced %s for pod=%s (within %ds window)",
            anomaly_type, pod_name, DEBOUNCE_TTL_S,
        )
        return

    _mark_triggered(debounce_key)
    _dispatch_to_triage(anomaly_type, target_repo, pod_name, raw_log)


def main():
    if not MONGO_URI:
        logger.error("LOG_DB_URI is not set. Set it in your .env file. Exiting.")
        return

    logger.info("Connecting to MongoDB at %s…", MONGO_URI[:40] + "…")
    client = MongoClient(MONGO_URI)
    collection = client[DB_NAME][COLLECTION_NAME]
    logger.info(
        "✅ Connected. Polling every %ds (debounce=%ds)…",
        POLL_INTERVAL_S, DEBOUNCE_TTL_S,
    )

    while True:
        poll_once(collection)
        time.sleep(POLL_INTERVAL_S)


if __name__ == "__main__":
    main()
