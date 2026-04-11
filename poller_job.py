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
import re
import json
import httpx
from datetime import datetime, timezone
from pymongo import MongoClient, DESCENDING

# ---------------------------------------------------------------------------
# Configuration (all overridable via environment variables)
# ---------------------------------------------------------------------------
MONGO_URI        = os.getenv("LOG_DB_URI", "")
DB_NAME          = os.getenv("LOG_DB_NAME", "ai_logging")
COLLECTION_NAME  = os.getenv("LOG_COLLECTION", "cluster_logs")
TRIAGE_API_URL   = os.getenv("TRIAGE_API_URL", "http://localhost:8000")
POLL_INTERVAL_S  = int(os.getenv("POLL_INTERVAL_SECONDS", "10"))
POLL_START_FROM_UTC = os.getenv("POLL_START_FROM_UTC", "").strip()

# How long to suppress repeat incidents for the same pod (seconds)
DEBOUNCE_TTL_S   = int(os.getenv("DEBOUNCE_TTL_SECONDS", "120"))
MAX_MEMORY_LIMIT_MI = 1024.0

# Adaptive decision bands (fixed policy, not externally tuned at runtime)
CPU_LOW_BAND_PCT = 20.0
CPU_ELEVATED_BAND_PCT = 65.0
CPU_CRITICAL_BAND_PCT = 90.0
RPS_LOW_BAND = 300.0
RPS_ELEVATED_BAND = 1200.0
RPS_SPIKE_BAND = 5000.0
MEM_ELEVATED_BAND_PCT = 75.0
MEM_CRITICAL_BAND_PCT = 90.0
POLLER_DEBUG = os.getenv("POLLER_DEBUG", "false").lower() in ("1", "true", "yes")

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
_last_seen_timestamp: datetime | None = None
_last_seen_id = None


def _parse_start_timestamp(raw: str) -> datetime | None:
    """
    Parse ISO timestamp (e.g. 2026-04-10T18:30:00Z).
    Returns timezone-aware UTC datetime or None if not provided/invalid.
    """
    if not raw:
        return None
    try:
        ts = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        logger.error(
            "Invalid POLL_START_FROM_UTC='%s'. Expected ISO format like 2026-04-10T18:30:00Z",
            raw,
        )
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def _extract_entry_timestamp(log_entry: dict) -> datetime | None:
    """
    Extract timestamp from common fields and normalize to UTC datetime.
    Supports both datetime objects and ISO-8601 strings.
    """
    for key in ("timestamp", "createdAt", "created_at", "@timestamp", "ts"):
        value = log_entry.get(key)
        if value is None:
            continue
        if isinstance(value, datetime):
            ts = value
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            return ts.astimezone(timezone.utc)
        if isinstance(value, str):
            parsed = _parse_start_timestamp(value)
            if parsed is not None:
                return parsed
    return None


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
    ("High CPU usage",             "high_cpu_usage",       "app"),
    ("CPU usage high",             "high_cpu_usage",       "app"),
    ("CPU throttling",             "high_cpu_usage",       "app"),
    ("OOMKilled",                  "oom_killed",           "k8s"),
    ("CrashLoopBackOff",           "crash_loop",           "k8s"),
    ("ImagePullBackOff",           "image_pull",           "k8s"),
    ("Traffic reduced significantly", "scale_down",        "k8s"),
    ("Peak traffic spike detected",   "scale_up_replicas", "k8s"),
    ("Sudden traffic spike detected", "scale_up_replicas", "k8s"),
    ("CPU usage threshold exceeded",  "scale_up_replicas", "k8s"),
]

_CPU_PCT_REGEX = re.compile(r"(\d+(?:\.\d+)?)\s*%")
_RPS_REGEX = re.compile(
    r"(\d[\d,]*(?:\.\d+)?)\s*(?:requests(?:\s*per\s*second|\s*\/\s*sec|\/sec)?|rps)",
    re.IGNORECASE,
)
_MILLICORE_REGEX = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*m\s*$", re.IGNORECASE)
_CORE_REGEX = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*$")
_MEMORY_VALUE_REGEX = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(ki|mi|gi)?\s*$", re.IGNORECASE)


def _extract_cpu_percent(combined_text: str) -> float | None:
    lower = combined_text.lower()
    candidates: list[float] = []
    for match in _CPU_PCT_REGEX.finditer(combined_text):
        start = max(0, match.start() - 30)
        context = lower[start: match.end() + 10]
        if "cpu" in context:
            candidates.append(float(match.group(1)))
    if not candidates:
        return None
    return candidates[0]


def _extract_rps(combined_text: str) -> float | None:
    match = _RPS_REGEX.search(combined_text)
    if not match:
        return None
    return float(match.group(1).replace(",", ""))


def _parse_cpu_to_millicores(value: str) -> float | None:
    if not value or str(value).strip().lower() in ("n/a", "na", "none", "null"):
        return None
    text = str(value).strip()
    m = _MILLICORE_REGEX.match(text)
    if m:
        return float(m.group(1))
    c = _CORE_REGEX.match(text)
    if c:
        return float(c.group(1)) * 1000.0
    return None


def _parse_memory_to_mi(value: str) -> float | None:
    if not value or str(value).strip().lower() in ("n/a", "na", "none", "null"):
        return None
    text = str(value).strip()
    m = _MEMORY_VALUE_REGEX.match(text)
    if not m:
        return None
    num = float(m.group(1))
    unit = (m.group(2) or "mi").lower()
    if unit == "ki":
        return num / 1024.0
    if unit == "gi":
        return num * 1024.0
    return num


def _is_frontend_backend_pod(pod: dict) -> bool:
    name = str(pod.get("Pod_Name") or pod.get("name") or "").lower()
    deployment = str(pod.get("Deployment_Name") or pod.get("deployment") or "").lower()
    return (
        "cummins-backend" in name
        or "cummins-frontend" in name
        or deployment in ("cummins-backend", "cummins-frontend")
    )


def _filter_frontend_backend_pods(pod_states: list[dict]) -> list[dict]:
    return [pod for pod in pod_states if _is_frontend_backend_pod(pod)]


def _pick_primary_pod(pod_states: list[dict]) -> dict | None:
    if not pod_states:
        return None
    for pod in pod_states:
        name = str(pod.get("Pod_Name") or pod.get("name") or "").lower()
        if "cummins-backend" in name:
            return pod
    for pod in pod_states:
        name = str(pod.get("Pod_Name") or pod.get("name") or "").lower()
        if "cummins-frontend" in name:
            return pod
    return pod_states[0]


def _primary_pod_resource_status(
    pod_states: list[dict],
) -> tuple[float | None, bool, float | None, bool, str, float | None]:
    pod = _pick_primary_pod(pod_states)
    if pod is None:
        return None, False, None, False, "unknown-pod", None
    pod_name = str(pod.get("Pod_Name") or pod.get("name") or "unknown-pod")

    usage_m = _parse_cpu_to_millicores(str(pod.get("CPU_Usage", "")))
    limit_raw = str(pod.get("CPU_Limit", ""))
    limit_m = _parse_cpu_to_millicores(limit_raw)
    limit_missing = limit_m is None or limit_m <= 0
    cpu_pct = None if usage_m is None or limit_missing else (usage_m / limit_m) * 100.0

    mem_usage_mi = _parse_memory_to_mi(str(pod.get("Memory_Usage", "")))
    mem_limit_mi = _parse_memory_to_mi(str(pod.get("Memory_Limit", "")))
    mem_limit_missing = mem_limit_mi is None or mem_limit_mi <= 0
    mem_pct = None if mem_usage_mi is None or mem_limit_missing else (mem_usage_mi / mem_limit_mi) * 100.0

    return cpu_pct, limit_missing, mem_pct, mem_limit_missing, pod_name, mem_limit_mi


def _build_raw_log(
    log_entry: dict,
    pod_name: str,
    signal: str,
    pod_state_str: str,
    decision_context: dict | None = None,
) -> str:
    base = (
        f"Timestamp: {log_entry.get('timestamp', 'N/A')}\n"
        f"Pod: {pod_name}\n"
        f"Anomaly signal: {signal}\n\n"
        f"--- Pod State (decision source) ---\n{pod_state_str}"
    )
    if decision_context:
        return (
            base
            + "\n\n--- Decision Context ---\n"
            + json.dumps(decision_context, default=str, indent=2)
        )
    return base


def _detect_anomaly(log_entry: dict):
    """
    Scan the latest log entry for golden-payload anomaly signals.

    Returns (anomaly_type, target_repo, pod_name, raw_log_str)
    or None if the entry is normal noise.
    """
    # Decision input is intentionally restricted to podState only.
    pod_states_raw = log_entry.get("podState", [])
    pod_states_all = pod_states_raw if isinstance(pod_states_raw, list) else []
    pod_states = _filter_frontend_backend_pods(pod_states_all)
    pod_state_str = str(pod_states)
    filtered_doc = {
        "timestamp": log_entry.get("timestamp"),
        "podState": pod_states,
    }
    filtered_doc_str = json.dumps(filtered_doc, default=str)

    combined = pod_state_str + "\n" + filtered_doc_str
    combined_lower = combined.lower()

    cpu_pct = _extract_cpu_percent(combined)
    (
        primary_cpu_pct,
        primary_cpu_limit_missing,
        primary_mem_pct,
        primary_mem_limit_missing,
        primary_pod_name,
        primary_mem_limit_mi,
    ) = _primary_pod_resource_status(pod_states)
    if cpu_pct is None:
        cpu_pct = primary_cpu_pct
    rps = _extract_rps(combined)

    # Find which pod is most relevant (used by all branches below).
    pod_name = "unknown-pod"
    for pod in pod_states:
        pname = pod.get("Pod_Name") or pod.get("name", "")
        if pname:
            pod_name = pname
            break
    if pod_name == "unknown-pod":
        pod_name = (
            str(log_entry.get("podName") or log_entry.get("pod_name") or "unknown-pod")
        )
    if pod_name == "unknown-pod" and primary_pod_name != "unknown-pod":
        pod_name = primary_pod_name

    decision_ctx = {
        "cpu_pct": cpu_pct,
        "rps": rps,
        "primary_mem_pct": primary_mem_pct,
        "primary_mem_limit_mi": primary_mem_limit_mi,
        "primary_cpu_limit_missing": primary_cpu_limit_missing,
        "primary_mem_limit_missing": primary_mem_limit_missing,
    }

    # Never auto-scale when primary pod CPU limit is unavailable.
    if primary_cpu_limit_missing:
        signal = "AUTO: CPU_LIMIT_UNAVAILABLE_FOR_AUTOSCALE"
        raw_log = _build_raw_log(log_entry, pod_name, signal, pod_state_str, decision_ctx)
        return "unknown", "k8s", pod_name, raw_log

    # Never auto-scale when memory limit is unavailable and memory pressure is implied.
    if primary_mem_limit_missing:
        signal = "AUTO: MEMORY_LIMIT_UNAVAILABLE_FOR_AUTOSCALE"
        raw_log = _build_raw_log(log_entry, pod_name, signal, pod_state_str, decision_ctx)
        return "unknown", "k8s", pod_name, raw_log

    # Adaptive scale-up decision:
    # 1) Memory pressure => increase memory first.
    # 2) CPU/load pressure => increase memory up to max tier, then replicas.
    scale_up_score = 0
    if cpu_pct is not None:
        if cpu_pct >= CPU_ELEVATED_BAND_PCT:
            scale_up_score += 1
        if cpu_pct >= CPU_CRITICAL_BAND_PCT:
            scale_up_score += 1
    if rps is not None:
        if rps >= RPS_ELEVATED_BAND:
            scale_up_score += 1
        if rps >= RPS_SPIKE_BAND:
            scale_up_score += 1
    if primary_mem_pct is not None:
        if primary_mem_pct >= MEM_ELEVATED_BAND_PCT:
            scale_up_score += 1
        if primary_mem_pct >= MEM_CRITICAL_BAND_PCT:
            scale_up_score += 1

    if primary_mem_pct is not None and primary_mem_pct >= MEM_CRITICAL_BAND_PCT:
        signal = f"AUTO: SCALE_UP_MEMORY_CANDIDATE (adaptive score={scale_up_score})"
        raw_log = _build_raw_log(log_entry, pod_name, signal, pod_state_str, decision_ctx)
        return "scale_up_memory", "k8s", pod_name, raw_log

    if scale_up_score >= 3:
        if primary_mem_limit_mi is not None and primary_mem_limit_mi < MAX_MEMORY_LIMIT_MI:
            signal = f"AUTO: SCALE_UP_MEMORY_CANDIDATE (adaptive score={scale_up_score})"
            raw_log = _build_raw_log(log_entry, pod_name, signal, pod_state_str, decision_ctx)
            return "scale_up_memory", "k8s", pod_name, raw_log
        signal = f"AUTO: SCALE_UP_REPLICAS_CANDIDATE (adaptive score={scale_up_score})"
        raw_log = _build_raw_log(log_entry, pod_name, signal, pod_state_str, decision_ctx)
        return "scale_up_replicas", "k8s", pod_name, raw_log

    # Adaptive scale-down decision (conservative).
    if (
        cpu_pct is not None and cpu_pct < CPU_LOW_BAND_PCT
        and rps is not None and rps < RPS_LOW_BAND
        and (primary_mem_pct is None or primary_mem_pct < MEM_ELEVATED_BAND_PCT)
    ):
        signal = "AUTO: SCALE_DOWN_CANDIDATE (adaptive low-pressure)"
        raw_log = _build_raw_log(log_entry, pod_name, signal, pod_state_str, decision_ctx)
        return "scale_down", "k8s", pod_name, raw_log

    for signal, anomaly_type, target_repo in _ANOMALY_RULES:
        if signal.lower() in combined_lower:
            if target_repo == "k8s" and not pod_states:
                # Ignore non frontend/backend pods for k8s decisions.
                continue
            raw_log = _build_raw_log(log_entry, pod_name, signal, pod_state_str, decision_ctx)
            return anomaly_type, target_repo, pod_name, raw_log

    if POLLER_DEBUG:
        logger.info(
            "No anomaly match for _id=%s timestamp=%s cpu=%s rps=%s keys=%s",
            log_entry.get("_id"),
            log_entry.get("timestamp"),
            cpu_pct,
            rps,
            list(log_entry.keys()),
        )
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
        "anomaly_type": anomaly_type,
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
    """Process all new log entries after last seen _id and evaluate anomalies."""
    global _last_seen_timestamp, _last_seen_id
    try:
        query = {}
        if _last_seen_id is not None:
            query = {"_id": {"$gt": _last_seen_id}}
        cursor = collection.find(query).sort("_id", 1)
    except Exception as exc:
        logger.error("MongoDB read error: %s", exc)
        return

    docs = list(cursor)
    if not docs:
        logger.debug("No new documents found after %s.", _last_seen_timestamp)
        return
    if POLLER_DEBUG:
        logger.info("Poller fetched %d new docs from MongoDB.", len(docs))

    for doc in docs:
        _last_seen_id = doc.get("_id")
        entry_ts = _extract_entry_timestamp(doc)
        if entry_ts is not None:
            if _last_seen_timestamp is not None and entry_ts <= _last_seen_timestamp:
                continue
            _last_seen_timestamp = entry_ts
        else:
            logger.warning(
                "Log entry has no parseable timestamp fields. Keys=%s",
                list(doc.keys()),
            )

        result = _detect_anomaly(doc)
        if result is None:
            if POLLER_DEBUG:
                logger.info("Doc _id=%s produced no actionable anomaly.", doc.get("_id"))
            continue

        anomaly_type, target_repo, pod_name, raw_log = result
        debounce_key = f"{pod_name}::{anomaly_type}"

        if _is_debounced(debounce_key):
            logger.info(
                "🔇 Debounced %s for pod=%s (within %ds window)",
                anomaly_type, pod_name, DEBOUNCE_TTL_S,
            )
            continue

        _mark_triggered(debounce_key)
        _dispatch_to_triage(anomaly_type, target_repo, pod_name, raw_log)

    if docs:
        logger.debug(
            "Processed %d new log entries. Last seen _id=%s cutoff=%s",
            len(docs),
            _last_seen_id,
            _last_seen_timestamp.isoformat() if _last_seen_timestamp else "None",
        )


def main():
    global _last_seen_timestamp, _last_seen_id
    if not MONGO_URI:
        logger.error("LOG_DB_URI is not set. Set it in your .env file. Exiting.")
        return

    configured_start = _parse_start_timestamp(POLL_START_FROM_UTC)
    _last_seen_timestamp = configured_start or datetime.now(timezone.utc)
    _last_seen_id = None

    logger.info("Connecting to MongoDB at %s…", MONGO_URI[:40] + "…")
    client = MongoClient(MONGO_URI)
    collection = client[DB_NAME][COLLECTION_NAME]
    logger.info(
        "✅ Connected. Polling every %ds (debounce=%ds), starting after %s…",
        POLL_INTERVAL_S, DEBOUNCE_TTL_S, _last_seen_timestamp.isoformat(),
    )

    while True:
        poll_once(collection)
        time.sleep(POLL_INTERVAL_S)


if __name__ == "__main__":
    main()
