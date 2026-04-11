"""
api_server.py
-------------
FastAPI Triage Gateway — the single entry-point for the AI pipeline.

Endpoints:
  POST /trigger-triage     — Accepts an incident payload, attaches guardrails,
                             and runs it through the LangGraph workflow.
  GET  /incident/{id}      — Look up a past incident result from memory.
  GET  /health             — Liveness probe.

The server enqueues incidents and processes them with a single background
worker so only one alert is handled at a time.
"""

import os
import uuid
import logging
from collections import deque
from datetime import datetime, timezone
from threading import Lock, Thread
from typing import Optional, List

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
import uvicorn
from dotenv import load_dotenv

load_dotenv()

from graph_state import IncidentState
from workflow import run_incident
from tracker import issue_tracker
from poller_job import main as poller_main

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [api_server] %(levelname)s %(message)s",
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# FastAPI App
# ---------------------------------------------------------------------------
app = FastAPI(
    title="AIOps Self-Healing Triage API",
    description=(
        "Receives incident payloads, attaches guardrails, runs the LangGraph "
        "decision engine, and dispatches Aider to fix the root cause."
    ),
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# In-memory incident store  { incident_id → current/final IncidentState }
# ---------------------------------------------------------------------------
_incident_store: dict[str, dict] = {}

# Single-worker queue + signature-based dedupe
_incident_queue: deque[IncidentState] = deque()
_queue_lock = Lock()
_queue_worker_running = False
_active_signature_to_incident: dict[str, str] = {}
_incident_to_signature: dict[str, str] = {}
_poller_thread_started = False

_ANOMALY_SIGNATURE_RULES = [
    ("CHAOS: Simulated 500", "app_500_error"),
    ("CHAOS: Simulated 400", "app_400_error"),
    ("CHAOS: Health check", "health_check_failure"),
    ("CHAOS: CPU Loop", "cpu_loop"),
    ("OOMKilled", "oom_killed"),
    ("CrashLoopBackOff", "crash_loop"),
    ("ImagePullBackOff", "image_pull"),
]


def _start_poller_thread_once() -> None:
    global _poller_thread_started
    if _poller_thread_started:
        return
    t = Thread(target=poller_main, name="mongo-log-poller", daemon=True)
    t.start()
    _poller_thread_started = True
    logger.info("🔄 Started embedded poller thread from api_server.")

# ---------------------------------------------------------------------------
# Request / Response schemas
# ---------------------------------------------------------------------------

class TriageRequest(BaseModel):
    """Payload sent by the poller or an external system to start remediation."""

    incident_id: Optional[str] = Field(
        default=None,
        description="If omitted, a unique INC-XXXX ID is auto-generated.",
    )
    target_repo: str = Field(
        ...,
        description="Which repo to fix: 'app' (Node.js) or 'k8s' (YAML).",
    )
    raw_log: str = Field(
        ...,
        description="Full log snapshot to be analysed by the AI manager.",
    )
    anomaly_type: Optional[str] = Field(
        default=None,
        description="Optional upstream anomaly type used for queue de-duplication.",
    )

    # DoS Circuit Breaker fields — set by an upstream threat detector
    is_dos_attack: bool = Field(
        default=False,
        description=(
            "Feature-flag for the DoS circuit breaker. "
            "When True, normal remediation is halted immediately."
        ),
    )
    attacker_ips: List[str] = Field(
        default_factory=list,
        description="Placeholder IP list for future WAF/NetworkPolicy block.",
    )

    # Optional pre-seeded test results (for retry loops)
    test_results: Optional[str] = Field(
        default="",
        description="Raw CI log text injected from GitHub Actions or manual run.",
    )


class TriageResponse(BaseModel):
    incident_id: str
    status: str
    message: str


class IncidentResult(BaseModel):
    incident_id: str
    status: str
    manager_instructions: str
    aider_output: str
    attempt_count: int
    is_dos_attack: bool


# ---------------------------------------------------------------------------
# Guardrails per repo type
# ---------------------------------------------------------------------------
_GUARDRAILS = {
    "k8s": (
        "Permitted memory values (Mi): [128, 256, 512, 1024]. "
        "CPU edits are STRICTLY FORBIDDEN. "
        "Only edit deployment.yaml."
    ),
    "app": (
        "Only modify files inside the backend/ directory. "
        "Do NOT change package.json dependencies or any YAML files."
    ),
}


def _build_initial_state(req: TriageRequest) -> IncidentState:
    incident_id = req.incident_id or f"INC-{uuid.uuid4().hex[:6].upper()}"
    if req.target_repo not in ("app", "k8s"):
        raise ValueError(f"target_repo must be 'app' or 'k8s', got '{req.target_repo}'")

    return IncidentState(
        incident_id=incident_id,
        target_repo=req.target_repo,
        raw_log=req.raw_log,
        is_dos_attack=req.is_dos_attack,
        attacker_ips=req.attacker_ips,
        manager_instructions="",
        aider_prompt="",
        aider_output="",
        test_results=req.test_results or "",
        attempt_count=0,
        status="pending",
        error_message=None,
    )


# ---------------------------------------------------------------------------
# Queue + de-duplication helpers
# ---------------------------------------------------------------------------

def _derive_anomaly_type(raw_log: str) -> str:
    for signal, anomaly_type in _ANOMALY_SIGNATURE_RULES:
        if signal in raw_log:
            return anomaly_type
    return "unknown"


def _build_signature(req: TriageRequest) -> str:
    anomaly_type = (req.anomaly_type or "").strip() or _derive_anomaly_type(req.raw_log)
    return f"{req.target_repo}:{anomaly_type}"


def _find_active_duplicate(signature: str) -> Optional[str]:
    with _queue_lock:
        return _active_signature_to_incident.get(signature)


def _enqueue_incident(initial_state: IncidentState, signature: str) -> tuple[int, bool]:
    global _queue_worker_running
    incident_id = initial_state["incident_id"]
    with _queue_lock:
        _incident_queue.append(initial_state)
        _incident_to_signature[incident_id] = signature
        _active_signature_to_incident[signature] = incident_id
        queue_position = len(_incident_queue)
        should_start_worker = not _queue_worker_running
        if should_start_worker:
            _queue_worker_running = True
    return queue_position, should_start_worker


def _process_queue_worker() -> None:
    global _queue_worker_running
    while True:
        with _queue_lock:
            if not _incident_queue:
                _queue_worker_running = False
                return
            initial_state = _incident_queue.popleft()

        incident_id = initial_state["incident_id"]
        final_status = "escalated"
        _incident_store[incident_id] = {**initial_state, "status": "in_progress"}
        logger.info("🧵 Queue worker processing %s", incident_id)

        try:
            final_state = run_incident(initial_state)
            _incident_store[incident_id] = final_state
            final_status = str(final_state.get("status", "escalated"))
            logger.info(
                "📋 Stored final state for %s — status=%s",
                incident_id,
                final_state.get("status"),
            )
        except Exception as exc:
            logger.exception("Unhandled error in graph for %s: %s", incident_id, exc)
            _incident_store[incident_id] = {
                **initial_state,
                "status": "escalated",
                "error_message": str(exc),
            }
            final_status = "escalated"
        finally:
            with _queue_lock:
                signature = _incident_to_signature.pop(incident_id, None)
                if signature and _active_signature_to_incident.get(signature) == incident_id:
                    # Keep similar-issue lock active until the first one is truly resolved.
                    if final_status == "resolved":
                        _active_signature_to_incident.pop(signature, None)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.on_event("startup")
def _startup_tasks() -> None:
    _start_poller_thread_once()


@app.get("/health", tags=["System"])
def health_check():
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}


@app.post("/trigger-triage", response_model=TriageResponse, tags=["Triage"])
def trigger_triage(req: TriageRequest, background_tasks: BackgroundTasks):
    """
    Primary ingestion endpoint.

    - Validates incident input.
    - De-duplicates similar active incidents by signature.
    - Queues accepted incidents for single-worker processing.
    - Returns immediately with incident_id for polling.
    """
    try:
        initial_state = _build_initial_state(req)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    signature = _build_signature(req)
    duplicate_incident_id = _find_active_duplicate(signature)
    if duplicate_incident_id:
        logger.info(
            "🔁 Ignoring duplicate signature=%s; active incident=%s",
            signature, duplicate_incident_id,
        )
        return TriageResponse(
            incident_id=duplicate_incident_id,
            status="duplicate_ignored",
            message=(
                f"Similar incident already active as {duplicate_incident_id}. "
                "Duplicate alert ignored until the active incident is resolved."
            ),
        )

    incident_id = initial_state["incident_id"]
    _incident_store[incident_id] = {**initial_state}

    issue_tracker.create_issue(
        incident_id=incident_id,
        target_repo=req.target_repo,
        raw_log=req.raw_log,
        is_dos_attack=req.is_dos_attack,
        attacker_ips=req.attacker_ips,
    )

    queue_position, should_start_worker = _enqueue_incident(initial_state, signature)

    logger.info(
        "📥 Accepted %s — target=%s is_dos=%s signature=%s queue_position=%d",
        incident_id, req.target_repo, req.is_dos_attack, signature, queue_position,
    )
    if should_start_worker:
        background_tasks.add_task(_process_queue_worker)

    return TriageResponse(
        incident_id=incident_id,
        status="pending",
        message=(
            f"Incident {incident_id} queued (position={queue_position}). "
            "Only one alert is processed at a time. "
            f"Poll GET /incident/{incident_id} for the result."
        ),
    )


def _build_test_req(
    target_repo: str,
    raw_log: str,
    anomaly_type: Optional[str] = None,
    is_dos_attack: bool = False,
) -> TriageRequest:
    return TriageRequest(
        incident_id=None,
        target_repo=target_repo,
        raw_log=raw_log,
        anomaly_type=anomaly_type,
        is_dos_attack=is_dos_attack,
        attacker_ips=["203.0.113.10"] if is_dos_attack else [],
        test_results="",
    )


@app.post("/edge-test/code-edit-app", response_model=TriageResponse, tags=["Edge Tests"])
def edge_test_code_edit_app(background_tasks: BackgroundTasks):
    req = _build_test_req(
        target_repo="app",
        anomaly_type="health_check_failure",
        raw_log=(
            "🚨 CHAOS: Health check set to fail\n"
            "Pod restart detected after readiness probe failed.\n"
            "Expected: AI routes to app fix workflow."
        ),
    )
    return trigger_triage(req, background_tasks)


@app.post("/edge-test/code-edit-k8s", response_model=TriageResponse, tags=["Edge Tests"])
def edge_test_code_edit_k8s(background_tasks: BackgroundTasks):
    req = _build_test_req(
        target_repo="k8s",
        anomaly_type="oom_killed",
        raw_log=(
            "OOMKilled detected for backend deployment.\n"
            "Container terminated due to memory limit exceeded.\n"
            "Expected: AI routes to k8s fix workflow."
        ),
    )
    return trigger_triage(req, background_tasks)


@app.post("/edge-test/k8s-reduce-memory", response_model=TriageResponse, tags=["Edge Tests"])
def edge_test_k8s_reduce_memory(background_tasks: BackgroundTasks):
    req = _build_test_req(
        target_repo="k8s",
        anomaly_type="scale_down",
        raw_log=(
            "Traffic reduced significantly for backend service.\n"
            "Current memory allocation appears higher than needed.\n"
            "Expected: AI proposes safe memory reduction in deployment.yaml."
        ),
    )
    return trigger_triage(req, background_tasks)


@app.post("/edge-test/dos-block", response_model=TriageResponse, tags=["Edge Tests"])
def edge_test_dos_block(background_tasks: BackgroundTasks):
    req = _build_test_req(
        target_repo="app",
        anomaly_type="dos_attack",
        raw_log=(
            "Traffic spike observed across ingress with repeated malicious requests.\n"
            "Expected: DoS circuit breaker path."
        ),
        is_dos_attack=True,
    )
    return trigger_triage(req, background_tasks)


@app.post("/edge-test/sde-redirect", response_model=TriageResponse, tags=["Edge Tests"])
def edge_test_sde_redirect(background_tasks: BackgroundTasks):
    req = _build_test_req(
        target_repo="app",
        anomaly_type="unknown",
        raw_log=(
            "Unknown runtime corruption signature in backend service.\n"
            "No known chaos marker present.\n"
            "Expected: Feasibility fails -> SDE handoff."
        ),
    )
    return trigger_triage(req, background_tasks)


@app.post("/edge-test/duplicate-alert", tags=["Edge Tests"])
def edge_test_duplicate_alert(background_tasks: BackgroundTasks):
    req = _build_test_req(
        target_repo="app",
        anomaly_type="health_check_failure",
        raw_log=(
            "🚨 CHAOS: Health check set to fail\n"
            "Duplicate alert simulation for same signature.\n"
            "Expected: first accepted, second duplicate_ignored."
        ),
    )
    first = trigger_triage(req, background_tasks)
    second = trigger_triage(req, background_tasks)
    return {"first": first.model_dump(), "second": second.model_dump()}


@app.get("/incident/{incident_id}", response_model=IncidentResult, tags=["Triage"])
def get_incident(incident_id: str):
    """Return the current or final state of a given incident."""
    state = _incident_store.get(incident_id)
    if state is None:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
    return IncidentResult(
        incident_id=state["incident_id"],
        status=state["status"],
        manager_instructions=state.get("manager_instructions", ""),
        aider_output=state.get("aider_output", ""),
        attempt_count=state.get("attempt_count", 0),
        is_dos_attack=state.get("is_dos_attack", False),
    )


@app.get("/incident/{incident_id}/timeline", tags=["Tracker"])
def get_incident_timeline(incident_id: str):
    """
    Return the full issue document (including step-by-step timeline)
    from the MongoDB tracker database.
    """
    doc = issue_tracker.get_issue(incident_id)
    if doc is None:
        raise HTTPException(
            status_code=404,
            detail=f"Issue '{incident_id}' not found in tracker DB.",
        )
    return doc


@app.get("/issues", tags=["Tracker"])
def list_all_issues(limit: int = 50):
    """
    Return the N most recent issues from the tracker MongoDB (newest first).
    Each document includes the full timeline array for dashboard rendering.
    """
    docs = issue_tracker.list_issues(limit=limit)
    return {"issues": docs, "total": len(docs)}


@app.get("/incidents", tags=["Triage"])
def list_incidents_memory():
    """List all incidents tracked in memory (most recent first) — lightweight."""
    results = [
        {
            "incident_id":   inc_id,
            "status":        state.get("status"),
            "target_repo":   state.get("target_repo"),
            "is_dos_attack": state.get("is_dos_attack"),
            "attempt_count": state.get("attempt_count", 0),
        }
        for inc_id, state in _incident_store.items()
    ]
    return {"incidents": results, "total": len(results)}


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    port = int(os.getenv("TRIAGE_API_PORT", "8000"))
    uvicorn.run("api_server:app", host="0.0.0.0", port=port, reload=False)
