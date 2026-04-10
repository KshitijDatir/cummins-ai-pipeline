"""
api_server.py
-------------
FastAPI Triage Gateway — the single entry-point for the AI pipeline.

Endpoints:
  POST /trigger-triage     — Accepts an incident payload, attaches guardrails,
                             and runs it through the LangGraph workflow.
  GET  /incident/{id}      — Look up a past incident result from memory.
  GET  /health             — Liveness probe.

The server runs the LangGraph graph synchronously inside a thread-pool
executor so FastAPI's async event loop is not blocked.
"""

import os
import uuid
import logging
import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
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
# In-memory incident store  { incident_id → final IncidentState }
# ---------------------------------------------------------------------------
_incident_store: dict[str, dict] = {}

# Thread pool for running the synchronous LangGraph graph
_executor = ThreadPoolExecutor(max_workers=4)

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
# Background task — runs the graph in a thread
# ---------------------------------------------------------------------------

def _run_graph_in_background(initial_state: IncidentState) -> None:
    incident_id = initial_state["incident_id"]
    try:
        final_state = run_incident(initial_state)
        _incident_store[incident_id] = final_state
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


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/health", tags=["System"])
def health_check():
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}


@app.post("/trigger-triage", response_model=TriageResponse, tags=["Triage"])
def trigger_triage(req: TriageRequest, background_tasks: BackgroundTasks):
    """
    Primary ingestion endpoint.

    - Validates and attaches guardrails to the incoming incident.
    - Kicks off the LangGraph self-healing workflow in the background.
    - Returns immediately with the assigned incident_id so the caller can
      poll GET /incident/{id} for the final result.
    """
    try:
        initial_state = _build_initial_state(req)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    incident_id = initial_state["incident_id"]

    # Store a "pending" entry immediately so /incident/{id} can return early
    _incident_store[incident_id] = {**initial_state}

    # Create the tracker document in MongoDB immediately
    issue_tracker.create_issue(
        incident_id   = incident_id,
        target_repo   = req.target_repo,
        raw_log       = req.raw_log,
        is_dos_attack = req.is_dos_attack,
        attacker_ips  = req.attacker_ips,
    )

    logger.info(
        "📥 Received %s — target=%s  is_dos=%s",
        incident_id, req.target_repo, req.is_dos_attack,
    )

    background_tasks.add_task(_run_graph_in_background, initial_state)

    return TriageResponse(
        incident_id=incident_id,
        status="pending",
        message=(
            f"Incident {incident_id} accepted. "
            "Graph is running in the background. "
            f"Poll GET /incident/{incident_id} for the result."
        ),
    )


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
