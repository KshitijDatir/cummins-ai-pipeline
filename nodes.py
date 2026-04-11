"""
nodes.py
--------
All LangGraph node functions for the self-healing pipeline.

Node execution order (happy path):
  Assess_Threat_Level → [router] → Assess_Feasibility → [router]
                                            ├─ solvable  → Draft_Aider_Prompt
                                            │             → Execute_Aider_Worker
                                            │             → Evaluate_Work
                                            │             → Finalize_PR (status=resolved)
                                            └─ not_solvable → Handoff_To_SDE

DoS path:
  Assess_Threat_Level → [router] → Trigger_DoS_Placeholder → END
"""

import json
import logging
import os
import time
import smtplib
import httpx
from email.message import EmailMessage
from datetime import datetime, timezone
from openai import OpenAI

from graph_state import IncidentState
from tracker import issue_tracker

logger = logging.getLogger(__name__)


class _Timer:
    """Tiny context-manager to measure node duration in milliseconds."""
    def __enter__(self):
        self._start = time.perf_counter()
        return self
    def __exit__(self, *_):
        self.ms = int((time.perf_counter() - self._start) * 1000)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
WORKER_BASE_URL    = os.getenv("WORKER_BASE_URL", "https://sufferer-neurosis-datebook.ngrok-free.dev")
WORKER_PATH        = os.getenv("WORKER_PATH", "/k8s-worker")
FASTROUTER_API_KEY = os.getenv("FASTROUTER_API_KEY", "")
FASTROUTER_BASE_URL = os.getenv("FASTROUTER_BASE_URL", "https://go.fastrouter.ai/api/v1")
FASTROUTER_MODEL   = os.getenv("FASTROUTER_MODEL", "anthropic/claude-sonnet-4-20250514")
MAX_ATTEMPTS       = 1

# Manual SDE handoff integrations (Jira + Email)
SDE_HANDOFF_EMAIL_TO = os.getenv("SDE_HANDOFF_EMAIL_TO", "")
SDE_HANDOFF_EMAIL_FROM = os.getenv("SDE_HANDOFF_EMAIL_FROM", "")
SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "true").lower() in ("1", "true", "yes")

JIRA_BASE_URL = os.getenv("JIRA_BASE_URL", "").rstrip("/")
JIRA_PROJECT_KEY = os.getenv("JIRA_PROJECT_KEY", "")
JIRA_EMAIL = os.getenv("JIRA_EMAIL", "")
JIRA_API_TOKEN = os.getenv("JIRA_API_TOKEN", "")
JIRA_ISSUE_TYPE = os.getenv("JIRA_ISSUE_TYPE", "Task")

# ---------------------------------------------------------------------------
# FastRouter / OpenAI-compatible LLM client (lazy singleton)
# ---------------------------------------------------------------------------
_llm_client: OpenAI | None = None

def _get_llm_client() -> OpenAI:
    global _llm_client
    if _llm_client is None:
        _llm_client = OpenAI(
            base_url=FASTROUTER_BASE_URL,
            api_key=FASTROUTER_API_KEY,
        )
    return _llm_client


def _call_llm(system_prompt: str, user_prompt: str) -> str:
    """
    Call Claude Sonnet via the FastRouter API.
    Returns the assistant's text content.
    Raises on API error so the caller can fall back.
    """
    client = _get_llm_client()
    response = client.chat.completions.create(
        model=FASTROUTER_MODEL,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user",   "content": user_prompt},
        ],
        temperature=0.1,   # Low temp for deterministic, precise fixes
        max_tokens=1024,
    )
    return response.choices[0].message.content

# ---------------------------------------------------------------------------
# Node 0 — Assess_Threat_Level  (DoS Circuit Breaker)
# ---------------------------------------------------------------------------

def assess_threat_level(state: IncidentState) -> IncidentState:
    """
    Reads the `is_dos_attack` flag set upstream by the triage API.
    Placeholder for future automated DoS signal detection.
    """
    incident_id   = state["incident_id"]
    is_dos_attack = state["is_dos_attack"]

    with _Timer() as t:
        logger.info(
            "[%s] Threat assessment — is_dos_attack=%s",
            incident_id, is_dos_attack,
        )
        # Future: inspect state["raw_log"] for DoS signals here.

    issue_tracker.append_step(
        incident_id  = incident_id,
        step_name    = "Assess_Threat_Level",
        description  = (
            f"DoS circuit breaker checked. is_dos_attack={is_dos_attack}. "
            + ("⚠️  Attack flag is SET — routing to DoS halt."
               if is_dos_attack else
               "✅ No attack detected — proceeding to normal remediation.")
        ),
        status       = "warn" if is_dos_attack else "ok",
        duration_ms  = t.ms,
        data         = {"is_dos_attack": is_dos_attack, "attacker_ips": state.get("attacker_ips", [])},
    )
    return state


# ---------------------------------------------------------------------------
# Node 0.5 — Trigger_DoS_Placeholder  (Circuit Breaker Halt)
# ---------------------------------------------------------------------------

def trigger_dos_placeholder(state: IncidentState) -> IncidentState:
    """
    Halts the pipeline when a DoS attack flag is detected.
    Logs the attacker IPs for future WAF / NetworkPolicy integration.
    """
    incident_id  = state["incident_id"]
    attacker_ips = state.get("attacker_ips", [])

    with _Timer() as t:
        logger.warning(
            "[%s] 🚨 DoS circuit breaker TRIPPED. Halting remediation. "
            "Attacker IPs: %s", incident_id, attacker_ips,
        )
        # Future: call AWS WAF / K8s NetworkPolicy API here to block IPs.

    msg = (
        "DoS attack detected. Remediation halted. "
        f"Flagged IPs: {attacker_ips}. "
        "Manual network-level intervention required."
    )

    issue_tracker.append_step(
        incident_id = incident_id,
        step_name   = "Trigger_DoS_Placeholder",
        description = (
            f"🚨 Pipeline HALTED by DoS circuit breaker. "
            f"Attacker IPs logged: {attacker_ips}. "
            "Future: trigger AWS WAF / K8s NetworkPolicy to block these IPs."
        ),
        status      = "warn",
        duration_ms = t.ms,
        data        = {"attacker_ips": attacker_ips},
    )
    issue_tracker.update_status(incident_id, "dos_blocked")

    return {
        **state,
        "status": "dos_blocked",
        "manager_instructions": msg,
    }


# ---------------------------------------------------------------------------
# Node 1 — Draft_Aider_Prompt  (AI Manager)
# ---------------------------------------------------------------------------

# Guardrails injected per repo type
_GUARDRAILS = {
    "k8s": (
        "You are an SRE fixing a Kubernetes incident. "
        "PERMITTED memory values (Mi): [128, 256, 512, 1024]. "
        "CPU edits are STRICTLY FORBIDDEN. "
        "Only edit deployment.yaml. Do NOT touch service.yaml, secret.yaml, or namespace.yaml."
    ),
    "app": (
        "You are a backend engineer fixing a Node.js application incident. "
        "Only modify files inside the backend/ directory. "
        "Do NOT change package.json dependencies or any YAML files."
    ),
}

_CHAOS_SIGNALS = {
    "🚨 CHAOS: Simulated 500 Internal Server Error backend response": {
        "type": "app_500_error",
        "description": "Backend is returning 500 errors",
        "fix_hint": "Check error handling middleware and route handlers for unhandled promise rejections",
    },
    "🚨 CHAOS: Simulated 400 Bad Request backend response": {
        "type": "app_400_error",
        "description": "Backend is returning 400 errors",
        "fix_hint": "Check input validation and request parsing logic",
    },
    "🚨 CHAOS: Health check set to fail": {
        "type": "health_check_failure",
        "description": "Health check endpoint is failing causing pod restarts",
        "fix_hint": "Inspect the /health route and ensure it returns 200 when the service is ready",
    },
    "🚨 CHAOS: CPU Loop Triggered - Event loop frozen": {
        "type": "cpu_loop",
        "description": "Synchronous CPU loop is freezing the Node.js event loop",
        "fix_hint": "Find and remove or async-ify the blocking synchronous computation",
    },
    "High CPU usage": {
        "type": "high_cpu_usage",
        "description": "CPU utilization is consistently high and impacting performance",
        "fix_hint": "Optimize hot paths and remove blocking code that causes sustained CPU spikes",
    },
    "CPU usage high": {
        "type": "high_cpu_usage",
        "description": "CPU utilization is consistently high and impacting performance",
        "fix_hint": "Optimize hot paths and remove blocking code that causes sustained CPU spikes",
    },
    "CPU throttling": {
        "type": "high_cpu_usage",
        "description": "Workload is CPU-throttled under load",
        "fix_hint": "Reduce CPU-heavy synchronous work and improve request-path efficiency",
    },
    "OOMKilled": {
        "type": "oom_killed",
        "description": "Pod was killed due to Out-Of-Memory",
        "fix_hint": "Increase memory limit in deployment.yaml to the next permitted tier",
    },
    "CrashLoopBackOff": {
        "type": "crash_loop",
        "description": "Pod is in CrashLoopBackOff — repeatedly crashing",
        "fix_hint": "Investigate container startup errors; may need resource or config fix",
    },
    "Traffic reduced significantly": {
        "type": "scale_down",
        "description": "Traffic/resource requirements have decreased significantly, leading to underutilization.",
        "fix_hint": "Decrease the memory limit/request to the previous permitted tier or reduce the replicas count in deployment.yaml to save costs.",
    },
    "AUTO: SCALE_DOWN_CANDIDATE": {
        "type": "scale_down",
        "description": "Observed low CPU and low request load, indicating over-provisioned resources.",
        "fix_hint": "Reduce memory tier or replicas conservatively in deployment.yaml while keeping service stable.",
    },
    "AUTO: SCALE_UP_CANDIDATE": {
        "type": "scale_up",
        "description": "Observed high CPU or high request load, indicating resource saturation risk.",
        "fix_hint": "Increase memory tier or replicas in deployment.yaml to handle load safely.",
    },
    "AUTO: SCALE_UP_MEMORY_CANDIDATE": {
        "type": "scale_up_memory",
        "description": "Memory pressure detected or CPU growth should first be handled by increasing memory tier.",
        "fix_hint": "Increase memory request/limit to the next permitted tier in deployment.yaml. Do not change CPU values.",
    },
    "AUTO: SCALE_UP_REPLICAS_CANDIDATE": {
        "type": "scale_up_replicas",
        "description": "CPU/load remains high after memory headroom; scale replicas is preferred.",
        "fix_hint": "Increase replicas conservatively in deployment.yaml while keeping memory tier stable.",
    },
    "Peak traffic spike detected": {
        "type": "scale_up",
        "description": "Traffic spike detected and capacity may be insufficient.",
        "fix_hint": "Scale up replicas or resource limits in deployment.yaml to stabilize service.",
    },
    "Sudden traffic spike detected": {
        "type": "scale_up",
        "description": "Traffic spike detected and capacity may be insufficient.",
        "fix_hint": "Scale up replicas or resource limits in deployment.yaml to stabilize service.",
    },
    "CPU usage threshold exceeded": {
        "type": "scale_up_replicas",
        "description": "CPU saturation detected under heavy load.",
        "fix_hint": "Scale replicas safely in deployment.yaml and optimize hot paths to reduce CPU pressure.",
    },
}


def _detect_anomaly(raw_log: str) -> dict:
    """Scan raw_log for known chaos / anomaly markers."""
    raw_log_lower = raw_log.lower()
    if (
        "low cpu usage" in raw_log_lower
        or "cpu usage low" in raw_log_lower
        or "underutilized cpu" in raw_log_lower
    ):
        # Low CPU utilization should not be treated as an error.
        return {
            "type": "scale_down",
            "description": "Resource utilization is low (CPU underutilized).",
            "fix_hint": "Scale down safely by reducing replicas or memory where appropriate.",
        }
    for signal, meta in _CHAOS_SIGNALS.items():
        if signal in raw_log:
            return meta
    return {
        "type": "unknown",
        "description": "Unclassified anomaly detected in logs",
        "fix_hint": "Investigate logs carefully and apply the minimal safe change",
    }


def _is_ai_feasible(target_repo: str, anomaly: dict) -> bool:
    """Return True when we can confidently route this incident to AI remediation."""
    if target_repo not in ("app", "k8s"):
        return False
    return anomaly.get("type") != "unknown"


def _build_handoff_email_body(state: IncidentState, jira_key: str) -> str:
    incident_id = state["incident_id"]
    target_repo = state["target_repo"]
    status = state.get("status", "sde_handoff")
    anomaly = _detect_anomaly(state.get("raw_log", ""))
    anomaly_type = anomaly.get("type", "unknown")
    anomaly_description = anomaly.get("description", "No anomaly description available.")
    manager_notes = state.get("manager_instructions", "")
    aider_output = state.get("aider_output", "")
    raw_log = state.get("raw_log", "")
    jira_line = f"Jira Ticket: {jira_key}" if jira_key else "Jira Ticket: not created"

    structured_fields = {
        "incident_id": incident_id,
        "target_repo": target_repo,
        "status": status,
        "anomaly_type": anomaly_type,
        "anomaly_description": anomaly_description,
        "attempt_count": state.get("attempt_count", 0),
        "is_dos_attack": state.get("is_dos_attack", False),
        "attacker_ips": state.get("attacker_ips", []),
        "jira_ticket": jira_key or "not_created",
    }

    human_description = (
        f"Incident {incident_id} requires manual Infra/DevOps SDE handoff. "
        f"The system classified this as '{anomaly_type}' for repo '{target_repo}'. "
        f"Automatic remediation was stopped and manual triage is required."
    )

    max_block_chars = 12000
    raw_log_block = raw_log if len(raw_log) <= max_block_chars else (
        raw_log[:max_block_chars] + "\n... [truncated]"
    )
    aider_output_block = aider_output if len(aider_output) <= max_block_chars else (
        aider_output[:max_block_chars] + "\n... [truncated]"
    )

    return (
        f"Manual handoff required for incident {incident_id}\n\n"
        f"Human-readable description:\n{human_description}\n\n"
        f"{jira_line}\n"
        f"Target repo: {target_repo}\n"
        f"Current status: {status}\n\n"
        f"Structured incident fields (JSON):\n"
        f"{json.dumps(structured_fields, indent=2)}\n\n"
        f"Manager notes:\n{manager_notes or 'No manager notes captured.'}\n\n"
        f"Raw log:\n{raw_log_block or 'No raw log provided.'}\n\n"
        f"Aider output:\n{aider_output_block or 'No aider output available.'}\n"
    )


def _jira_adf_description(text: str) -> dict:
    """Convert plain text into Jira ADF document format (required by Jira Cloud v3)."""
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        lines = ["Manual SDE handoff requested."]
    return {
        "type": "doc",
        "version": 1,
        "content": [
            {
                "type": "paragraph",
                "content": [{"type": "text", "text": line}],
            }
            for line in lines
        ],
    }


def _extract_jira_error(resp: httpx.Response) -> str:
    try:
        body = resp.json()
    except Exception:
        return resp.text[:500]

    messages = []
    if isinstance(body, dict):
        error_messages = body.get("errorMessages")
        if isinstance(error_messages, list):
            messages.extend(str(x) for x in error_messages if x)
        errors = body.get("errors")
        if isinstance(errors, dict):
            messages.extend(f"{k}: {v}" for k, v in errors.items())
    return "; ".join(messages) if messages else str(body)[:500]


def _create_jira_handoff_ticket(state: IncidentState) -> tuple[str, str]:
    """
    Create a Jira issue for manual Infra/DevOps SDE triage.
    Returns (jira_key, error_message). On success error_message is empty.
    """
    if not all([JIRA_BASE_URL, JIRA_PROJECT_KEY, JIRA_EMAIL, JIRA_API_TOKEN]):
        return "", "Missing Jira config (JIRA_BASE_URL/JIRA_PROJECT_KEY/JIRA_EMAIL/JIRA_API_TOKEN)."

    incident_id = state["incident_id"]
    summary = f"[AIOps] Manual SDE handoff required - {incident_id}"
    description = _build_handoff_email_body(state, jira_key="")
    payload_v3 = {
        "fields": {
            "project": {"key": JIRA_PROJECT_KEY},
            "summary": summary,
            "description": _jira_adf_description(description),
            "issuetype": {"name": JIRA_ISSUE_TYPE},
            "labels": ["aiops", "sde-handoff"],
        }
    }
    payload_v2_min = {
        "fields": {
            "project": {"key": JIRA_PROJECT_KEY},
            "summary": summary,
            "description": description,
            "issuetype": {"name": JIRA_ISSUE_TYPE},
        }
    }
    try:
        # Jira Cloud preferred path (v3 + ADF)
        resp = httpx.post(
            f"{JIRA_BASE_URL}/rest/api/3/issue",
            json=payload_v3,
            auth=(JIRA_EMAIL, JIRA_API_TOKEN),
            timeout=20.0,
        )
        if resp.status_code < 300:
            key = resp.json().get("key", "")
            if not key:
                return "", "Jira issue created but key missing in response."
            return key, ""

        # Fallback path (v2 + minimal fields) for stricter project screens
        resp_v2 = httpx.post(
            f"{JIRA_BASE_URL}/rest/api/2/issue",
            json=payload_v2_min,
            auth=(JIRA_EMAIL, JIRA_API_TOKEN),
            timeout=20.0,
        )
        if resp_v2.status_code < 300:
            key = resp_v2.json().get("key", "")
            if not key:
                return "", "Jira issue created via v2 but key missing in response."
            return key, ""

        v3_err = _extract_jira_error(resp)
        v2_err = _extract_jira_error(resp_v2)
        return "", (
            f"Jira issue creation failed. "
            f"v3={resp.status_code}: {v3_err} | v2={resp_v2.status_code}: {v2_err}"
        )
    except httpx.HTTPError as exc:
        return "", f"Jira issue creation failed: {exc}"


def _send_handoff_email(state: IncidentState, jira_key: str) -> str:
    """
    Send SDE handoff email notification.
    Returns empty string on success, or an error message.
    """
    recipients = [x.strip() for x in SDE_HANDOFF_EMAIL_TO.split(",") if x.strip()]
    if not recipients:
        return "Missing recipient list (SDE_HANDOFF_EMAIL_TO)."
    if not SDE_HANDOFF_EMAIL_FROM:
        return "Missing sender address (SDE_HANDOFF_EMAIL_FROM)."
    if not SMTP_HOST:
        return "Missing SMTP_HOST for email dispatch."

    incident_id = state["incident_id"]
    subject = f"[AIOps][{incident_id}] Manual handoff required to Infra/DevOps SDE"
    body = _build_handoff_email_body(state, jira_key=jira_key)

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = SDE_HANDOFF_EMAIL_FROM
    msg["To"] = ", ".join(recipients)
    msg.set_content(body)

    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20) as smtp:
            smtp.ehlo()
            if SMTP_USE_TLS:
                smtp.starttls()
                smtp.ehlo()
            if SMTP_USERNAME or SMTP_PASSWORD:
                smtp.login(SMTP_USERNAME, SMTP_PASSWORD)
            smtp.send_message(msg)
        return ""
    except (smtplib.SMTPException, OSError, TimeoutError) as exc:
        return f"Email send failed: {exc}"


def assess_feasibility(state: IncidentState) -> IncidentState:
    """
    Decides whether the incident is suitable for automated AI remediation.
    Unknown/unclassified issues are routed to manual SDE handoff.
    """
    incident_id = state["incident_id"]
    target_repo = state["target_repo"]
    anomaly = _detect_anomaly(state.get("raw_log", ""))
    can_ai_solve = _is_ai_feasible(target_repo, anomaly)

    with _Timer() as t:
        logger.info(
            "[%s] Feasibility check — anomaly=%s target=%s ai_solvable=%s",
            incident_id, anomaly["type"], target_repo, can_ai_solve,
        )

    issue_tracker.append_step(
        incident_id=incident_id,
        step_name="Assess_Feasibility",
        description=(
            f"Feasibility evaluated for anomaly '{anomaly['type']}'. "
            + ("✅ AI remediation is feasible; proceeding to prompt drafting."
               if can_ai_solve else
               "⚠️ AI remediation not feasible; routing to SDE handoff.")
        ),
        status="ok" if can_ai_solve else "warn",
        duration_ms=t.ms,
        data={
            "anomaly_type": anomaly["type"],
            "target_repo": target_repo,
            "ai_solvable": can_ai_solve,
        },
    )

    if can_ai_solve:
        return state

    handoff_msg = (
        "AI remediation is not feasible for this incident. "
        "Create Jira ticket and send email to Infra/DevOps SDE for manual triage."
    )
    issue_tracker.update_status(
        incident_id=incident_id,
        status="sde_handoff",
        anomaly_type=anomaly["type"],
        attempt_count=state.get("attempt_count", 0),
    )
    return {
        **state,
        "status": "sde_handoff",
        "manager_instructions": handoff_msg,
    }


def handoff_to_sde(state: IncidentState) -> IncidentState:
    """Terminal manual-handoff state: route incident to Infra/DevOps SDE."""
    incident_id = state["incident_id"]
    attempt_count = state.get("attempt_count", 0)
    logger.warning("[%s] 📮 Routing incident to SDE handoff (Jira + Email).", incident_id)

    with _Timer() as t:
        jira_key, jira_error = _create_jira_handoff_ticket(state)
        email_error = _send_handoff_email(state, jira_key=jira_key)

    if jira_key:
        logger.info("[%s] Jira handoff ticket created: %s", incident_id, jira_key)
    elif jira_error:
        logger.error("[%s] Jira handoff ticket failed: %s", incident_id, jira_error)

    if not email_error:
        logger.info("[%s] SDE handoff email sent.", incident_id)
    else:
        logger.error("[%s] SDE handoff email failed: %s", incident_id, email_error)

    if jira_key and not email_error:
        step_status = "ok"
    elif jira_key or not email_error:
        step_status = "warn"
    else:
        step_status = "error"

    handoff_msg = (
        "Issue handed off to Infra/DevOps SDE. "
        f"Jira={jira_key if jira_key else 'not_created'}. "
        f"Email={'sent' if not email_error else 'failed'}."
    )

    issue_tracker.append_step(
        incident_id=incident_id,
        step_name="Handoff_To_SDE",
        description=(
            "📮 Automatic remediation stopped. "
            "Manual handoff attempted via Jira + email."
        ),
        status=step_status,
        duration_ms=t.ms,
        data={
            "attempt_count": attempt_count,
            "jira_key": jira_key,
            "jira_error": jira_error,
            "email_error": email_error,
        },
    )
    issue_tracker.update_status(
        incident_id=incident_id,
        status="sde_handoff",
        attempt_count=attempt_count,
    )
    return {
        **state,
        "status": "sde_handoff",
        "manager_instructions": handoff_msg,
    }


# System persona for the AI manager
_SYSTEM_PROMPT = """
You are an expert SRE / DevOps AI Manager. Your job is to analyse an incident
log and produce a precise, machine-executable Aider instruction as valid JSON.

You MUST respond with ONLY a JSON object. No markdown, no explanation outside
the JSON. The JSON must have exactly these keys:
  - "task"        : short snake_case action name
  - "file" OR "directory": the specific file or folder Aider should edit
  - "instruction" : a self-contained, unambiguous fix instruction for Aider
  - "guardrails"  : copy the guardrails string verbatim from the context

If the fix is for a Kubernetes deployment, only ever edit deployment.yaml.
If the fix is for the Node.js app, only change files inside backend/.
""".strip()


def draft_aider_prompt(state: IncidentState) -> IncidentState:
    """
    Uses Claude Sonnet (via FastRouter) as the AI Manager to:
    1. Analyse the raw log snapshot.
    2. Determine the exact minimal fix.
    3. Produce a strict JSON Aider command.

    Falls back to a heuristic prompt if the LLM call fails.
    """
    incident_id  = state["incident_id"]
    target_repo  = state["target_repo"]
    raw_log      = state["raw_log"]
    guardrail    = _GUARDRAILS.get(target_repo, "")
    anomaly      = _detect_anomaly(raw_log)
    attempt      = state["attempt_count"] + 1
    used_llm     = False

    logger.info("[%s] 🧠 Calling Claude Sonnet for anomaly: %s (attempt %d)",
                incident_id, anomaly["type"], attempt)

    # --- Build manager instructions for logging ---
    instructions = (
        f"Incident ID : {incident_id}\n"
        f"Anomaly Type: {anomaly['type']}\n"
        f"Description : {anomaly['description']}\n"
        f"Fix Hint    : {anomaly['fix_hint']}\n"
        f"Guardrails  : {guardrail}\n"
        f"Attempt     : {attempt} / {MAX_ATTEMPTS}"
    )

    # --- Build user prompt for LLM ---
    previous_attempt_note = ""
    if state.get("test_results") and attempt > 1:
        previous_attempt_note = (
            f"\n\nPREVIOUS ATTEMPT ({attempt - 1}) FAILED WITH:\n"
            f"{state['test_results'][:800]}\n"
            "Revise your approach accordingly."
        )

    user_prompt = f"""Analyse the following incident log and produce the Aider fix JSON.

TARGET REPO TYPE : {target_repo}  ('k8s' = edit deployment.yaml | 'app' = edit backend/)
GUARDRAILS       : {guardrail}
ANOMALY DETECTED : {anomaly['type']} — {anomaly['description']}
FIX HINT         : {anomaly['fix_hint']}{previous_attempt_note}

--- RAW LOG (latest snapshot) ---
{raw_log[:3000]}
---

Respond with ONLY the JSON object."""

    # --- Call LLM (Claude via FastRouter) ---
    aider_prompt_str = ""
    llm_error = None
    with _Timer() as t:
        try:
            llm_response = _call_llm(_SYSTEM_PROMPT, user_prompt)
            clean = llm_response.strip().strip("```json").strip("```").strip()
            json.loads(clean)  # validate
            aider_prompt_str = clean
            used_llm = True
            logger.info("[%s] ✅ LLM returned valid JSON prompt (%d chars)",
                        incident_id, len(aider_prompt_str))
        except Exception as exc:
            llm_error = str(exc)
            logger.warning(
                "[%s] ⚠️  LLM call failed (%s). Falling back to heuristic prompt.",
                incident_id, exc,
            )
            # --- Heuristic fallback ---
            if target_repo == "k8s" and anomaly["type"] == "oom_killed":
                fallback_obj = {
                    "task": "fix_oom_kill",
                    "file": "deployment.yaml",
                    "instruction": (
                        "The backend pod was OOMKilled. "
                        "Increase the memory limit for the cummins-backend container "
                        "from its current value to the next permitted tier "
                        "(128Mi → 256Mi → 512Mi → 1024Mi). "
                        "Also increase the memory request proportionally. "
                        "Do NOT change CPU values."
                    ),
                    "guardrails": guardrail,
                }
            elif target_repo == "k8s":
                fallback_obj = {
                    "task": f"fix_{anomaly['type']}",
                    "file": "deployment.yaml",
                    "instruction": (
                        f"{anomaly['description']}. {anomaly['fix_hint']}. "
                        f"Apply the minimal safe change to deployment.yaml. {guardrail}"
                    ),
                    "guardrails": guardrail,
                }
            else:
                fallback_obj = {
                    "task": f"fix_{anomaly['type']}",
                    "directory": "backend/",
                    "instruction": (
                        f"{anomaly['description']}. {anomaly['fix_hint']}. "
                        f"Apply the minimal safe change inside backend/. {guardrail}"
                    ),
                    "guardrails": guardrail,
                }
            aider_prompt_str = json.dumps(fallback_obj, indent=2)

    # --- Write to tracker ---
    issue_tracker.append_step(
        incident_id = incident_id,
        step_name   = "Draft_Aider_Prompt",
        description = (
            f"AI Manager (Claude Sonnet) analysed logs on attempt {attempt}/{MAX_ATTEMPTS}. "
            f"Anomaly: {anomaly['type']} — {anomaly['description']}. "
            + (f"LLM generated a valid JSON fix prompt. Prompt length: {len(aider_prompt_str)} chars."
               if used_llm else
               f"LLM call failed ({llm_error}); heuristic fallback used.")
        ),
        status      = "ok" if used_llm else "warn",
        duration_ms = t.ms,
        data        = {
            "anomaly_type":  anomaly["type"],
            "attempt":       attempt,
            "used_llm":      used_llm,
            "prompt_length": len(aider_prompt_str),
        },
    )
    issue_tracker.update_status(
        incident_id  = incident_id,
        status       = "in_progress",
        anomaly_type = anomaly["type"],
        attempt_count = attempt,
    )

    return {
        **state,
        "status": "in_progress",
        "manager_instructions": instructions,
        "aider_prompt": aider_prompt_str,
    }


# ---------------------------------------------------------------------------
# Node 2 — Execute_Aider_Worker
# ---------------------------------------------------------------------------

def _extract_github_pr_url(text: str) -> str:
    for token in text.replace("\n", " ").split():
        cleaned = token.strip("()[]{}<>,.;'\"")
        if cleaned.startswith("https://github.com") and "/pull/" in cleaned:
            return cleaned
    return ""


def _worker_output_indicates_success(text: str) -> bool:
    raw = (text or "").strip()
    if not raw:
        return False
    if _worker_output_has_explicit_failure(raw):
        return False
    lower = raw.lower()

    # If worker returns JSON string, prefer structured success detection.
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            status = str(obj.get("status", "")).lower()
            message = str(obj.get("message", "")).lower()
            logs = obj.get("logs", [])
            logs_text = " ".join(str(x) for x in logs).lower() if isinstance(logs, list) else ""
            if status == "success":
                if "no changes needed" in logs_text or "no changes needed" in message:
                    return True
                push_signals = [
                    "pushed successfully",
                    "successfully pushed",
                    "push successful",
                    "changes pushed successfully",
                    "pull request created",
                    "pr opened",
                ]
                if any(sig in logs_text for sig in push_signals) or any(sig in message for sig in push_signals):
                    return True
    except (json.JSONDecodeError, TypeError, ValueError):
        pass

    # Strong success signal: PR URL implies push happened.
    if _extract_github_pr_url(raw):
        return True

    # Otherwise require explicit push success wording.
    success_keywords = [
        "pushed successfully",
        "successfully pushed",
        "push successful",
        "changes pushed successfully",
    ]
    if any(kw in lower for kw in success_keywords):
        return True

    return "no changes needed" in lower


def _worker_output_has_explicit_failure(text: str) -> bool:
    raw = (text or "").strip()
    if not raw:
        return True

    lower = raw.lower()
    failure_keywords = [
        "error",
        "failed",
        "rejected",
        "exception",
        "traceback",
        "timeout",
        "unable to",
        "not pushed",
    ]

    # If worker returns JSON string, inspect structured fields.
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            status = str(obj.get("status", "")).lower()
            message = str(obj.get("message", "")).lower()
            if status in ("error", "failed", "failure"):
                return True
            if any(kw in message for kw in failure_keywords):
                return True
    except Exception:
        pass

    return any(kw in lower for kw in failure_keywords)


def execute_aider_worker(state: IncidentState) -> IncidentState:
    """
    Dispatches the fix task to the remote worker endpoint.
    Input : { "prompt": str, "files": [str] }
    Output: plain string
    """
    incident_id = state["incident_id"]
    target_repo = state["target_repo"]
    logger.info("[%s] 🤖 Dispatching to %s worker", incident_id, target_repo.upper())

    # --- Parse aider_prompt JSON to extract instruction and files ---
    try:
        prompt_obj  = json.loads(state["aider_prompt"])
        instruction = prompt_obj.get("instruction", state["aider_prompt"])
        guardrails  = prompt_obj.get("guardrails", "")
        # Determine which file(s) Aider should focus on
        if "file" in prompt_obj:
            files = [prompt_obj["file"]]
        elif "directory" in prompt_obj:
            files = [prompt_obj["directory"]]
        else:
            files = ["deployment.yaml" if target_repo == "k8s" else "backend/"]
    except (json.JSONDecodeError, KeyError):
        instruction = state["aider_prompt"]
        guardrails  = ""
        files = ["deployment.yaml" if target_repo == "k8s" else "backend/"]

    full_prompt = f"{instruction}\n\nGUARDRAILS: {guardrails}".strip() if guardrails else instruction

    pr_url       = ""
    aider_output = ""
    worker_ok    = False

    endpoint = f"{WORKER_BASE_URL.rstrip('/')}{WORKER_PATH}"
    payload  = {
        "prompt": full_prompt,
        "files":  files,
    }
    logger.info(
        "[%s] 📡 Sending to Remote Worker: %s\n  files=%s\n  prompt=%.200s",
        incident_id, endpoint, files, full_prompt,
    )
    with _Timer() as t:
        try:
            resp = httpx.post(endpoint, json=payload, timeout=300.0)
            resp.raise_for_status()
            aider_output = resp.text
            pr_url = _extract_github_pr_url(aider_output)
            worker_ok    = True
            logger.info("[%s] ✅ Remote worker responded OK (len=%d)",
                        incident_id, len(aider_output))
        except Exception as exc:
            aider_output = f"ERROR: Remote worker call failed — {exc}"
            logger.error("[%s] ❌ %s", incident_id, aider_output)

    # --- Tracker write ---
    issue_tracker.append_step(
        incident_id = incident_id,
        step_name   = "Execute_Aider_Worker",
        description = (
            f"{target_repo.upper()} worker {'completed successfully' if worker_ok else 'FAILED'}. "
            + (f"Pull Request opened: {pr_url}" if pr_url else
               f"Output length: {len(aider_output)} chars." if worker_ok else
               f"Worker error: {aider_output[:200]}")
        ),
        status      = "ok" if worker_ok else "error",
        duration_ms = t.ms,
        data        = {
            "worker_ok":      worker_ok,
            "target_repo":    target_repo,
            "endpoint":       endpoint,
            "files":          files,
            "pr_url":         pr_url,
            "output_preview": aider_output[:400],
        },
    )
    if pr_url:
        issue_tracker.update_status(incident_id, "in_progress", pr_url=pr_url)

    return {
        **state,
        "aider_output": aider_output,
    }


# ---------------------------------------------------------------------------
# Node 3 — Evaluate_Work
# ---------------------------------------------------------------------------

def evaluate_work(state: IncidentState) -> IncidentState:
    """
    Parses `test_results` (raw CI logs provided by the orchestrator / human)
    to decide whether the single AI remediation attempt passed.
    If CI logs are absent, it falls back to parsing the worker's string response.
    Any failure routes to manual SDE handoff (no retry loop).
    """
    incident_id   = state["incident_id"]
    test_results  = state.get("test_results", "")
    worker_output = state.get("aider_output", "")
    attempt_count = state.get("attempt_count", 0)

    logger.info("[%s] Evaluating CI results (attempt %d)…", incident_id, attempt_count + 1)

    failure_keywords = ["FAIL", "ERROR", "failed", "error", "Build failed", "Test failed"]
    has_failure = any(kw in test_results for kw in failure_keywords)
    has_ci_text = bool(test_results.strip())

    with _Timer() as t:
        if has_ci_text and not has_failure:
            new_status    = "resolved"
            new_attempt   = attempt_count + 1
            step_desc     = (
                f"✅ CI passed on attempt {new_attempt}/{MAX_ATTEMPTS}. "
                "No failure keywords found in test log. Incident marked resolved."
            )
            step_status   = "ok"
            logger.info("[%s] ✅ CI passed — marking resolved", incident_id)
        elif not has_ci_text:
            new_attempt = attempt_count + 1
            worker_failed = _worker_output_has_explicit_failure(worker_output)
            worker_success = _worker_output_indicates_success(worker_output)
            if worker_success and not worker_failed:
                new_status = "resolved"
                step_status = "ok"
                step_desc = (
                    f"✅ No CI log provided on attempt {new_attempt}/{MAX_ATTEMPTS}. "
                    "Worker output confirms push success. Incident marked resolved."
                )
                logger.info("[%s] ✅ Worker confirmed push success — marking resolved", incident_id)
            else:
                new_status = "sde_handoff"
                step_status = "warn"
                step_desc = (
                    f"⚠️ Worker output did not confirm successful push on attempt "
                    f"{new_attempt}/{MAX_ATTEMPTS}. Routing to Infra/DevOps SDE handoff."
                )
                logger.warning("[%s] Worker did not confirm push success — routing to SDE handoff", incident_id)
        else:
            new_status    = "sde_handoff"
            new_attempt   = attempt_count + 1
            step_desc     = (
                f"⚠️ CI failed on attempt {new_attempt}/{MAX_ATTEMPTS}. "
                "No automatic retry configured. Routing to Infra/DevOps SDE handoff."
            )
            step_status   = "warn"
            logger.warning("[%s] CI failed — routing to SDE handoff", incident_id)

    issue_tracker.append_step(
        incident_id = incident_id,
        step_name   = "Evaluate_Work",
        description = step_desc,
        status      = step_status,
        duration_ms = t.ms,
        data        = {
            "attempt":      new_attempt,
            "has_ci_text":  has_ci_text,
            "has_failure":  has_failure,
            "new_status":   new_status,
            "test_preview": test_results[:300],
            "worker_preview": worker_output[:300],
        },
    )
    issue_tracker.update_status(
        incident_id   = incident_id,
        status        = new_status,
        attempt_count = new_attempt,
    )

    if new_status == "resolved":
        return {**state, "status": "resolved", "attempt_count": new_attempt}
    else:
        return {**state, "status": "sde_handoff", "attempt_count": new_attempt}


# ---------------------------------------------------------------------------
# Node 4 — Finalize_PR
# ---------------------------------------------------------------------------

def finalize_pr(state: IncidentState) -> IncidentState:
    """Final node on the happy path — logs the resolved timeline."""
    incident_id   = state["incident_id"]
    attempt_count = state["attempt_count"]
    aider_output  = state.get("aider_output", "")
    pr_url = _extract_github_pr_url(aider_output)

    logger.info(
        "[%s] 🎉 Incident RESOLVED after %d attempt(s). PR: %s",
        incident_id, attempt_count, pr_url or "(no PR URL parsed)",
    )

    issue_tracker.append_step(
        incident_id = incident_id,
        step_name   = "Finalize_PR",
        description = (
            f"🎉 Incident fully resolved after {attempt_count} attempt(s). "
            + (f"PR merged/open: {pr_url}." if pr_url else
               "Aider worker committed the fix (PR URL not captured in output).")
        ),
        status      = "ok",
        duration_ms = 0,
        data        = {"attempt_count": attempt_count, "pr_url": pr_url},
    )
    issue_tracker.update_status(
        incident_id   = incident_id,
        status        = "resolved",
        attempt_count = attempt_count,
        pr_url        = pr_url or None,
    )

    return {**state, "status": "resolved"}


# ---------------------------------------------------------------------------
# Node 5 — Escalate
# ---------------------------------------------------------------------------

def escalate(state: IncidentState) -> IncidentState:
    """Called when max retries are exhausted without a passing CI run."""
    incident_id   = state["incident_id"]
    attempt_count = state["attempt_count"]

    logger.error(
        "[%s] 🚨 ESCALATED — %d attempts made without resolution. "
        "Manual SDE review required.",
        incident_id, attempt_count,
    )

    issue_tracker.append_step(
        incident_id = incident_id,
        step_name   = "Escalate",
        description = (
            f"🚨 Incident escalated after {attempt_count} failed attempt(s). "
            "All automatic remediation exhausted. Manual SDE review required."
        ),
        status      = "error",
        duration_ms = 0,
        data        = {"attempt_count": attempt_count},
    )
    issue_tracker.update_status(
        incident_id   = incident_id,
        status        = "escalated",
        attempt_count = attempt_count,
    )

    return {**state, "status": "escalated"}
