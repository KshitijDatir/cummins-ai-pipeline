"""
nodes.py
--------
All LangGraph node functions for the self-healing pipeline.

Node execution order (happy path):
  Assess_Threat_Level → [router] → Draft_Aider_Prompt
                                  → Execute_Aider_Worker
                                  → Evaluate_Work
                                  → Finalize_PR  (status = resolved)
                                  OR loop back   (attempt_count < 3)
                                  OR Escalate    (attempt_count >= 3)

DoS path:
  Assess_Threat_Level → [router] → Trigger_DoS_Placeholder → END
"""

import json
import logging
import os
import time
import httpx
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
AIDER_WORKER_URL   = os.getenv("AIDER_WORKER_URL", "http://localhost:9000")  # app worker
K8S_WORKER_URL     = os.getenv("K8S_WORKER_URL",   "http://192.168.1.56:8000")  # teammate's k8s worker
FASTROUTER_API_KEY = os.getenv("FASTROUTER_API_KEY", "")
FASTROUTER_BASE_URL = os.getenv("FASTROUTER_BASE_URL", "https://go.fastrouter.ai/api/v1")
FASTROUTER_MODEL   = os.getenv("FASTROUTER_MODEL", "anthropic/claude-sonnet-4-20250514")
MAX_ATTEMPTS       = 3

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
}


def _detect_anomaly(raw_log: str) -> dict:
    """Scan raw_log for known chaos / anomaly markers."""
    for signal, meta in _CHAOS_SIGNALS.items():
        if signal in raw_log:
            return meta
    return {
        "type": "unknown",
        "description": "Unclassified anomaly detected in logs",
        "fix_hint": "Investigate logs carefully and apply the minimal safe change",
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

def execute_aider_worker(state: IncidentState) -> IncidentState:
    """
    Dispatches the fix task to the correct worker based on target_repo:

    - 'k8s' → teammate's FastAPI server at K8S_WORKER_URL/k8s-worker
              Input : { "prompt": str, "files": [str] }
              Output: plain string (diff / confirmation)

    - 'app' → our own aider_worker_service at AIDER_WORKER_URL/execute
              Input : { "incident_id": str, "target_repo": str, "aider_prompt": str }
              Output: { "output": str, "pr_url": str }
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

    # -----------------------------------------------------------------------
    # K8S path — call teammate's worker at 192.168.1.56
    # -----------------------------------------------------------------------
    if target_repo == "k8s":
        endpoint = f"{K8S_WORKER_URL}/k8s-worker"
        payload  = {
            "prompt": full_prompt,
            "files":  files,
        }
        logger.info(
            "[%s] 📡 Sending to K8s Worker: %s\n  files=%s\n  prompt=%.200s",
            incident_id, endpoint, files, full_prompt,
        )
        with _Timer() as t:
            try:
                resp = httpx.post(endpoint, json=payload, timeout=300.0)
                resp.raise_for_status()
                aider_output = resp.text          # output is a plain string
                worker_ok    = True
                logger.info("[%s] ✅ K8s worker responded OK (len=%d)",
                            incident_id, len(aider_output))
            except Exception as exc:
                aider_output = f"ERROR: K8s worker call failed — {exc}"
                logger.error("[%s] ❌ %s", incident_id, aider_output)

    # -----------------------------------------------------------------------
    # App path — call our own aider_worker_service.py
    # -----------------------------------------------------------------------
    else:
        endpoint = f"{AIDER_WORKER_URL}/execute"
        payload  = {
            "incident_id": incident_id,
            "target_repo": target_repo,
            "aider_prompt": state["aider_prompt"],
        }
        logger.info(
            "[%s] 📡 Sending to App Worker: %s",
            incident_id, endpoint,
        )
        with _Timer() as t:
            try:
                resp = httpx.post(endpoint, json=payload, timeout=300.0)
                resp.raise_for_status()
                result       = resp.json()
                aider_output = result.get("output", "")
                pr_url       = result.get("pr_url", "")
                worker_ok    = True
                logger.info("[%s] ✅ App worker responded OK. PR: %s",
                            incident_id, pr_url)
            except Exception as exc:
                aider_output = f"ERROR: App worker call failed — {exc}"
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
    to decide whether the fix passed or needs to retry.
    """
    incident_id   = state["incident_id"]
    test_results  = state.get("test_results", "")
    attempt_count = state.get("attempt_count", 0)

    logger.info("[%s] Evaluating CI results (attempt %d)…", incident_id, attempt_count + 1)

    failure_keywords = ["FAIL", "ERROR", "failed", "error", "Build failed", "Test failed"]
    has_failure = any(kw in test_results for kw in failure_keywords)

    with _Timer() as t:
        if not has_failure and test_results.strip():
            new_status    = "resolved"
            new_attempt   = attempt_count + 1
            step_desc     = (
                f"✅ CI passed on attempt {new_attempt}/{MAX_ATTEMPTS}. "
                "No failure keywords found in test log. Incident marked resolved."
            )
            step_status   = "ok"
            logger.info("[%s] ✅ CI passed — marking resolved", incident_id)
        elif attempt_count + 1 >= MAX_ATTEMPTS:
            new_status    = "escalated"
            new_attempt   = attempt_count + 1
            step_desc     = (
                f"🚨 Max attempts ({MAX_ATTEMPTS}) reached without passing CI. "
                "Incident escalated for manual SDE review."
            )
            step_status   = "error"
            logger.warning("[%s] 🚨 Max attempts reached — escalating", incident_id)
        else:
            new_status    = state.get("status", "in_progress")
            new_attempt   = attempt_count + 1
            step_desc     = (
                f"🔁 CI failed on attempt {new_attempt}/{MAX_ATTEMPTS}. "
                "Failure keywords detected in test log. Will retry with revised Aider prompt."
            )
            step_status   = "warn"
            logger.info("[%s] 🔁 CI failed — retrying", incident_id)

    issue_tracker.append_step(
        incident_id = incident_id,
        step_name   = "Evaluate_Work",
        description = step_desc,
        status      = step_status,
        duration_ms = t.ms,
        data        = {
            "attempt":      new_attempt,
            "has_failure":  has_failure,
            "new_status":   new_status,
            "test_preview": test_results[:300],
        },
    )
    issue_tracker.update_status(
        incident_id   = incident_id,
        status        = new_status,
        attempt_count = new_attempt,
    )

    if new_status == "resolved":
        return {**state, "status": "resolved", "attempt_count": new_attempt}
    elif new_status == "escalated":
        return {**state, "status": "escalated", "attempt_count": new_attempt}
    else:
        return {**state, "attempt_count": new_attempt}


# ---------------------------------------------------------------------------
# Node 4 — Finalize_PR
# ---------------------------------------------------------------------------

def finalize_pr(state: IncidentState) -> IncidentState:
    """Final node on the happy path — logs the resolved timeline."""
    incident_id   = state["incident_id"]
    attempt_count = state["attempt_count"]
    aider_output  = state.get("aider_output", "")
    pr_url        = ""
    # Extract PR URL from aider_output if present
    if "https://" in aider_output:
        for token in aider_output.split():
            if token.startswith("https://github.com"):
                pr_url = token.strip()
                break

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
