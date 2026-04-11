"""
graph_state.py
--------------
Defines the central LangGraph state schema for the self-healing pipeline.

DoS Circuit Breaker:
  `is_dos_attack` is a feature-flag placeholder. It is set externally (e.g. by
  a future threat-detection system) before an incident is submitted to the
  /trigger-triage endpoint. When True, the LangGraph router immediately diverts
  to Trigger_DoS_Placeholder and halts all remediation, preventing the AI from
  wasting cycles trying to "fix" a traffic flood.
"""

from typing import TypedDict, Literal, List, Optional


class IncidentState(TypedDict):
    # ── Identity ─────────────────────────────────────────────────────────────
    incident_id: str                        # Unique ID, e.g. "INC-0042"
    target_repo: Literal["app", "k8s"]     # Which repo Aider should touch

    # ── Raw signal ───────────────────────────────────────────────────────────
    raw_log: str                            # The full log snapshot as a string

    # ── DoS Circuit Breaker (future feature) ─────────────────────────────────
    is_dos_attack: bool                     # Set externally; skips remediation
    attacker_ips: List[str]                 # Placeholder for future WAF block

    # ── AI Manager outputs ───────────────────────────────────────────────────
    manager_instructions: str              # Reasoning + fix plan from LLM
    aider_prompt: str                      # Strict JSON command for Aider

    # ── Aider Worker response ────────────────────────────────────────────────
    aider_output: str                      # Stdout / PR URL from worker

    # ── Evaluation / CI ──────────────────────────────────────────────────────
    test_results: str                      # Raw CI logs fed back into graph
    attempt_count: int                     # Number of AI attempts (single-shot)

    # ── Lifecycle ────────────────────────────────────────────────────────────
    status: Literal[
        "pending",
        "in_progress",
        "resolved",
        "dos_blocked",
        "sde_handoff",
        "escalated",
    ]
    error_message: Optional[str]           # populated on unexpected failures
