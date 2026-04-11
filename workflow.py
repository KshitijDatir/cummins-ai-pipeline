"""
workflow.py
-----------
Assembles the LangGraph StateGraph and exposes a `run_incident` helper.

Graph topology:
                         ┌──────────────────────┐
                         │  Assess_Threat_Level  │
                         └──────────┬───────────┘
                                    │
                     ┌──────────────▼──────────────┐
                      │       dos_router            │
                     └──────┬──────────────┬───────┘
               is_dos=True  │              │  is_dos=False
                             ▼              ▼
               Trigger_DoS_Placeholder   Assess_Feasibility
                              │              │
                             END         feasibility_router
                                          │             │
                                      solvable      not_solvable
                                          │             │
                                          ▼             ▼
                                   Draft_Aider_Prompt  Handoff_To_SDE
                                          │             │
                                          ▼            END
                                   Execute_Aider_Worker
                                          │
                                          ▼
                                     Evaluate_Work
                                          │
                                   evaluation_router
                                      │            │
                                   resolved      handoff
                                      │            │
                                      ▼            ▼
                                 Finalize_PR   Handoff_To_SDE
                                      │
                                     END
"""

import logging
from typing import Literal

from langgraph.graph import StateGraph, END

from graph_state import IncidentState
from nodes import (
    assess_threat_level,
    assess_feasibility,
    trigger_dos_placeholder,
    draft_aider_prompt,
    execute_aider_worker,
    evaluate_work,
    finalize_pr,
    handoff_to_sde,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Routing functions
# ---------------------------------------------------------------------------

def dos_router(state: IncidentState) -> Literal["dos", "normal"]:
    """Route based on the DoS circuit breaker flag."""
    return "dos" if state.get("is_dos_attack", False) else "normal"


def evaluation_router(
    state: IncidentState,
) -> Literal["resolved", "handoff"]:
    """Route after Evaluate_Work with no retry loop."""
    status = state.get("status")
    if status == "resolved":
        return "resolved"
    return "handoff"


def feasibility_router(
    state: IncidentState,
) -> Literal["solvable", "not_solvable"]:
    """Route based on feasibility assessment result."""
    return "not_solvable" if state.get("status") == "sde_handoff" else "solvable"


# ---------------------------------------------------------------------------
# Build the graph
# ---------------------------------------------------------------------------

def build_graph() -> StateGraph:
    graph = StateGraph(IncidentState)

    # --- Register nodes ---
    graph.add_node("Assess_Threat_Level",      assess_threat_level)
    graph.add_node("Assess_Feasibility",       assess_feasibility)
    graph.add_node("Trigger_DoS_Placeholder",  trigger_dos_placeholder)
    graph.add_node("Draft_Aider_Prompt",        draft_aider_prompt)
    graph.add_node("Execute_Aider_Worker",      execute_aider_worker)
    graph.add_node("Evaluate_Work",             evaluate_work)
    graph.add_node("Finalize_PR",               finalize_pr)
    graph.add_node("Handoff_To_SDE",            handoff_to_sde)

    # --- Entry point ---
    graph.set_entry_point("Assess_Threat_Level")

    # --- DoS Circuit Breaker ---
    graph.add_conditional_edges(
        "Assess_Threat_Level",
        dos_router,
        {
            "dos":    "Trigger_DoS_Placeholder",
            "normal": "Assess_Feasibility",
        },
    )

    # --- DoS halt → END ---
    graph.add_edge("Trigger_DoS_Placeholder", END)

    # --- Feasibility gate ---
    graph.add_conditional_edges(
        "Assess_Feasibility",
        feasibility_router,
        {
            "solvable": "Draft_Aider_Prompt",
            "not_solvable": "Handoff_To_SDE",
        },
    )

    # --- Normal remediation chain ---
    graph.add_edge("Draft_Aider_Prompt",   "Execute_Aider_Worker")
    graph.add_edge("Execute_Aider_Worker", "Evaluate_Work")

    # --- Evaluation router ---
    graph.add_conditional_edges(
        "Evaluate_Work",
        evaluation_router,
        {
            "resolved":  "Finalize_PR",
            "handoff":   "Handoff_To_SDE",
        },
    )

    # --- Terminal nodes ---
    graph.add_edge("Finalize_PR", END)
    graph.add_edge("Handoff_To_SDE", END)

    return graph.compile()


# Singleton compiled graph
_app = None


def get_compiled_graph():
    global _app
    if _app is None:
        _app = build_graph()
    return _app


# ---------------------------------------------------------------------------
# Public helper — run a single incident through the graph
# ---------------------------------------------------------------------------

def run_incident(initial_state: IncidentState) -> IncidentState:
    """
    Execute the full LangGraph workflow for one incident.

    Args:
        initial_state: A fully-populated IncidentState dict.

    Returns:
        The final IncidentState after graph execution.
    """
    compiled = get_compiled_graph()
    logger.info(
        "🚀 Starting graph for incident %s (target=%s, is_dos=%s)",
        initial_state["incident_id"],
        initial_state["target_repo"],
        initial_state["is_dos_attack"],
    )
    final_state = compiled.invoke(initial_state)
    logger.info(
        "🏁 Graph complete for %s — status=%s",
        initial_state["incident_id"],
        final_state.get("status"),
    )
    return final_state
