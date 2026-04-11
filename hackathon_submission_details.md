# Hackathon Submission: Cummins AI Self-Healing Pipeline

## 1. Solution Overview

### High-Level Solution
The **Cummins AI Self-Healing Pipeline** is an automated AIOps solution designed to minimize system downtime by closing the loop between incident detection and remediation. Instead of just alerting a human, this system:
1.  **Polls** logs and metrics for anomalies (OOMKills, application crashes, service errors).
2.  **Triages** the incident to differentiate between internal bugs and external threats (like DoS attacks).
3.  **Strategies** a fix using an AI Manager (Claude 3.5 Sonnet) that understands deployment guardrails.
4.  **Executes** the fix directly on the infrastructure or application code using an autonomous AI Worker (Aider).
5.  **Verifies** the outcome and either finalizes the fix or hands it off to a human engineer with full context in Jira.

### Key Features
*   **Intelligent DoS Circuit Breaker**: Automatically halts remediation if a Distributed Denial of Service attack is detected, preventing the AI from "fixing" symptoms while the root cause is a malicious attack.
*   **AI-Driven Feasibility Gate**: Uses LLMs to decide if an incident is safe for automated repair or requires human intuition.
*   **Guardrailed Remediation**: Ensures the AI only touches specific files (e.g., `deployment.yaml`) and stays within permitted resource tiers (e.g., specific memory increments).
*   **Automated SDE Handoff**: If the AI fails, it automatically creates a Jira ticket and sends an email to the on-call engineer with a summary of the logs and the AI's failed attempts.
*   **Self-Correction Loop**: The pipeline can take feedback from failed test results and "learn" to refine its fix strategy in the next iteration.

---

## 2. AI Assisted Problem Solving

### Breaking Down the Problem
We decomposed the complex task of "Software Maintenance" into a multi-step **LangGraph Workflow**:
-   **Threat Assessment**: Security-first filter.
-   **Feasibility Analysis**: Risk management layer.
-   **Prompt Engineering/Strategy**: The "Thinking" phase where the AI acts as a Manager.
-   **Execution**: The "Doing" phase where a worker applies changes.
-   **Evaluation**: The "Verification" phase to ensure stability.

### Iterations & Learning
During development, we realized that giving an AI full access to a repo was dangerous. We iterated by adding:
-   **State Management**: Keeping track of `attempt_count` to prevent infinite loops.
-   **Contextual Feedback**: Passing the results of one node to the next (e.g., giving the AI Manager the logs of why the previous fix failed) so it can improve its next attempt.

---

## 3. AI Engineering

### Tools Used
*   **Models**: **Claude 3.5 Sonnet** (Primary Manager) for its superior reasoning and strict adherence to instructions.
*   **Frameworks**: **LangGraph** for building the cyclic state machine.
*   **Agents**: **Aider** as the execution worker for high-precision code edits.
*   **APIs**: **FastRouter** for lower latency and model routing, OpenAI-compatible interfaces.
*   **Integrations**: **Jira Cloud API**, **SMTP**, **GitHub API**.

### Prompt Strategy
*   **System Persona**: We used a "Senior SRE / DevOps Manager" persona to ensure the AI focused on stability and minimal safe changes.
*   **Structured Output (JSON)**: We used strict schema enforcement to ensure the AI Manager's strategy could be parsed programmatically by the worker service without human intervention.
*   **Few-Shot & Guardrailing**: We injected specific "permitted tiers" for resources to prevent "hallucinations" of non-existent cloud configurations.

### Hallucination & Error Handling
*   **Heuristic Fallbacks**: If the LLM service is down or returns unparseable content, the system falls back to regex-based "Heuristic Managers" for common issues like OOMKills.
*   **Deterministic Validation**: Every AI output is scanned for explicit success signals (e.g., PR URLs or push confirmation) before being marked as resolved.

---

## 4. Technical Architecture

### Systems Design
The system follows an **Event-Driven Polling** architecture:
1.  **Poller Service**: Continuously monitors GitHub/GitLab logs.
2.  **Workflow Engine (FastAPI + LangGraph)**: Orchestrates the decision-making process.
3.  **Worker Service**: A containerized environment where Aider clones the repo, applies edits, tests them, and pushes changes.
4.  **Issue Tracker**: A centralized state-store that provides real-time visibility into the "thought process" of the AI.

### Tech Stack
*   **Backend**: Python (FastAPI).
*   **AI State**: LangGraph.
*   **Notification**: Jira Cloud, SMTP.
*   **CI/CD Integration**: Git/GitHub.

---

## 5. Challenges & Learning

### Challenges Faced in Using AI
*   **Non-Deterministic Output**: Early versions sometimes tried to change CPU limits even when forbidden.
*   **Latency**: Waiting for LLM calls during a production incident is stressful.
*   **Security**: Balancing the need for the AI to "write code" with the risk of it introducing security vulnerabilities.

### Overcoming Challenges
*   **Hard Guardrails**: We implemented a "permitted values" list that the LLM is forced to pick from.
*   **Threat Triage**: Building the DoS router first ensured the AI wouldn't be "distracted" by noise.
*   **Hybrid AI-Heuristic Model**: Using AI for strategy but heuristics for fallback ensured 100% reliability for common/known bugs.

### Future Improvements (Unlimited Time & Money)
*   **Predictive Healing**: Use historical metrics to predict failures *before* they happen (Anomaly Detection).
*   **Full Observability Integration**: Hook into Datadog/NewRelic traces to give the AI the full stack trace across microservices.
*   **Shadow Mode**: Run AI fixes in a parallel "Shadow Environment" and only promote to production after passing 100% of integration tests.
*   **Multi-Agent Negotiation**: Have a "Security Agent" review the "DevOps Agent's" fix before it is applied to ensure no vulnerabilities are introduced.
