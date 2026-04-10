"""
aider_worker_service.py
-----------------------
Sandboxed Aider Worker — a self-contained FastAPI server that:
  1. Receives a JSON payload from the LangGraph Execute_Aider_Worker node.
  2. Navigates the local clone of the target repo (app or k8s).
  3. Runs `aider --yes-always` with the exact fix instruction.
  4. Validates the change locally (npm test for app / kubectl diff for k8s).
  5. Commits and opens a GitHub Pull Request via the GitHub API.
  6. Returns the PR URL (and aider stdout) in the response.

Prerequisites (set in .env or environment):
  GH_TOKEN          — GitHub Personal Access Token with repo read+write
  GH_OWNER          — GitHub organisation or username
  APP_REPO_NAME     — e.g. "Cummins-Software-hackathon-app"
  K8S_REPO_NAME     — e.g. "Cummins-Software-hackathon-k8s"
  APP_REPO_PATH     — Absolute path to the local clone of the app repo
  K8S_REPO_PATH     — Absolute path to the local clone of the k8s repo
  AIDER_MODEL       — Model for aider to use (default: gemini/gemini-1.5-pro)

Run:
    uvicorn aider_worker_service:app --host 0.0.0.0 --port 9000
"""

import os
import subprocess
import logging
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from dotenv import load_dotenv

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [aider_worker] %(levelname)s %(message)s",
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
GH_TOKEN       = os.getenv("GH_TOKEN", "")
GH_OWNER       = os.getenv("GH_OWNER", "")
APP_REPO_NAME  = os.getenv("APP_REPO_NAME", "Cummins-Software-hackathon-app")
K8S_REPO_NAME  = os.getenv("K8S_REPO_NAME", "Cummins-Software-hackathon-k8s")
APP_REPO_PATH  = os.getenv("APP_REPO_PATH", "")
K8S_REPO_PATH  = os.getenv("K8S_REPO_PATH", "")
AIDER_MODEL    = os.getenv("AIDER_MODEL", "gemini/gemini-1.5-pro")

app = FastAPI(
    title="Aider Worker Service",
    description="Executes AI-driven code fixes and opens GitHub PRs.",
    version="1.0.0",
)

# ---------------------------------------------------------------------------
# Request / Response schemas
# ---------------------------------------------------------------------------

class ExecuteRequest(BaseModel):
    incident_id: str
    target_repo: str   # "app" or "k8s"
    aider_prompt: str  # JSON string with task / instruction / guardrails


class ExecuteResponse(BaseModel):
    incident_id: str
    status: str
    output: str
    pr_url: str


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _get_repo_path(target_repo: str) -> Path:
    if target_repo == "k8s":
        path = K8S_REPO_PATH
    else:
        path = APP_REPO_PATH

    if not path or not Path(path).is_dir():
        raise ValueError(
            f"Repo path for '{target_repo}' is not configured or does not exist. "
            f"Set {'K8S_REPO_PATH' if target_repo == 'k8s' else 'APP_REPO_PATH'} in .env"
        )
    return Path(path)


def _run(cmd: list[str], cwd: Path, timeout: int = 120) -> tuple[int, str, str]:
    """Run a subprocess and return (returncode, stdout, stderr)."""
    logger.info("$ %s  [cwd=%s]", " ".join(cmd), cwd)
    result = subprocess.run(
        cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout
    )
    return result.returncode, result.stdout, result.stderr


def _git_current_branch(repo_path: Path) -> str:
    _, stdout, _ = _run(["git", "rev-parse", "--abbrev-ref", "HEAD"], repo_path)
    return stdout.strip()


def _create_fix_branch(repo_path: Path, incident_id: str) -> str:
    branch_name = f"aiops/fix-{incident_id.lower()}"
    # Ensure we start from a clean main/master
    base = _git_current_branch(repo_path)
    _run(["git", "checkout", base], repo_path)
    _run(["git", "pull", "--rebase"], repo_path)
    _run(["git", "checkout", "-b", branch_name], repo_path)
    return branch_name


def _run_aider(repo_path: Path, instruction: str) -> tuple[bool, str]:
    """
    Run aider headlessly with `--yes-always`.
    Returns (success: bool, combined_output: str).
    """
    cmd = [
        "aider",
        "--yes-always",
        "--no-git",        # We manage git ourselves to stay in control
        "--model", AIDER_MODEL,
        "--message", instruction,
    ]
    rc, stdout, stderr = _run(cmd, repo_path, timeout=300)
    combined = f"=== STDOUT ===\n{stdout}\n=== STDERR ===\n{stderr}"
    return rc == 0, combined


def _validate_k8s(repo_path: Path) -> tuple[bool, str]:
    """Run kubectl diff to validate modified YAML files."""
    rc, stdout, stderr = _run(
        ["kubectl", "diff", "-f", "."],
        repo_path,
        timeout=60,
    )
    # kubectl diff returns 1 if there *are* differences (that's expected/good)
    # It returns 0 if no change, and >1 on actual errors.
    if rc <= 1:
        return True, f"kubectl diff OK (rc={rc})\n{stdout}"
    return False, f"kubectl diff FAILED (rc={rc})\n{stderr}"


def _validate_app(repo_path: Path) -> tuple[bool, str]:
    """Run npm test inside the backend directory."""
    backend_path = repo_path / "backend"
    if not backend_path.is_dir():
        return True, "No backend/ directory found — skipping npm test."
    rc, stdout, stderr = _run(["npm", "test", "--", "--watchAll=false"], backend_path, timeout=120)
    combined = f"{stdout}\n{stderr}"
    return rc == 0, combined


def _git_commit_and_push(repo_path: Path, incident_id: str, branch: str) -> str:
    """Stage all changes, commit, push, and return the branch name."""
    _run(["git", "add", "-A"], repo_path)
    commit_msg = f"fix({incident_id}): AI-generated remediation by AIOps pipeline"
    _run(["git", "commit", "-m", commit_msg], repo_path)
    _run(["git", "push", "--set-upstream", "origin", branch], repo_path)
    return branch


def _open_pull_request(
    target_repo: str,
    branch: str,
    incident_id: str,
    description: str,
) -> str:
    """Call GitHub API to create a PR and return its URL."""
    repo_name = K8S_REPO_NAME if target_repo == "k8s" else APP_REPO_NAME
    api_url   = f"https://api.github.com/repos/{GH_OWNER}/{repo_name}/pulls"

    headers = {
        "Authorization": f"Bearer {GH_TOKEN}",
        "Accept":        "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    payload = {
        "title": f"[AIOps] Auto-fix for {incident_id}",
        "head":  branch,
        "base":  "main",
        "body":  (
            f"## 🤖 AI-Generated Fix\n\n"
            f"**Incident ID**: `{incident_id}`\n"
            f"**Timestamp**: {datetime.now(timezone.utc).isoformat()}\n\n"
            f"### Fix Description\n{description}\n\n"
            f"---\n*Opened automatically by the AIOps self-healing pipeline. "
            f"Please review before merging.*"
        ),
        "draft": False,
    }

    try:
        resp = httpx.post(api_url, json=payload, headers=headers, timeout=30)
        resp.raise_for_status()
        return resp.json().get("html_url", "")
    except Exception as exc:
        logger.error("Failed to create PR: %s", exc)
        return ""


# ---------------------------------------------------------------------------
# Endpoint
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}


@app.post("/execute", response_model=ExecuteResponse)
def execute(req: ExecuteRequest):
    """
    Full execution pipeline:
      1. Switch to a new fix branch.
      2. Run Aider with the instruction.
      3. Validate locally.
      4. Commit, push, open PR.
    """
    incident_id = req.incident_id
    target_repo = req.target_repo
    logger.info("▶ Starting execution for %s (repo=%s)", incident_id, target_repo)

    # --- Resolve repo path ---
    try:
        repo_path = _get_repo_path(target_repo)
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc))

    # --- Parse the aider prompt JSON to extract the plain instruction ---
    import json as _json
    try:
        prompt_obj  = _json.loads(req.aider_prompt)
        instruction = prompt_obj.get("instruction", req.aider_prompt)
        guardrails  = prompt_obj.get("guardrails", "")
        full_instruction = f"{instruction}\n\nGuardrails: {guardrails}".strip()
    except _json.JSONDecodeError:
        full_instruction = req.aider_prompt

    # --- Create fix branch ---
    try:
        branch = _create_fix_branch(repo_path, incident_id)
        logger.info("Created branch: %s", branch)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Git branch creation failed: {exc}")

    # --- Run Aider ---
    aider_ok, aider_output = _run_aider(repo_path, full_instruction)
    if not aider_ok:
        logger.warning("[%s] Aider exited with errors (continuing to validate).", incident_id)

    # --- Local validation ---
    if target_repo == "k8s":
        valid, validation_output = _validate_k8s(repo_path)
    else:
        valid, validation_output = _validate_app(repo_path)

    combined_output = f"{aider_output}\n\n--- Validation ---\n{validation_output}"

    if not valid:
        logger.error("[%s] ❌ Local validation FAILED. Aborting PR.", incident_id)
        # Reset the branch to avoid leaving a broken state
        _run(["git", "checkout", "."], repo_path)
        _run(["git", "checkout", "main"], repo_path)
        _run(["git", "branch", "-D", branch], repo_path)
        raise HTTPException(
            status_code=422,
            detail=f"Local validation failed for {incident_id}. No PR created.\n{validation_output}",
        )

    # --- Commit & push ---
    try:
        _git_commit_and_push(repo_path, incident_id, branch)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Git push failed: {exc}")

    # --- Open PR ---
    pr_url = _open_pull_request(target_repo, branch, incident_id, full_instruction)
    if pr_url:
        logger.info("[%s] ✅ PR opened: %s", incident_id, pr_url)
    else:
        logger.warning("[%s] PR creation may have failed — check GitHub.", incident_id)

    return ExecuteResponse(
        incident_id=incident_id,
        status="pr_opened" if pr_url else "committed_no_pr",
        output=combined_output,
        pr_url=pr_url,
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("AIDER_WORKER_PORT", "9000"))
    uvicorn.run("aider_worker_service:app", host="0.0.0.0", port=port, reload=False)
