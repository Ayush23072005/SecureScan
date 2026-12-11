"""Server-side GitHub Actions API integration (never exposes tokens to clients)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import httpx

from backend.app.config import get_settings

PIPELINE_STAGE_ORDER = [
    "Source checkout",
    "Dependency installation",
    "Code quality validation",
    "Unit testing",
    "ML model validation",
    "Security scanning",
    "Docker image building",
    "Container health testing",
    "Production deployment",
]


def _compute_duration_seconds(started_at: str | None, updated_at: str | None) -> float | None:
    if not started_at or not updated_at:
        return None
    try:
        start = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
        end = datetime.fromisoformat(updated_at.replace("Z", "+00:00"))
        return max(0.0, round((end - start).total_seconds(), 1))
    except ValueError:
        return None


def _map_jobs_to_stages(jobs: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Map actual GitHub Actions job names/statuses to the 9 CI/CD pipeline stages."""
    job_text = " ".join(j.get("name", "").lower() for j in jobs)
    if not jobs:
        return [{"stage": s, "status": "unavailable"} for s in PIPELINE_STAGE_ORDER]

    def find_status(keywords: tuple[str, ...]) -> str:
        for job in jobs:
            name = (job.get("name") or "").lower()
            if any(k in name for k in keywords):
                conc = job.get("conclusion")
                st = job.get("status")
                if conc:
                    return conc
                return st or "pending"
        return "pending" if "deploy" in keywords else ("completed" if job_text else "unavailable")

    return [
        {"stage": "Source checkout", "status": find_status(("quality", "code", "ci", "checkout"))},
        {"stage": "Dependency installation", "status": find_status(("quality", "test", "install"))},
        {"stage": "Code quality validation", "status": find_status(("quality", "lint", "ruff"))},
        {"stage": "Unit testing", "status": find_status(("test", "backend", "frontend"))},
        {"stage": "ML model validation", "status": find_status(("ml", "model"))},
        {"stage": "Security scanning", "status": find_status(("security", "trivy", "bandit"))},
        {
            "stage": "Docker image building",
            "status": find_status(("docker", "container", "deploy")),
        },
        {
            "stage": "Container health testing",
            "status": find_status(("docker", "health", "deploy")),
        },
        {
            "stage": "Production deployment",
            "status": find_status(("deploy", "render", "production")),
        },
    ]


async def fetch_github_pipelines(owner: str, repo: str) -> dict[str, Any]:
    """Fetch real GitHub Actions workflow runs for the configured repository."""
    settings = get_settings()
    if not owner or owner == "your-github-username" or not repo:
        return {
            "configured": False,
            "available": False,
            "repository": f"{owner}/{repo}",
            "message": (
                "GitHub repository is not yet configured. Set GITHUB_OWNER and GITHUB_REPO "
                "in environment variables or Settings."
            ),
            "runs": [],
            "stages": [{"stage": s, "status": "unavailable"} for s in PIPELINE_STAGE_ORDER],
        }

    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "SecureScan-AI-DevOps-Dashboard",
    }
    if settings.github_token:
        headers["Authorization"] = f"Bearer {settings.github_token}"

    runs_url = f"https://api.github.com/repos/{owner}/{repo}/actions/runs?per_page=10"
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(runs_url, headers=headers)
            if resp.status_code != 200:
                return {
                    "configured": True,
                    "available": False,
                    "repository": f"{owner}/{repo}",
                    "message": (
                        f"GitHub API returned HTTP {resp.status_code}. "
                        "Check repository visibility or server token."
                    ),
                    "runs": [],
                    "stages": [{"stage": s, "status": "unavailable"} for s in PIPELINE_STAGE_ORDER],
                }

            payload = resp.json()
            raw_runs = payload.get("workflow_runs", [])
            formatted_runs: list[dict[str, Any]] = []
            latest_stages = [{"stage": s, "status": "unavailable"} for s in PIPELINE_STAGE_ORDER]

            for idx, run in enumerate(raw_runs):
                run_id = run.get("id")
                duration = _compute_duration_seconds(
                    run.get("run_started_at"), run.get("updated_at")
                )
                formatted_runs.append(
                    {
                        "id": run_id,
                        "workflow_name": run.get("name"),
                        "branch": run.get("head_branch"),
                        "commit_sha": (run.get("head_sha") or "")[:12],
                        "event": run.get("event"),
                        "status": run.get("status"),
                        "conclusion": run.get("conclusion"),
                        "duration_seconds": duration,
                        "created_at": run.get("created_at"),
                        "html_url": run.get("html_url"),
                    }
                )
                if idx == 0 and run_id:
                    jobs_resp = await client.get(
                        f"https://api.github.com/repos/{owner}/{repo}/actions/runs/{run_id}/jobs",
                        headers=headers,
                    )
                    if jobs_resp.status_code == 200:
                        jobs = jobs_resp.json().get("jobs", [])
                        latest_stages = _map_jobs_to_stages(jobs)

            return {
                "configured": True,
                "available": True,
                "repository": f"{owner}/{repo}",
                "message": "Connected to GitHub Actions API.",
                "runs": formatted_runs,
                "stages": latest_stages,
            }
    except Exception as exc:
        return {
            "configured": True,
            "available": False,
            "repository": f"{owner}/{repo}",
            "message": f"Unable to reach GitHub API ({type(exc).__name__}).",
            "runs": [],
            "stages": [{"stage": s, "status": "unavailable"} for s in PIPELINE_STAGE_ORDER],
        }
