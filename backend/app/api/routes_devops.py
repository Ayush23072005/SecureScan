"""DevOps CI/CD pipeline status and Security Center report endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.app.database.session import get_db
from backend.app.services.github_service import fetch_github_pipelines
from backend.app.services.scan_service import get_runtime_config
from backend.app.services.security_service import get_security_overview

router = APIRouter(prefix="/api", tags=["DevSecOps & CI/CD"])


@router.get("/pipelines")
async def get_pipelines(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Fetch real GitHub Actions workflow runs for the configured repository."""
    cfg = get_runtime_config(db)
    return await fetch_github_pipelines(
        owner=cfg["github_owner"],
        repo=cfg["github_repo"],
    )


@router.get("/security")
def get_security_status() -> dict[str, Any]:
    """Return real CI-generated vulnerability/SAST scan summaries and active controls."""
    return get_security_overview()
