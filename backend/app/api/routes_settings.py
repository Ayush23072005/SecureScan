"""Application settings endpoints with administrator protection for mutations."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend.app.database.session import get_db
from backend.app.models.schemas import SettingsPublicResponse, SettingsUpdateRequest
from backend.app.security.auth import require_admin_key
from backend.app.services.scan_service import get_public_settings, update_runtime_settings

router = APIRouter(prefix="/api/settings", tags=["Settings"])


@router.get("", response_model=SettingsPublicResponse)
def read_settings(db: Session = Depends(get_db)) -> SettingsPublicResponse:
    """Return public non-secret configuration settings."""
    return get_public_settings(db)


@router.put(
    "",
    response_model=SettingsPublicResponse,
    dependencies=[Depends(require_admin_key)],
)
def write_settings(
    payload: SettingsUpdateRequest,
    db: Session = Depends(get_db),
) -> SettingsPublicResponse:
    """Update system thresholds and repository settings (requires X-Admin-Key)."""
    try:
        return update_runtime_settings(db, payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
