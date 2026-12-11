"""Administrator authorization dependency using constant-time key comparison."""

from __future__ import annotations

import hmac

from fastapi import Header, HTTPException, status

from backend.app.config import get_settings


def require_admin_key(x_admin_key: str | None = Header(default=None, alias="X-Admin-Key")) -> str:
    """Verify the X-Admin-Key header for sensitive administrative operations."""
    settings = get_settings()
    expected = (settings.admin_api_key or "").strip()
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Administrator authentication is not configured on this server.",
        )
    if not x_admin_key or not hmac.compare_digest(x_admin_key.strip(), expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Administrator authorization required. Provide a valid X-Admin-Key header.",
        )
    return "admin"
