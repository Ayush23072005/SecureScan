"""SecureScan AI FastAPI application entrypoint."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend.app.api import (
    routes_devops,
    routes_health,
    routes_models,
    routes_scan,
    routes_settings,
)
from backend.app.config import get_settings
from backend.app.database.session import init_db
from backend.app.security.headers import SecurityHeadersAndLimitsMiddleware
from backend.app.services.ml_service import ml_service

settings = get_settings()

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("securescan")


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Initialize database schema and load verified production ML model at startup."""
    init_db()
    ml_service.load()
    if ml_service.loaded:
        logger.info("Loaded ML model %s (%s)", ml_service.model_version, ml_service.algorithm)
    else:
        logger.warning("ML model not loaded at startup: %s", ml_service.load_error)
    yield


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "Intelligent phishing URL detection API performing strictly lexical URL analysis "
        "with automated DevSecOps and MLOps validation."
    ),
    lifespan=lifespan,
)

app.add_middleware(SecurityHeadersAndLimitsMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-Admin-Key"],
)

app.include_router(routes_health.router)
app.include_router(routes_scan.router)
app.include_router(routes_models.router)
app.include_router(routes_devops.router)
app.include_router(routes_settings.router)


# Serve compiled React frontend in production / single-container Docker deployments
dist_dir = Path(settings.frontend_dist_dir)
if dist_dir.exists() and (dist_dir / "index.html").exists():
    assets_dir = dist_dir / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str):
        if full_path.startswith("api/") or full_path in {"docs", "redoc", "openapi.json"}:
            raise HTTPException(status_code=404, detail="Endpoint not found.")
        candidate = (dist_dir / full_path).resolve()
        if full_path and candidate.is_file() and dist_dir.resolve() in candidate.parents:
            return FileResponse(str(candidate))
        return FileResponse(str(dist_dir / "index.html"))
