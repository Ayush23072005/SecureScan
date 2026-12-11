"""Health, readiness, version, and live system telemetry endpoints."""

from __future__ import annotations

from datetime import UTC, datetime

import psutil
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.database.session import get_db
from backend.app.models.schemas import (
    HealthResponse,
    ReadinessResponse,
    SystemMetricsResponse,
    VersionResponse,
)
from backend.app.security.headers import telemetry
from backend.app.services.ml_service import ml_service

router = APIRouter(prefix="/api", tags=["Health & Telemetry"])


@router.get("/health", response_model=HealthResponse)
def health_check() -> HealthResponse:
    """Liveness check for container and load-balancer probes."""
    settings = get_settings()
    return HealthResponse(
        status="healthy",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.environment,
        timestamp=datetime.now(UTC),
    )


@router.get("/ready", response_model=ReadinessResponse)
def readiness_check(db: Session = Depends(get_db)) -> ReadinessResponse:
    """Readiness check verifying both database connectivity and ML model availability."""
    db_ok = False
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False

    ready = db_ok and ml_service.loaded
    payload = ReadinessResponse(
        ready=ready,
        database_connected=db_ok,
        model_loaded=ml_service.loaded,
        model_version=ml_service.model_version if ml_service.loaded else None,
        timestamp=datetime.now(UTC),
    )
    if not ready:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=payload.model_dump(mode="json"),
        )
    return payload


@router.get("/version", response_model=VersionResponse)
def version_info() -> VersionResponse:
    """Return application, commit, model, and dataset version metadata."""
    settings = get_settings()
    return VersionResponse(
        app_name=settings.app_name,
        app_version=settings.app_version,
        git_commit=settings.git_commit_sha,
        model_version=ml_service.model_version if ml_service.loaded else None,
        model_algorithm=ml_service.algorithm if ml_service.loaded else None,
        dataset_version=ml_service.dataset_manifest.get("dataset_version"),
        environment=settings.environment,
    )


@router.get("/system/metrics", response_model=SystemMetricsResponse)
def system_metrics() -> SystemMetricsResponse:
    """Return real measured process/system resource and API telemetry metrics."""
    settings = get_settings()
    vm = psutil.virtual_memory()
    cpu_pct = psutil.cpu_percent(interval=None)
    total = telemetry.total_requests
    success_rate = round((telemetry.successful_requests / total) * 100.0, 2) if total else 100.0
    error_rate = round((telemetry.error_requests / total) * 100.0, 2) if total else 0.0

    return SystemMetricsResponse(
        api_status="healthy",
        model_available=ml_service.loaded,
        model_version=ml_service.model_version if ml_service.loaded else None,
        app_version=settings.app_version,
        uptime_seconds=telemetry.uptime_seconds,
        total_requests=total,
        successful_requests=telemetry.successful_requests,
        error_requests=telemetry.error_requests,
        request_success_rate=success_rate,
        error_rate=error_rate,
        average_inference_latency_ms=telemetry.average_inference_latency_ms,
        cpu_percent=round(float(cpu_pct), 2),
        memory_used_mb=round(vm.used / (1024 * 1024), 2),
        memory_total_mb=round(vm.total / (1024 * 1024), 2),
        memory_percent=round(float(vm.percent), 2),
        timestamp=datetime.now(UTC),
    )
