"""Model registry, active model metadata, and evaluation metrics endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException

from backend.app.services.ml_service import ml_service

router = APIRouter(prefix="/api/models", tags=["Model Registry & Metrics"])


@router.get("")
def list_models() -> dict[str, Any]:
    """Return full model experiment registry and dataset manifest summary."""
    return {
        "active_model_version": ml_service.model_version if ml_service.loaded else None,
        "active_algorithm": ml_service.algorithm if ml_service.loaded else None,
        "dataset": ml_service.dataset_manifest,
        "registry": ml_service.registry,
    }


@router.get("/active")
def get_active_model() -> dict[str, Any]:
    """Return active production model metadata and test evaluation metrics."""
    if not ml_service.loaded:
        raise HTTPException(
            status_code=503,
            detail=ml_service.load_error or "Production ML model is not loaded.",
        )

    models = ml_service.registry.get("models", [])
    active_entry = next((m for m in models if m.get("status") == "production"), None)
    return {
        "loaded": ml_service.loaded,
        "model_version": ml_service.model_version,
        "algorithm": ml_service.algorithm,
        "dataset_version": ml_service.dataset_manifest.get("dataset_version"),
        "git_commit": ml_service.registry.get("git_commit"),
        "artifact_sha256": ml_service.registry.get("artifact_sha256"),
        "metadata": active_entry,
        "test_metrics": ml_service.evaluation.get("test_metrics"),
    }


@router.get("/metrics")
def get_model_metrics() -> dict[str, Any]:
    """Return comparison metrics, confusion matrices, ROC curves, and feature importance."""
    if not ml_service.evaluation:
        raise HTTPException(
            status_code=404,
            detail="Evaluation metrics report not found. Run ML training first.",
        )
    return {
        "evaluation": ml_service.evaluation,
        "models": ml_service.registry.get("models", []),
    }
