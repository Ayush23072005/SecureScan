"""Pydantic schemas for SecureScan AI API requests and responses."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class RiskIndicatorSchema(BaseModel):
    code: str
    label: str
    severity: str
    detail: str


class ScanRequest(BaseModel):
    url: str = Field(
        ..., min_length=1, max_length=2048, description="URL string to analyze lexically."
    )
    persist: bool = Field(
        default=True, description="Whether to save redacted scan record in history."
    )


class ScanResponse(BaseModel):
    id: int | None = None
    submitted_url: str
    redacted_url: str
    domain: str
    classification: str
    risk_score: float
    phishing_probability: float
    confidence: float
    severity: str
    risk_indicators: list[RiskIndicatorSchema]
    extracted_features: dict[str, float]
    model_version: str
    scan_duration_ms: float
    timestamp: datetime
    explanation: str
    disclaimer: str


class BatchItemResult(BaseModel):
    row_number: int
    submitted_url: str
    redacted_url: str | None = None
    classification: str | None = None
    risk_score: float | None = None
    phishing_probability: float | None = None
    severity: str | None = None
    scan_duration_ms: float | None = None
    error: str | None = None


class BatchScanSummary(BaseModel):
    total_rows: int
    processed_rows: int
    error_rows: int
    likely_legitimate: int
    suspicious: int
    likely_phishing: int
    average_risk_score: float
    total_duration_ms: float


class BatchScanResponse(BaseModel):
    summary: BatchScanSummary
    results: list[BatchItemResult]
    model_version: str


class HistoryItem(BaseModel):
    id: int
    redacted_url: str
    domain: str
    classification: str
    risk_score: float
    phishing_probability: float
    severity: str
    model_version: str
    inference_duration_ms: float
    scan_source: str
    created_at: datetime


class HistoryResponse(BaseModel):
    items: list[HistoryItem]
    total: int
    page: int
    page_size: int


class SettingsPublicResponse(BaseModel):
    phishing_threshold: float
    uncertainty_threshold: float
    history_retention_days: int
    github_owner: str
    github_repo: str
    max_url_length: int
    max_batch_records: int
    max_batch_file_bytes: int
    admin_auth_configured: bool


class SettingsUpdateRequest(BaseModel):
    phishing_threshold: float = Field(..., ge=0.50, le=0.95)
    uncertainty_threshold: float = Field(..., ge=0.10, le=0.70)
    history_retention_days: int = Field(..., ge=1, le=365)
    github_owner: str | None = Field(default=None, min_length=1, max_length=100)
    github_repo: str | None = Field(default=None, min_length=1, max_length=100)


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    environment: str
    timestamp: datetime


class ReadinessResponse(BaseModel):
    ready: bool
    database_connected: bool
    model_loaded: bool
    model_version: str | None
    timestamp: datetime


class VersionResponse(BaseModel):
    app_name: str
    app_version: str
    git_commit: str
    model_version: str | None
    model_algorithm: str | None
    dataset_version: str | None
    environment: str


class SystemMetricsResponse(BaseModel):
    api_status: str
    model_available: bool
    model_version: str | None
    app_version: str
    uptime_seconds: float
    total_requests: int
    successful_requests: int
    error_requests: int
    request_success_rate: float
    error_rate: float
    average_inference_latency_ms: float
    cpu_percent: float
    memory_used_mb: float
    memory_total_mb: float
    memory_percent: float
    timestamp: datetime


class AnalyticsResponse(BaseModel):
    total_scans: int
    likely_legitimate: int
    suspicious: int
    likely_phishing: int
    average_risk_score: float
    average_inference_ms: float
    daily_trend: list[dict[str, Any]]
    classification_breakdown: list[dict[str, Any]]
    risk_score_distribution: list[dict[str, Any]]
    top_risk_indicators: list[dict[str, Any]]
    recent_scans: list[HistoryItem]
