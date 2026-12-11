"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def _resolve_git_sha() -> str:
    env_sha = os.getenv("GIT_COMMIT_SHA") or os.getenv("RENDER_GIT_COMMIT")
    if env_sha:
        return env_sha[:12]
    return "local-dev"


class Settings(BaseSettings):
    """Typed environment settings for SecureScan AI."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "SecureScan AI"
    app_version: str = "1.0.0"
    environment: str = "development"
    port: int = 8000
    log_level: str = "INFO"

    database_url: str = f"sqlite:///{(PROJECT_ROOT / 'securescan.db').as_posix()}"

    # Security & Admin Controls
    admin_api_key: str = "change-me-in-production-use-strong-random-key"
    cors_origins: str = "http://localhost:5173,http://localhost:8000"
    rate_limit_requests: int = 60
    rate_limit_window_seconds: int = 60
    max_request_body_bytes: int = 1_048_576
    max_url_length: int = 2048
    max_batch_file_bytes: int = 2_097_152
    max_batch_records: int = 500

    # ML Classification Thresholds
    phishing_threshold: float = 0.70
    uncertainty_threshold: float = 0.40
    history_retention_days: int = 30

    # GitHub Integration (optional token, strictly server-side)
    github_owner: str = "your-github-username"
    github_repo: str = "securescan-ai"
    github_token: str = ""

    # Paths
    model_artifacts_dir: str = str(PROJECT_ROOT / "artifacts" / "models")
    metadata_dir: str = str(PROJECT_ROOT / "artifacts" / "metadata")
    metrics_dir: str = str(PROJECT_ROOT / "artifacts" / "metrics")
    security_reports_dir: str = str(PROJECT_ROOT / "artifacts" / "security")
    frontend_dist_dir: str = str(PROJECT_ROOT / "frontend" / "dist")
    git_commit_sha: str = _resolve_git_sha()

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
