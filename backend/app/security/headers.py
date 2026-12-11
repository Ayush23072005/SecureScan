"""Security HTTP headers, telemetry counters, and request body size limits."""

from __future__ import annotations

import time
from collections.abc import Callable

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from backend.app.config import get_settings


class TelemetryTracker:
    """Thread-safe-enough in-process request and inference telemetry tracker."""

    def __init__(self) -> None:
        self.started_at = time.monotonic()
        self.total_requests = 0
        self.successful_requests = 0
        self.error_requests = 0
        self.total_inference_ms = 0.0
        self.inference_count = 0

    def record_request(self, status_code: int) -> None:
        self.total_requests += 1
        if 200 <= status_code < 400:
            self.successful_requests += 1
        elif status_code >= 400:
            self.error_requests += 1

    def record_inference(self, duration_ms: float) -> None:
        self.total_inference_ms += max(0.0, float(duration_ms))
        self.inference_count += 1

    @property
    def uptime_seconds(self) -> float:
        return round(time.monotonic() - self.started_at, 2)

    @property
    def average_inference_latency_ms(self) -> float:
        if self.inference_count == 0:
            return 0.0
        return round(self.total_inference_ms / self.inference_count, 4)


telemetry = TelemetryTracker()


class SecurityHeadersAndLimitsMiddleware(BaseHTTPMiddleware):
    """Attach strict HTTP security headers and enforce request body size limits."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        settings = get_settings()

        # Enforce Content-Length limit before processing body
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                size_bytes = int(content_length)
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={"detail": "Invalid Content-Length header."},
                )
            max_allowed = (
                settings.max_batch_file_bytes + 65536
                if request.url.path.startswith("/api/scan/batch")
                else settings.max_request_body_bytes
            )
            if size_bytes > max_allowed:
                return JSONResponse(
                    status_code=413,
                    content={
                        "detail": f"Request payload exceeds maximum allowed {max_allowed} bytes."
                    },
                )

        response = await call_next(request)

        if request.url.path.startswith("/api/"):
            telemetry.record_request(response.status_code)

        # Secure HTTP headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["X-XSS-Protection"] = "0"
        if not request.url.path.startswith("/docs") and not request.url.path.startswith("/redoc"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                "script-src 'self'; "
                "style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; "
                "font-src 'self' data:; "
                "connect-src 'self'; "
                "frame-ancestors 'none'; "
                "base-uri 'self'; "
                "form-action 'self'"
            )
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"

        return response
