"""Trusted ML model loader and lexical URL prediction service."""

from __future__ import annotations

import hashlib
import json
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from backend.app.config import get_settings
from backend.app.security.headers import telemetry
from ml.feature_extraction import (
    FEATURE_NAMES,
    build_human_explanation,
    detect_risk_indicators,
    extract_hostname,
    extract_url_features,
    features_to_vector,
    sanitize_url_for_storage,
)

DISCLAIMER_TEXT = (
    "This risk score is a machine learning estimate based solely on lexical URL characteristics "
    "and is not a guarantee of website safety. SecureScan AI never visits, resolves, or executes "
    "submitted URLs."
)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


class MLService:
    """Manages loading the verified production model and running inference."""

    def __init__(self) -> None:
        self.model: Any = None
        self.registry: dict[str, Any] = {}
        self.evaluation: dict[str, Any] = {}
        self.dataset_manifest: dict[str, Any] = {}
        self.model_version: str = "unloaded"
        self.algorithm: str = "unknown"
        self.loaded: bool = False
        self.load_error: str | None = None

    def load(self) -> None:
        settings = get_settings()
        model_path = Path(settings.model_artifacts_dir) / "production_model.joblib"
        registry_path = Path(settings.metadata_dir) / "model_registry.json"
        eval_path = Path(settings.metrics_dir) / "latest_evaluation.json"
        manifest_path = Path(settings.metadata_dir) / "dataset_manifest.json"

        self.loaded = False
        self.load_error = None

        if registry_path.exists():
            with registry_path.open("r", encoding="utf-8") as f:
                self.registry = json.load(f)
            self.model_version = self.registry.get("active_model_version", "unknown")
            self.algorithm = self.registry.get("active_algorithm", "unknown")

        if eval_path.exists():
            with eval_path.open("r", encoding="utf-8") as f:
                self.evaluation = json.load(f)

        if manifest_path.exists():
            with manifest_path.open("r", encoding="utf-8") as f:
                self.dataset_manifest = json.load(f)

        if not model_path.exists():
            self.load_error = f"Production model artifact not found at {model_path}"
            return

        expected_sha = self.registry.get("artifact_sha256")
        if expected_sha:
            actual_sha = _sha256_file(model_path)
            if actual_sha != expected_sha:
                self.load_error = "Model artifact SHA-256 verification failed."
                return

        self.model = joblib.load(model_path)
        self.loaded = True

    def classify_probability(
        self,
        prob: float,
        phishing_threshold: float,
        uncertainty_threshold: float,
    ) -> tuple[str, str]:
        if prob >= phishing_threshold:
            severity = "critical" if prob >= 0.85 else "high"
            return "Likely phishing", severity
        if prob >= uncertainty_threshold:
            return "Suspicious or uncertain", "medium"
        return "Likely legitimate", "low"

    def predict_single(
        self,
        url: str,
        phishing_threshold: float,
        uncertainty_threshold: float,
    ) -> dict[str, Any]:
        if not self.loaded or self.model is None:
            raise RuntimeError(self.load_error or "ML model is not loaded.")

        t0 = time.perf_counter()
        features = extract_url_features(url)
        vector = np.asarray([features_to_vector(features)], dtype=np.float64)
        probs = self.model.predict_proba(vector)
        phishing_prob = float(np.clip(probs[0, 1], 0.0, 1.0))
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        telemetry.record_inference(duration_ms)

        risk_score = round(phishing_prob * 100.0, 2)
        confidence = round(max(phishing_prob, 1.0 - phishing_prob), 4)
        classification, severity = self.classify_probability(
            phishing_prob, phishing_threshold, uncertainty_threshold
        )
        indicators = detect_risk_indicators(features, url)
        explanation = build_human_explanation(classification, risk_score, indicators, features)

        return {
            "submitted_url": url,
            "redacted_url": sanitize_url_for_storage(url),
            "domain": extract_hostname(url) or "invalid-domain",
            "classification": classification,
            "risk_score": risk_score,
            "phishing_probability": round(phishing_prob, 4),
            "confidence": confidence,
            "severity": severity,
            "risk_indicators": [
                {
                    "code": ind.code,
                    "label": ind.label,
                    "severity": ind.severity,
                    "detail": ind.detail,
                }
                for ind in indicators
            ],
            "extracted_features": features,
            "model_version": self.model_version,
            "scan_duration_ms": duration_ms,
            "timestamp": datetime.now(UTC),
            "explanation": explanation,
            "disclaimer": DISCLAIMER_TEXT,
        }

    def predict_batch(
        self,
        urls: list[str],
        phishing_threshold: float,
        uncertainty_threshold: float,
    ) -> list[dict[str, Any]]:
        if not self.loaded or self.model is None:
            raise RuntimeError(self.load_error or "ML model is not loaded.")
        if not urls:
            return []

        t0 = time.perf_counter()
        feature_dicts = [extract_url_features(u) for u in urls]
        matrix = np.asarray(
            [[float(fd[name]) for name in FEATURE_NAMES] for fd in feature_dicts],
            dtype=np.float64,
        )
        probs = self.model.predict_proba(matrix)[:, 1]
        total_ms = (time.perf_counter() - t0) * 1000.0
        per_item_ms = round(total_ms / len(urls), 3)
        telemetry.record_inference(total_ms)

        outputs: list[dict[str, Any]] = []
        for url, fd, raw_prob in zip(urls, feature_dicts, probs, strict=True):
            prob = float(np.clip(raw_prob, 0.0, 1.0))
            risk_score = round(prob * 100.0, 2)
            classification, severity = self.classify_probability(
                prob, phishing_threshold, uncertainty_threshold
            )
            indicators = detect_risk_indicators(fd, url)
            outputs.append(
                {
                    "submitted_url": url,
                    "redacted_url": sanitize_url_for_storage(url),
                    "domain": extract_hostname(url) or "invalid-domain",
                    "classification": classification,
                    "risk_score": risk_score,
                    "phishing_probability": round(prob, 4),
                    "severity": severity,
                    "model_version": self.model_version,
                    "scan_duration_ms": per_item_ms,
                    "risk_indicators": [
                        {
                            "code": ind.code,
                            "label": ind.label,
                            "severity": ind.severity,
                            "detail": ind.detail,
                        }
                        for ind in indicators
                    ],
                }
            )
        return outputs


ml_service = MLService()
