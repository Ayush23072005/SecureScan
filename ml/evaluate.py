"""Model evaluation utilities for SecureScan AI."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)


def compute_roc_curve_points(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    max_points: int = 50,
) -> list[dict[str, float]]:
    """Compute downsampled ROC curve coordinates for dashboard charting."""
    fpr, tpr, thresholds = roc_curve(y_true, y_prob)
    if len(fpr) > max_points:
        indices = np.linspace(0, len(fpr) - 1, max_points, dtype=int)
        fpr = fpr[indices]
        tpr = tpr[indices]
        thresholds = thresholds[indices]

    points: list[dict[str, float]] = []
    for f, t, thr in zip(fpr, tpr, thresholds, strict=True):
        safe_thr = float(thr) if np.isfinite(thr) else 1.0
        points.append(
            {
                "fpr": round(float(f), 4),
                "tpr": round(float(t), 4),
                "threshold": round(safe_thr, 4),
            }
        )
    return points


def extract_feature_importance(model: Any, feature_names: list[str]) -> list[dict[str, Any]]:
    """Extract normalized feature importance scores from supported estimators."""
    estimator = model
    if hasattr(estimator, "calibrated_classifiers_") and estimator.calibrated_classifiers_:
        estimator = estimator.calibrated_classifiers_[0].estimator

    keep_indices: list[int] | None = None
    if hasattr(estimator, "named_steps"):
        selector = estimator.named_steps.get("select")
        if selector is not None and hasattr(selector, "transformers_"):
            for name, _, cols in selector.transformers_:
                if name == "keep" and isinstance(cols, list):
                    keep_indices = [int(i) for i in cols]
                    break
        last_step_name = list(estimator.named_steps.keys())[-1]
        estimator = estimator.named_steps[last_step_name]

    raw_importances: np.ndarray | None = None
    if hasattr(estimator, "feature_importances_"):
        raw_importances = np.asarray(estimator.feature_importances_, dtype=float)
    elif hasattr(estimator, "coef_"):
        raw_importances = np.abs(np.asarray(estimator.coef_, dtype=float)).ravel()

    if raw_importances is None:
        return []

    if keep_indices is not None and len(raw_importances) == len(keep_indices):
        full_importances = np.zeros(len(feature_names), dtype=float)
        for src_idx, val in zip(keep_indices, raw_importances, strict=True):
            if 0 <= src_idx < len(feature_names):
                full_importances[src_idx] = float(val)
        raw_importances = full_importances
    elif len(raw_importances) != len(feature_names):
        return []

    total = float(raw_importances.sum())
    normalized = raw_importances / total if total > 0 else raw_importances
    items = [
        {"feature": name, "importance": round(float(val), 6)}
        for name, val in zip(feature_names, normalized, strict=True)
    ]
    items.sort(key=lambda x: x["importance"], reverse=True)
    return items


def measure_single_inference_latency_ms(
    model: Any,
    x_sample: np.ndarray,
    repeats: int = 200,
) -> float:
    """Measure average per-URL inference latency in milliseconds."""
    if len(x_sample) == 0:
        return 0.0
    n_rows = min(repeats, len(x_sample))
    # Warm up once
    _ = model.predict_proba(x_sample[:1])
    start = time.perf_counter()
    for i in range(n_rows):
        _ = model.predict_proba(x_sample[i : i + 1])
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return round(elapsed_ms / n_rows, 4)


def evaluate_classifier(
    model: Any,
    x_eval: np.ndarray,
    y_eval: np.ndarray,
    feature_names: list[str],
    artifact_path: Path | None = None,
    threshold: float = 0.5,
) -> dict[str, Any]:
    """Compute comprehensive classification, probability, and efficiency metrics."""
    y_prob = np.asarray(model.predict_proba(x_eval)[:, 1], dtype=float)
    y_pred = (y_prob >= threshold).astype(int)

    cm = confusion_matrix(y_eval, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))

    latency_ms = measure_single_inference_latency_ms(model, x_eval, repeats=150)
    size_bytes = artifact_path.stat().st_size if artifact_path and artifact_path.exists() else 0

    return {
        "accuracy": round(float(accuracy_score(y_eval, y_pred)), 4),
        "precision": round(float(precision_score(y_eval, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_eval, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_eval, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_eval, y_prob)), 4),
        "brier_score": round(float(brier_score_loss(y_eval, y_prob)), 4),
        "confusion_matrix": {
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
            "matrix": [[tn, fp], [fn, tp]],
        },
        "inference_latency_ms": latency_ms,
        "artifact_size_bytes": int(size_bytes),
        "artifact_size_mb": round(size_bytes / (1024 * 1024), 4),
        "roc_curve": compute_roc_curve_points(y_eval, y_prob),
        "feature_importance": extract_feature_importance(model, feature_names),
        "sample_count": int(len(y_eval)),
    }
