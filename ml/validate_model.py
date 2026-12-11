"""Automated ML validation gate for CI/CD and local verification."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import yaml

from ml.evaluate import evaluate_classifier
from ml.feature_extraction import FEATURE_NAMES, extract_url_features

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "ml" / "config.yaml"
DEFAULT_MODEL_PATH = PROJECT_ROOT / "artifacts" / "models" / "production_model.joblib"
DEFAULT_CI_SAMPLE_PATH = PROJECT_ROOT / "artifacts" / "metadata" / "ci_validation_sample.csv.gz"
DEFAULT_MANIFEST_PATH = PROJECT_ROOT / "artifacts" / "metadata" / "dataset_manifest.json"
DEFAULT_REGISTRY_PATH = PROJECT_ROOT / "artifacts" / "metadata" / "model_registry.json"


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_validation(
    config_path: Path = DEFAULT_CONFIG_PATH,
    model_path: Path = DEFAULT_MODEL_PATH,
    dataset_path: Path | None = None,
    verify_artifact_hash: bool = True,
) -> dict[str, Any]:
    """Validate dataset integrity, feature parity, artifact health, and ML quality gates."""
    with config_path.open("r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)

    gates = cfg["quality_gates"]
    checks: list[dict[str, Any]] = []

    def record(name: str, passed: bool, detail: str) -> None:
        checks.append({"check": name, "passed": bool(passed), "detail": detail})

    # 1. Dataset manifest & leakage checks
    if not DEFAULT_MANIFEST_PATH.exists():
        raise FileNotFoundError(f"Dataset manifest missing: {DEFAULT_MANIFEST_PATH}")
    with DEFAULT_MANIFEST_PATH.open("r", encoding="utf-8") as f:
        manifest = json.load(f)

    overlap_count = int(manifest.get("splits", {}).get("domain_overlap_count", -1))
    record(
        "domain_leakage_free_split",
        overlap_count == 0,
        f"Domain overlap across train/val/test splits = {overlap_count}",
    )

    manifest_features = manifest.get("feature_names", [])
    record(
        "feature_schema_matches",
        manifest_features == list(FEATURE_NAMES),
        f"Expected {len(FEATURE_NAMES)} URL-only features; manifest has {len(manifest_features)}",
    )

    # 2. Load validation dataset (full test split if requested/present, else CI sample)
    eval_path = dataset_path or DEFAULT_CI_SAMPLE_PATH
    if not eval_path.exists():
        raise FileNotFoundError(f"Validation dataset missing: {eval_path}")

    df = pd.read_csv(eval_path)
    required_cols = set(FEATURE_NAMES) | {"is_phishing", "url"}
    missing_cols = sorted(required_cols - set(df.columns))
    record(
        "dataset_schema_valid",
        len(missing_cols) == 0,
        "All required columns present" if not missing_cols else f"Missing: {missing_cols}",
    )

    null_count = int(df[list(FEATURE_NAMES) + ["is_phishing", "url"]].isna().sum().sum())
    record("no_missing_values", null_count == 0, f"Null cell count = {null_count}")

    unique_labels = set(df["is_phishing"].unique().tolist())
    record(
        "valid_target_labels",
        unique_labels == {0, 1},
        f"Target labels present: {sorted(unique_labels)}",
    )

    # 3. Feature extraction parity check (training features vs live extractor)
    parity_slice = df.head(200)
    recomputed = pd.DataFrame.from_records(
        [extract_url_features(u) for u in parity_slice["url"].tolist()],
        columns=list(FEATURE_NAMES),
    )
    stored = parity_slice[list(FEATURE_NAMES)].reset_index(drop=True)
    max_diff = float(np.max(np.abs(recomputed.to_numpy() - stored.to_numpy())))
    record(
        "feature_extraction_parity",
        max_diff < 1e-6,
        f"Max feature extraction discrepancy on 200 URLs = {max_diff:.2e}",
    )

    # 4. Artifact availability, integrity & loading
    artifact_exists = model_path.exists()
    record("model_artifact_exists", artifact_exists, f"Artifact path: {model_path}")
    if not artifact_exists:
        raise FileNotFoundError(f"Model artifact not found: {model_path}")

    if verify_artifact_hash and DEFAULT_REGISTRY_PATH.exists():
        with DEFAULT_REGISTRY_PATH.open("r", encoding="utf-8") as f:
            registry = json.load(f)
        expected_hash = registry.get("artifact_sha256", "")
        actual_hash = sha256_file(model_path)
        if model_path.resolve() == DEFAULT_MODEL_PATH.resolve() and expected_hash:
            record(
                "artifact_integrity_sha256",
                actual_hash == expected_hash,
                f"SHA-256 matches registry ({actual_hash[:12]}...)",
            )

    model = joblib.load(model_path)
    x_eval = df[list(FEATURE_NAMES)].to_numpy(dtype=np.float64)
    y_eval = df["is_phishing"].to_numpy(dtype=np.int64)

    # 5. Output shape, probability bounds, and deterministic consistency
    probs_1 = model.predict_proba(x_eval[:50])
    probs_2 = model.predict_proba(x_eval[:50])
    valid_shape = probs_1.shape == (50, 2)
    valid_bounds = bool(np.all((probs_1 >= 0.0) & (probs_1 <= 1.0)))
    sums_to_one = bool(np.allclose(probs_1.sum(axis=1), 1.0, atol=1e-5))
    deterministic = bool(np.allclose(probs_1, probs_2, atol=1e-9))

    record(
        "prediction_output_contract",
        valid_shape and valid_bounds and sums_to_one and deterministic,
        f"shape={probs_1.shape}, bounds_ok={valid_bounds}, deterministic={deterministic}",
    )

    # 6. Performance & efficiency quality gates
    metrics = evaluate_classifier(
        model,
        x_eval,
        y_eval,
        list(FEATURE_NAMES),
        artifact_path=model_path,
    )

    record(
        "gate_accuracy",
        metrics["accuracy"] >= float(gates["min_accuracy"]),
        f"Accuracy {metrics['accuracy']:.4f} >= {gates['min_accuracy']:.4f}",
    )
    record(
        "gate_phishing_recall",
        metrics["recall"] >= float(gates["min_phishing_recall"]),
        f"Phishing Recall {metrics['recall']:.4f} >= {gates['min_phishing_recall']:.4f}",
    )
    record(
        "gate_f1_score",
        metrics["f1_score"] >= float(gates["min_f1"]),
        f"F1 Score {metrics['f1_score']:.4f} >= {gates['min_f1']:.4f}",
    )
    record(
        "gate_roc_auc",
        metrics["roc_auc"] >= float(gates["min_roc_auc"]),
        f"ROC-AUC {metrics['roc_auc']:.4f} >= {gates['min_roc_auc']:.4f}",
    )
    record(
        "gate_inference_latency",
        metrics["inference_latency_ms"] <= float(gates["max_inference_latency_ms"]),
        f"Latency {metrics['inference_latency_ms']:.4f}ms <= {gates['max_inference_latency_ms']}ms",
    )
    record(
        "gate_artifact_size",
        metrics["artifact_size_mb"] <= float(gates["max_artifact_size_mb"]),
        f"Artifact size {metrics['artifact_size_mb']:.4f}MB <= {gates['max_artifact_size_mb']}MB",
    )

    all_passed = all(c["passed"] for c in checks)
    report = {
        "validated_at_utc": datetime.now(UTC).isoformat(),
        "passed": all_passed,
        "model_path": str(model_path),
        "dataset_path": str(eval_path),
        "metrics": {
            k: v for k, v in metrics.items() if k not in {"roc_curve", "feature_importance"}
        },
        "checks": checks,
    }

    report_dir = PROJECT_ROOT / "artifacts" / "metrics"
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / "ci_validation_report.json"
    with report_path.open("w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    for c in checks:
        status = "PASS" if c["passed"] else "FAIL"
        print(f"[{status}] {c['check']}: {c['detail']}")

    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Run ML validation gates for SecureScan AI.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--model-path", type=Path, default=DEFAULT_MODEL_PATH)
    parser.add_argument("--dataset-path", type=Path, default=None)
    parser.add_argument("--skip-hash-check", action="store_true")
    args = parser.parse_args()

    report = run_validation(
        config_path=args.config,
        model_path=args.model_path,
        dataset_path=args.dataset_path,
        verify_artifact_hash=not args.skip_hash_check,
    )
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
