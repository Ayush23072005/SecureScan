"""Automated ML pipeline validation tests executed during CI and local verification."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from ml.feature_extraction import FEATURE_NAMES, extract_url_features
from ml.validate_model import run_validation

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def test_dataset_manifest_and_zero_domain_leakage() -> None:
    manifest_path = PROJECT_ROOT / "artifacts" / "metadata" / "dataset_manifest.json"
    assert manifest_path.exists(), "dataset_manifest.json must exist"
    with manifest_path.open("r", encoding="utf-8") as f:
        manifest = json.load(f)

    assert manifest["splits"]["domain_overlap_count"] == 0
    assert manifest["feature_names"] == list(FEATURE_NAMES)
    assert manifest["cleaning_stats"]["phishing_rows"] > 0
    assert manifest["cleaning_stats"]["legitimate_rows"] > 0


def test_ci_validation_sample_parity_and_quality_gates() -> None:
    report = run_validation()
    assert report["passed"] is True, f"ML validation failed: {report['checks']}"


def test_production_model_contract() -> None:
    model_path = PROJECT_ROOT / "artifacts" / "models" / "production_model.joblib"
    assert model_path.exists()
    model = joblib.load(model_path)

    sample_urls = [
        "https://www.example.com",
        "https://example.com",
        "https://youtube.com",
        "https://en.wikipedia.org/wiki/Phishing",
        "https://docs.python.org/3/library/urllib.parse.html",
        "https://github.com/Ayush23072005/SecureScan/pulls",
        "http://198.51.100.42/paypal-login/verify?session=12345",
        "https://urlz.fr/lwbq",
        "https://login-verify-paypal.example.invalid/auth/update",
    ]
    rows = [extract_url_features(u) for u in sample_urls]
    x = pd.DataFrame.from_records(rows, columns=list(FEATURE_NAMES)).to_numpy(dtype=np.float64)
    probs = model.predict_proba(x)
    assert probs.shape == (9, 2)
    assert np.all((probs >= 0.0) & (probs <= 1.0))
    assert np.allclose(probs.sum(axis=1), 1.0, atol=1e-5)
    for idx in range(6):
        assert probs[idx, 1] < 0.40
    for idx in range(6, 9):
        assert probs[idx, 1] > 0.70
