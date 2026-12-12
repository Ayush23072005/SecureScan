"""Model training, comparison, selection, calibration, and registry generation."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import yaml
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

from ml.evaluate import evaluate_classifier
from ml.feature_extraction import FEATURE_NAMES, extract_url_features

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "ml" / "config.yaml"


def get_git_commit_sha() -> str:
    """Best-effort short Git commit SHA for experiment tracking without spawning subprocesses."""
    env_sha = os.getenv("GITHUB_SHA") or os.getenv("GIT_COMMIT_SHA")
    if env_sha:
        return env_sha[:8]
    head_path = PROJECT_ROOT / ".git" / "HEAD"
    if not head_path.exists():
        return "uncommitted"
    head_text = head_path.read_text(encoding="utf-8").strip()
    if head_text.startswith("ref: "):
        ref_path = PROJECT_ROOT / ".git" / head_text[5:].strip()
        if ref_path.exists():
            return ref_path.read_text(encoding="utf-8").strip()[:8]
        return "uncommitted"
    return head_text[:8] or "uncommitted"


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


# Whole-URL path-biased aggregate counts are kept in FEATURE_NAMES for UI display and
# rule-based risk indicators, while tree/linear splits use domain-separated metrics
# (domain_digit_ratio, domain_num_dots, domain_num_hyphens, etc.) to avoid penalizing
# legitimate path usernames/IDs/slugs (e.g. GitHub user/repo paths).
MODEL_EXCLUDED_FEATURES: frozenset[str] = frozenset(
    {"digit_ratio", "num_digits", "num_special_chars"}
)


def _model_keep_indices() -> list[int]:
    return [idx for idx, name in enumerate(FEATURE_NAMES) if name not in MODEL_EXCLUDED_FEATURES]


def _with_feature_selector(steps: list[tuple[str, Any]]) -> Pipeline:
    selector = ColumnTransformer(
        [("keep", "passthrough", _model_keep_indices())],
        remainder="drop",
    )
    return Pipeline([("select", selector), *steps])


def build_candidate_models(cfg: dict[str, Any], seed: int) -> dict[str, dict[str, Any]]:
    """Construct candidate scikit-learn estimators from ml/config.yaml."""
    cand_cfg = cfg["models"]["candidates"]
    return {
        "logistic_regression": {
            "display_name": "Logistic Regression",
            "estimator": _with_feature_selector(
                [
                    ("scaler", StandardScaler()),
                    (
                        "clf",
                        LogisticRegression(
                            C=float(cand_cfg["logistic_regression"]["C"]),
                            max_iter=int(cand_cfg["logistic_regression"]["max_iter"]),
                            random_state=seed,
                        ),
                    ),
                ]
            ),
            "hyperparameters": cand_cfg["logistic_regression"],
        },
        "decision_tree": {
            "display_name": "Decision Tree",
            "estimator": _with_feature_selector(
                [
                    (
                        "clf",
                        DecisionTreeClassifier(
                            max_depth=int(cand_cfg["decision_tree"]["max_depth"]),
                            min_samples_leaf=int(cand_cfg["decision_tree"]["min_samples_leaf"]),
                            random_state=seed,
                        ),
                    )
                ]
            ),
            "hyperparameters": cand_cfg["decision_tree"],
        },
        "random_forest": {
            "display_name": "Random Forest",
            "estimator": _with_feature_selector(
                [
                    (
                        "clf",
                        RandomForestClassifier(
                            n_estimators=int(cand_cfg["random_forest"]["n_estimators"]),
                            max_depth=int(cand_cfg["random_forest"]["max_depth"]),
                            min_samples_leaf=int(cand_cfg["random_forest"]["min_samples_leaf"]),
                            n_jobs=int(cand_cfg["random_forest"]["n_jobs"]),
                            random_state=seed,
                        ),
                    )
                ]
            ),
            "hyperparameters": cand_cfg["random_forest"],
        },
        "gradient_boosting": {
            "display_name": "Gradient Boosting",
            "estimator": _with_feature_selector(
                [
                    (
                        "clf",
                        GradientBoostingClassifier(
                            n_estimators=int(cand_cfg["gradient_boosting"]["n_estimators"]),
                            learning_rate=float(cand_cfg["gradient_boosting"]["learning_rate"]),
                            max_depth=int(cand_cfg["gradient_boosting"]["max_depth"]),
                            subsample=float(cand_cfg["gradient_boosting"]["subsample"]),
                            min_samples_leaf=int(
                                cand_cfg["gradient_boosting"].get("min_samples_leaf", 1)
                            ),
                            random_state=seed,
                        ),
                    )
                ]
            ),
            "hyperparameters": cand_cfg["gradient_boosting"],
        },
    }


def score_candidate_for_selection(metrics: dict[str, Any], sel_cfg: dict[str, Any]) -> float:
    """Score candidate model balancing phishing recall, F1, ROC-AUC, and efficiency."""
    recall = float(metrics["recall"])
    f1 = float(metrics["f1_score"])
    roc_auc = float(metrics["roc_auc"])
    latency_ms = max(0.05, float(metrics["inference_latency_ms"]))
    size_mb = float(metrics["artifact_size_mb"])
    max_size_mb = float(sel_cfg["max_model_size_mb"])

    # Normalize efficiency in [0, 1]: fast (<2ms) and compact (<10MB) score near 1.0
    latency_score = max(0.0, 1.0 - min(latency_ms, 20.0) / 20.0)
    size_score = max(0.0, 1.0 - min(size_mb, max_size_mb) / max_size_mb)
    efficiency = 0.6 * latency_score + 0.4 * size_score

    return round(
        float(sel_cfg["recall_weight"]) * recall
        + float(sel_cfg["f1_weight"]) * f1
        + float(sel_cfg["roc_auc_weight"]) * roc_auc
        + float(sel_cfg["efficiency_weight"]) * efficiency,
        6,
    )


def load_split_xy(csv_path: Path) -> tuple[np.ndarray, np.ndarray]:
    """Load feature matrix X and target vector y from a processed CSV split."""
    df = pd.read_csv(csv_path)
    missing = [col for col in FEATURE_NAMES if col not in df.columns]
    if missing:
        raise ValueError(f"Processed split {csv_path} missing features: {missing}")
    x = df[list(FEATURE_NAMES)].to_numpy(dtype=np.float64)
    y = df["is_phishing"].to_numpy(dtype=np.int64)
    return x, y


def load_augmented_train_xy(csv_path: Path, seed: int) -> tuple[np.ndarray, np.ndarray]:
    """Load real training split with optional 'www.' canonicalization only.

    Zero synthetic paths are generated. On existing legitimate URLs starting with
    http(s)://www., the optional www-stripped apex variant is also included in the
    training matrix so bare apex domains (e.g. https://youtube.com) are not
    penalized solely for omitting 'www.'. Validation and test splits are untouched.
    """
    _ = seed
    df = pd.read_csv(csv_path)
    missing = [col for col in FEATURE_NAMES if col not in df.columns]
    if missing:
        raise ValueError(f"Processed split {csv_path} missing features: {missing}")

    legit_www = df[
        (df["is_phishing"] == 0)
        & (
            df["url"].str.startswith("https://www.")
            | df["url"].str.startswith("http://www.")
        )
    ]
    if legit_www.empty:
        return (
            df[list(FEATURE_NAMES)].to_numpy(dtype=np.float64),
            df["is_phishing"].to_numpy(dtype=np.int64),
        )

    apex_urls = legit_www["url"].str.replace("://www.", "://", n=1, regex=False).tolist()
    aug_df = pd.DataFrame.from_records(
        [extract_url_features(u) for u in apex_urls],
        columns=list(FEATURE_NAMES),
    )
    x_base = df[list(FEATURE_NAMES)].to_numpy(dtype=np.float64)
    y_base = df["is_phishing"].to_numpy(dtype=np.int64)
    x_aug = aug_df.to_numpy(dtype=np.float64)
    y_aug = np.zeros(len(aug_df), dtype=np.int64)

    return np.vstack([x_base, x_aug]), np.concatenate([y_base, y_aug])


def train_pipeline(config_path: Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    """Train all candidate models, select the winner, evaluate on test set, and save artifacts."""
    with config_path.open("r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)

    processed_dir = PROJECT_ROOT / cfg["dataset"]["processed_dir"]
    models_dir = PROJECT_ROOT / "artifacts" / "models"
    metrics_dir = PROJECT_ROOT / "artifacts" / "metrics"
    metadata_dir = PROJECT_ROOT / "artifacts" / "metadata"
    for d in (models_dir, metrics_dir, metadata_dir):
        d.mkdir(parents=True, exist_ok=True)

    manifest_path = metadata_dir / "dataset_manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(
            "Dataset manifest not found. Run `python -m ml.prepare_data` first."
        )
    with manifest_path.open("r", encoding="utf-8") as f:
        dataset_manifest = json.load(f)

    seed = int(cfg["models"]["random_seed"])
    x_train, y_train = load_augmented_train_xy(processed_dir / "train.csv", seed=seed)
    x_val, y_val = load_split_xy(processed_dir / "val.csv")
    x_test, y_test = load_split_xy(processed_dir / "test.csv")
    candidates = build_candidate_models(cfg, seed)
    sel_cfg = cfg["selection"]
    gates = cfg["quality_gates"]

    git_sha = get_git_commit_sha()
    timestamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    trained_iso = datetime.now(UTC).isoformat()

    results: list[dict[str, Any]] = []
    trained_estimators: dict[str, Any] = {}
    temp_dir = models_dir / "_candidates"
    temp_dir.mkdir(parents=True, exist_ok=True)

    for key, spec in candidates.items():
        print(f"Training {spec['display_name']}...")
        t0 = time.perf_counter()
        estimator = spec["estimator"]
        estimator.fit(x_train, y_train)
        train_duration = round(time.perf_counter() - t0, 3)

        candidate_path = temp_dir / f"{key}.joblib"
        joblib.dump(estimator, candidate_path, compress=3)

        val_metrics = evaluate_classifier(
            estimator,
            x_val,
            y_val,
            list(FEATURE_NAMES),
            artifact_path=candidate_path,
        )
        selection_score = score_candidate_for_selection(val_metrics, sel_cfg)

        meets_gates = (
            val_metrics["accuracy"] >= float(gates["min_accuracy"])
            and val_metrics["f1_score"] >= float(gates["min_f1"])
            and val_metrics["recall"] >= float(gates["min_phishing_recall"])
            and val_metrics["roc_auc"] >= float(gates["min_roc_auc"])
            and val_metrics["artifact_size_mb"] <= float(gates["max_artifact_size_mb"])
        )

        model_version = f"{key}-{timestamp}"
        entry = {
            "model_key": key,
            "algorithm": spec["display_name"],
            "model_version": model_version,
            "trained_at_utc": trained_iso,
            "dataset_version": dataset_manifest["dataset_version"],
            "git_commit": git_sha,
            "hyperparameters": spec["hyperparameters"],
            "training_duration_sec": train_duration,
            "validation_metrics": val_metrics,
            "selection_score": selection_score,
            "meets_quality_gates": meets_gates,
            "status": "candidate",
        }
        results.append(entry)
        trained_estimators[key] = estimator
        print(
            f"  -> {spec['display_name']}: acc={val_metrics['accuracy']:.4f}, "
            f"recall={val_metrics['recall']:.4f}, f1={val_metrics['f1_score']:.4f}, "
            f"auc={val_metrics['roc_auc']:.4f}, "
            f"latency={val_metrics['inference_latency_ms']:.3f}ms, "
            f"size={val_metrics['artifact_size_mb']:.2f}MB, score={selection_score:.4f}"
        )

    # Select winning model (prefer models meeting quality gates and size constraint)
    eligible = [r for r in results if r["meets_quality_gates"]]
    pool = eligible if eligible else results
    winner_entry = max(pool, key=lambda r: r["selection_score"])
    winner_key = winner_entry["model_key"]
    winner_model = trained_estimators[winner_key]

    # Check if sigmoid calibration improves validation Brier score without hurting recall
    uncalibrated_brier = winner_entry["validation_metrics"]["brier_score"]
    calibrated_applied = False
    try:
        from sklearn.frozen import FrozenEstimator

        cal_model = CalibratedClassifierCV(FrozenEstimator(winner_model), method="sigmoid")
        cal_model.fit(x_val, y_val)
        cal_val_metrics = evaluate_classifier(
            cal_model,
            x_val,
            y_val,
            list(FEATURE_NAMES),
        )
        if (
            cal_val_metrics["brier_score"] < uncalibrated_brier - 0.002
            and cal_val_metrics["recall"] >= winner_entry["validation_metrics"]["recall"] - 0.005
        ):
            winner_model = cal_model
            calibrated_applied = True
            print(
                f"Applied sigmoid calibration to {winner_entry['algorithm']} "
                f"(Brier {uncalibrated_brier:.4f} -> {cal_val_metrics['brier_score']:.4f})."
            )
    except Exception as exc:
        print(f"Skipping calibration step: {exc}")

    # Save final production artifact
    prod_artifact_path = models_dir / "production_model.joblib"
    joblib.dump(winner_model, prod_artifact_path, compress=3)
    prod_sha256 = sha256_file(prod_artifact_path)

    # Remove temporary candidate artifacts so repo stays clean and lightweight
    for p in temp_dir.glob("*.joblib"):
        p.unlink(missing_ok=True)
    temp_dir.rmdir()

    # Evaluate final production model on held-out TEST set
    test_metrics = evaluate_classifier(
        winner_model,
        x_test,
        y_test,
        list(FEATURE_NAMES),
        artifact_path=prod_artifact_path,
    )

    for r in results:
        if r["model_key"] == winner_key:
            r["status"] = "production"
            r["calibrated"] = calibrated_applied
            r["test_metrics"] = test_metrics
            r["artifact_path"] = "artifacts/models/production_model.joblib"
            r["artifact_sha256"] = prod_sha256
        else:
            r["status"] = "evaluated"
            r["calibrated"] = False

    registry = {
        "updated_at_utc": trained_iso,
        "active_model_version": winner_entry["model_version"],
        "active_algorithm": winner_entry["algorithm"],
        "active_model_key": winner_key,
        "dataset_version": dataset_manifest["dataset_version"],
        "git_commit": git_sha,
        "artifact_path": "artifacts/models/production_model.joblib",
        "artifact_sha256": prod_sha256,
        "feature_names": list(FEATURE_NAMES),
        "models": results,
    }

    registry_path = metadata_dir / "model_registry.json"
    with registry_path.open("w", encoding="utf-8") as f:
        json.dump(registry, f, indent=2)

    evaluation_report = {
        "generated_at_utc": trained_iso,
        "model_version": winner_entry["model_version"],
        "algorithm": winner_entry["algorithm"],
        "calibrated": calibrated_applied,
        "dataset_version": dataset_manifest["dataset_version"],
        "git_commit": git_sha,
        "artifact_path": "artifacts/models/production_model.joblib",
        "artifact_sha256": prod_sha256,
        "validation_metrics": winner_entry["validation_metrics"],
        "test_metrics": test_metrics,
        "candidate_comparison": [
            {
                "model_key": r["model_key"],
                "algorithm": r["algorithm"],
                "accuracy": r["validation_metrics"]["accuracy"],
                "precision": r["validation_metrics"]["precision"],
                "recall": r["validation_metrics"]["recall"],
                "f1_score": r["validation_metrics"]["f1_score"],
                "roc_auc": r["validation_metrics"]["roc_auc"],
                "training_duration_sec": r["training_duration_sec"],
                "inference_latency_ms": r["validation_metrics"]["inference_latency_ms"],
                "artifact_size_mb": r["validation_metrics"]["artifact_size_mb"],
                "selection_score": r["selection_score"],
                "status": r["status"],
            }
            for r in results
        ],
    }

    eval_path = metrics_dir / "latest_evaluation.json"
    with eval_path.open("w", encoding="utf-8") as f:
        json.dump(evaluation_report, f, indent=2)

    print(
        f"\nSelected Production Model: {winner_entry['algorithm']} "
        f"({winner_entry['model_version']})\n"
        f"Held-out Test Metrics -> Accuracy={test_metrics['accuracy']:.4f}, "
        f"Precision={test_metrics['precision']:.4f}, Recall={test_metrics['recall']:.4f}, "
        f"F1={test_metrics['f1_score']:.4f}, ROC-AUC={test_metrics['roc_auc']:.4f}, "
        f"Size={test_metrics['artifact_size_mb']:.2f}MB"
    )
    return registry


def main() -> int:
    parser = argparse.ArgumentParser(description="Train and select SecureScan AI phishing models.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    args = parser.parse_args()
    train_pipeline(config_path=args.config)
    return 0


if __name__ == "__main__":
    sys.exit(main())
