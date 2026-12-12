"""Automated dataset download, validation, feature extraction, and domain-aware splitting.

Uses the official UCI PhiUSIIL Phishing URL dataset:
https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import httpx
import numpy as np
import pandas as pd
import yaml
from sklearn.model_selection import train_test_split

from ml.feature_extraction import (
    FEATURE_NAMES,
    extract_registrable_domain,
    extract_url_features,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "ml" / "config.yaml"


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_uci_dataset(uci_url: str, raw_dir: Path, force: bool = False) -> Path:
    """Download the official UCI PhiUSIIL zip archive if not already cached."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    zip_path = raw_dir / "phiusiil_dataset.zip"
    if zip_path.exists() and not force:
        return zip_path

    if not uci_url.startswith("https://"):
        raise ValueError(f"Refusing non-HTTPS dataset URL: {uci_url}")

    print(f"Downloading UCI PhiUSIIL dataset from {uci_url} ...")
    with httpx.Client(timeout=120.0, follow_redirects=True) as client:
        resp = client.get(
            uci_url,
            headers={"User-Agent": "SecureScan-AI-Dataset-Loader/1.0"},
        )
        resp.raise_for_status()
        zip_path.write_bytes(resp.content)
    return zip_path


def download_webfraud_dataset(
    webfraud_url: str,
    raw_dir: Path,
    force: bool = False,
) -> Path:
    """Download supplementary public WebFraud URL dataset if not already cached."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    csv_path = raw_dir / "webfraud_dataset.csv"
    if csv_path.exists() and not force:
        return csv_path

    if not webfraud_url.startswith("https://"):
        raise ValueError(f"Refusing non-HTTPS dataset URL: {webfraud_url}")

    print(f"Downloading supplementary WebFraud dataset from {webfraud_url} ...")
    with httpx.Client(timeout=60.0, follow_redirects=True) as client:
        resp = client.get(
            webfraud_url,
            headers={"User-Agent": "SecureScan-AI-Dataset-Loader/1.0"},
        )
        resp.raise_for_status()
        csv_path.write_bytes(resp.content)
    return csv_path


def validate_and_clean_webfraud(df: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    """Validate and clean the supplementary WebFraud CSV (url, verdict in {0, 1})."""
    required_cols = {"url", "verdict"}
    missing_cols = required_cols - set(df.columns)
    if missing_cols:
        raise ValueError(f"WebFraud dataset missing required columns: {sorted(missing_cols)}")

    clean = df[["url", "verdict"]].rename(columns={"url": "URL"}).copy()
    clean = clean.dropna(subset=["URL", "verdict"])
    clean["URL"] = clean["URL"].astype(str).str.strip()
    clean = clean[clean["URL"].str.len() > 0]
    clean["verdict"] = pd.to_numeric(clean["verdict"], errors="coerce")
    clean = clean.dropna(subset=["verdict"])
    clean["is_phishing"] = clean["verdict"].astype(int)
    unique_labels = set(clean["is_phishing"].unique().tolist())
    if not unique_labels.issubset({0, 1}) or len(unique_labels) < 2:
        raise ValueError(f"Unexpected WebFraud labels: {sorted(unique_labels)}")
    clean = clean.drop_duplicates(subset=["URL"], keep="first").reset_index(drop=True)
    stats = {
        "rows": len(clean),
        "phishing_rows": int((clean["is_phishing"] == 1).sum()),
        "legitimate_rows": int((clean["is_phishing"] == 0).sum()),
    }
    return clean[["URL", "is_phishing"]], stats


def extract_csv_from_zip(zip_path: Path, raw_dir: Path) -> Path:
    """Extract the dataset CSV safely from the downloaded zip archive."""
    with zipfile.ZipFile(zip_path, "r") as zf:
        csv_members = [m for m in zf.namelist() if m.lower().endswith(".csv")]
        if not csv_members:
            raise ValueError("No CSV file found inside downloaded dataset archive.")
        member = csv_members[0]
        target_name = Path(member).name
        target_path = raw_dir / target_name
        with zf.open(member, "r") as src, target_path.open("wb") as dst:
            dst.write(src.read())
    return target_path


def validate_and_clean_dataframe(df: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    """Validate schema, clean missing/duplicate URLs, and normalize target labels.

    In the UCI PhiUSIIL dataset:
      label == 1 -> Legitimate
      label == 0 -> Phishing
    We normalize this to `is_phishing`:
      is_phishing == 1 -> Phishing
      is_phishing == 0 -> Legitimate
    """
    required_cols = {"URL", "label"}
    missing_cols = required_cols - set(df.columns)
    if missing_cols:
        raise ValueError(f"Dataset missing required columns: {sorted(missing_cols)}")

    raw_rows = len(df)
    # Keep ONLY URL and label to guarantee zero HTML/external-metadata leakage
    clean_df = df[["URL", "label"]].copy()

    missing_url_rows = int(clean_df["URL"].isna().sum())
    missing_label_rows = int(clean_df["label"].isna().sum())
    clean_df = clean_df.dropna(subset=["URL", "label"])

    clean_df["URL"] = clean_df["URL"].astype(str).str.strip()
    clean_df = clean_df[clean_df["URL"].str.len() > 0]

    # Validate label values strictly in {0, 1}
    clean_df["label"] = pd.to_numeric(clean_df["label"], errors="coerce")
    invalid_label_rows = int(clean_df["label"].isna().sum())
    clean_df = clean_df.dropna(subset=["label"])
    clean_df["label"] = clean_df["label"].astype(int)

    unique_labels = set(clean_df["label"].unique().tolist())
    if not unique_labels.issubset({0, 1}) or len(unique_labels) < 2:
        raise ValueError(f"Unexpected target labels found: {sorted(unique_labels)}")

    before_dedup = len(clean_df)
    clean_df = clean_df.drop_duplicates(subset=["URL"], keep="first").reset_index(drop=True)
    duplicates_removed = before_dedup - len(clean_df)

    # Convert UCI label (1=legitimate, 0=phishing) to standard positive-phishing target
    clean_df["is_phishing"] = (1 - clean_df["label"]).astype(int)

    # Sanity check label semantics: legitimate URLs in PhiUSIIL have shorter average lengths
    legit_mean_len = float(clean_df.loc[clean_df["is_phishing"] == 0, "URL"].str.len().mean())
    phish_mean_len = float(clean_df.loc[clean_df["is_phishing"] == 1, "URL"].str.len().mean())

    stats = {
        "raw_rows": raw_rows,
        "missing_url_rows": missing_url_rows,
        "missing_label_rows": missing_label_rows,
        "invalid_label_rows": invalid_label_rows,
        "duplicates_removed": duplicates_removed,
        "clean_rows": len(clean_df),
        "phishing_rows": int((clean_df["is_phishing"] == 1).sum()),
        "legitimate_rows": int((clean_df["is_phishing"] == 0).sum()),
        "label_mapping": "is_phishing = 1 - uci_label (UCI 0=phishing -> 1, UCI 1=legitimate -> 0)",
        "legit_mean_url_length": round(legit_mean_len, 2),
        "phish_mean_url_length": round(phish_mean_len, 2),
    }
    return clean_df, stats


def domain_aware_split(
    df: pd.DataFrame,
    train_ratio: float,
    val_ratio: float,
    test_ratio: float,
    seed: int,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Split dataset into train/val/test without overlapping registrable domains."""
    if not np.isclose(train_ratio + val_ratio + test_ratio, 1.0, atol=1e-6):
        raise ValueError("Split ratios must sum to 1.0.")

    work = df.copy()
    work["registrable_domain"] = work["URL"].map(extract_registrable_domain)
    # Fallback for empty domains so grouping never collapses unrelated invalid URLs
    empty_mask = work["registrable_domain"] == ""
    work.loc[empty_mask, "registrable_domain"] = [
        f"__empty_domain_{i}" for i in work.index[empty_mask]
    ]

    domain_stats = (
        work.groupby("registrable_domain")["is_phishing"].agg(["mean", "count"]).reset_index()
    )
    domain_stats["majority_label"] = (domain_stats["mean"] >= 0.5).astype(int)

    domains = domain_stats["registrable_domain"].to_numpy()
    labels = domain_stats["majority_label"].to_numpy()

    train_doms, temp_doms, _, temp_labels = train_test_split(
        domains,
        labels,
        test_size=(1.0 - train_ratio),
        stratify=labels,
        random_state=seed,
    )
    relative_test = test_ratio / (val_ratio + test_ratio)
    val_doms, test_doms = train_test_split(
        temp_doms,
        test_size=relative_test,
        stratify=temp_labels,
        random_state=seed,
    )

    train_set = set(train_doms.tolist())
    val_set = set(val_doms.tolist())
    test_set = set(test_doms.tolist())

    if not train_set.isdisjoint(val_set):
        raise ValueError("Domain leakage detected between train and val!")
    if not train_set.isdisjoint(test_set):
        raise ValueError("Domain leakage detected between train and test!")
    if not val_set.isdisjoint(test_set):
        raise ValueError("Domain leakage detected between val and test!")

    train_df = work[work["registrable_domain"].isin(train_set)].reset_index(drop=True)
    val_df = work[work["registrable_domain"].isin(val_set)].reset_index(drop=True)
    test_df = work[work["registrable_domain"].isin(test_set)].reset_index(drop=True)
    return train_df, val_df, test_df


def build_feature_frame(df: pd.DataFrame) -> pd.DataFrame:
    """Extract lexical URL features for every row in a DataFrame."""
    records = [extract_url_features(url) for url in df["URL"].tolist()]
    feat_df = pd.DataFrame.from_records(records, columns=list(FEATURE_NAMES))
    feat_df["is_phishing"] = df["is_phishing"].to_numpy()
    feat_df["registrable_domain"] = df["registrable_domain"].to_numpy()
    feat_df["url"] = df["URL"].to_numpy()
    return feat_df


def prepare_dataset(config_path: Path = DEFAULT_CONFIG_PATH, force_download: bool = False) -> dict:
    """Execute end-to-end dataset preparation pipeline and return manifest."""
    with config_path.open("r", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    ds_cfg = config["dataset"]
    raw_dir = PROJECT_ROOT / ds_cfg["raw_dir"]
    processed_dir = PROJECT_ROOT / ds_cfg["processed_dir"]
    metadata_dir = PROJECT_ROOT / "artifacts" / "metadata"
    processed_dir.mkdir(parents=True, exist_ok=True)
    metadata_dir.mkdir(parents=True, exist_ok=True)

    zip_path = download_uci_dataset(ds_cfg["uci_url"], raw_dir, force=force_download)
    csv_path = extract_csv_from_zip(zip_path, raw_dir)

    raw_df = pd.read_csv(csv_path, low_memory=False)
    clean_df, clean_stats = validate_and_clean_dataframe(raw_df)

    seed = int(ds_cfg["random_seed"])
    max_rows = ds_cfg.get("max_rows")
    if max_rows is not None and len(clean_df) > int(max_rows):
        clean_df, _ = train_test_split(
            clean_df,
            train_size=int(max_rows),
            stratify=clean_df["is_phishing"],
            random_state=seed,
        )
        clean_df = clean_df.reset_index(drop=True)

    webfraud_stats: dict | None = None
    webfraud_sha: str | None = None
    webfraud_url = ds_cfg.get("webfraud_url")
    combined_df = clean_df[["URL", "is_phishing"]].copy()
    if webfraud_url:
        wf_path = download_webfraud_dataset(webfraud_url, raw_dir, force=force_download)
        webfraud_sha = sha256_file(wf_path)
        wf_raw = pd.read_csv(wf_path, low_memory=False)
        wf_clean, webfraud_stats = validate_and_clean_webfraud(wf_raw)
        combined_df = (
            pd.concat([combined_df, wf_clean], ignore_index=True)
            .drop_duplicates(subset=["URL"], keep="first")
            .reset_index(drop=True)
        )

    train_raw, val_raw, test_raw = domain_aware_split(
        combined_df,
        train_ratio=float(ds_cfg["train_ratio"]),
        val_ratio=float(ds_cfg["val_ratio"]),
        test_ratio=float(ds_cfg["test_ratio"]),
        seed=seed,
    )

    print("Extracting lexical URL features for train/val/test splits...")
    train_feat = build_feature_frame(train_raw)
    val_feat = build_feature_frame(val_raw)
    test_feat = build_feature_frame(test_raw)

    train_path = processed_dir / "train.csv"
    val_path = processed_dir / "val.csv"
    test_path = processed_dir / "test.csv"

    train_feat.to_csv(train_path, index=False)
    val_feat.to_csv(val_path, index=False)
    test_feat.to_csv(test_path, index=False)

    # Create compact deterministic CI validation sample from held-out validation rows
    requested_ci_size = int(ds_cfg.get("ci_val_sample_size", 4000))
    if requested_ci_size >= len(val_feat):
        ci_sample = val_feat.copy()
    else:
        ci_sample, _ = train_test_split(
            val_feat,
            train_size=requested_ci_size,
            stratify=val_feat["is_phishing"],
            random_state=seed,
        )
    ci_sample_path = metadata_dir / "ci_validation_sample.csv.gz"
    ci_sample.to_csv(ci_sample_path, index=False, compression="gzip")

    manifest = {
        "dataset_name": "UCI PhiUSIIL + Supplementary WebFraud Phishing URL Corpus",
        "dataset_version": ds_cfg["version"],
        "source_url": ds_cfg["uci_url"],
        "supplementary_source_url": webfraud_url,
        "prepared_at_utc": datetime.now(UTC).isoformat(),
        "raw_zip_sha256": sha256_file(zip_path),
        "raw_csv_sha256": sha256_file(csv_path),
        "webfraud_csv_sha256": webfraud_sha,
        "ci_sample_sha256": sha256_file(ci_sample_path),
        "random_seed": seed,
        "cleaning_stats": clean_stats,
        "supplementary_stats": webfraud_stats,
        "sampled_rows": len(combined_df),
        "splits": {
            "train_rows": len(train_feat),
            "val_rows": len(val_feat),
            "test_rows": len(test_feat),
            "train_phishing_rate": round(float(train_feat["is_phishing"].mean()), 4),
            "val_phishing_rate": round(float(val_feat["is_phishing"].mean()), 4),
            "test_phishing_rate": round(float(test_feat["is_phishing"].mean()), 4),
            "domain_overlap_count": 0,
        },
        "feature_count": len(FEATURE_NAMES),
        "feature_names": list(FEATURE_NAMES),
    }

    manifest_path = metadata_dir / "dataset_manifest.json"
    with manifest_path.open("w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    print(f"Dataset preparation complete. Manifest written to {manifest_path}")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Prepare PhiUSIIL dataset for SecureScan AI.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--force-download", action="store_true")
    args = parser.parse_args()

    prepare_dataset(config_path=args.config, force_download=args.force_download)
    return 0


if __name__ == "__main__":
    sys.exit(main())
