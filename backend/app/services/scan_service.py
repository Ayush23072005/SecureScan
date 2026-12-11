"""URL scanning persistence, runtime configuration, and threat analytics service."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.database.models import AuditEvent, RuntimeSetting, ScanRecord
from backend.app.models.schemas import (
    AnalyticsResponse,
    HistoryItem,
    SettingsPublicResponse,
    SettingsUpdateRequest,
)


def get_runtime_config(db: Session) -> dict[str, Any]:
    """Merge environment defaults with persisted RuntimeSetting overrides."""
    settings = get_settings()
    stored = {row.key: row.value for row in db.query(RuntimeSetting).all()}

    return {
        "phishing_threshold": float(stored.get("phishing_threshold", settings.phishing_threshold)),
        "uncertainty_threshold": float(
            stored.get("uncertainty_threshold", settings.uncertainty_threshold)
        ),
        "history_retention_days": int(
            stored.get("history_retention_days", settings.history_retention_days)
        ),
        "github_owner": stored.get("github_owner", settings.github_owner),
        "github_repo": stored.get("github_repo", settings.github_repo),
    }


def get_public_settings(db: Session) -> SettingsPublicResponse:
    """Return non-secret settings safe for public display."""
    settings = get_settings()
    cfg = get_runtime_config(db)
    return SettingsPublicResponse(
        phishing_threshold=cfg["phishing_threshold"],
        uncertainty_threshold=cfg["uncertainty_threshold"],
        history_retention_days=cfg["history_retention_days"],
        github_owner=cfg["github_owner"],
        github_repo=cfg["github_repo"],
        max_url_length=settings.max_url_length,
        max_batch_records=settings.max_batch_records,
        max_batch_file_bytes=settings.max_batch_file_bytes,
        admin_auth_configured=bool(
            settings.admin_api_key
            and settings.admin_api_key != "change-me-in-production-use-strong-random-key"
        ),
    )


def update_runtime_settings(db: Session, payload: SettingsUpdateRequest) -> SettingsPublicResponse:
    """Persist validated threshold and repository settings."""
    if payload.uncertainty_threshold >= payload.phishing_threshold:
        raise ValueError("Uncertainty threshold must be strictly lower than phishing threshold.")

    updates = {
        "phishing_threshold": str(round(payload.phishing_threshold, 3)),
        "uncertainty_threshold": str(round(payload.uncertainty_threshold, 3)),
        "history_retention_days": str(payload.history_retention_days),
    }
    if payload.github_owner is not None:
        updates["github_owner"] = payload.github_owner.strip()
    if payload.github_repo is not None:
        updates["github_repo"] = payload.github_repo.strip()

    for key, val in updates.items():
        row = db.get(RuntimeSetting, key)
        if row:
            row.value = val
        else:
            db.add(RuntimeSetting(key=key, value=val))

    db.add(
        AuditEvent(
            event_type="settings_updated",
            detail=(
                f"Updated thresholds phishing={updates['phishing_threshold']}, "
                f"uncertainty={updates['uncertainty_threshold']}"
            ),
            success=True,
        )
    )
    db.commit()
    return get_public_settings(db)


def save_scan_record(
    db: Session,
    prediction: dict[str, Any],
    scan_source: str = "single",
) -> ScanRecord:
    """Persist a sanitized scan record into SQLAlchemy storage."""
    record = ScanRecord(
        redacted_url=prediction["redacted_url"],
        domain=prediction["domain"],
        classification=prediction["classification"],
        risk_score=float(prediction["risk_score"]),
        phishing_probability=float(prediction["phishing_probability"]),
        severity=prediction["severity"],
        indicators_json=json.dumps(prediction.get("risk_indicators", [])),
        model_version=prediction["model_version"],
        inference_duration_ms=float(prediction["scan_duration_ms"]),
        scan_source=scan_source,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def purge_expired_history(db: Session, retention_days: int) -> int:
    """Remove scan records older than configured retention window."""
    cutoff = datetime.now(UTC) - timedelta(days=retention_days)
    deleted = db.query(ScanRecord).filter(ScanRecord.created_at < cutoff).delete()
    if deleted:
        db.commit()
    return int(deleted)


def to_history_item(row: ScanRecord) -> HistoryItem:
    return HistoryItem(
        id=row.id,
        redacted_url=row.redacted_url,
        domain=row.domain,
        classification=row.classification,
        risk_score=row.risk_score,
        phishing_probability=row.phishing_probability,
        severity=row.severity,
        model_version=row.model_version,
        inference_duration_ms=row.inference_duration_ms,
        scan_source=row.scan_source,
        created_at=row.created_at,
    )


def compute_analytics(db: Session, days: int = 30) -> AnalyticsResponse:
    """Compute real analytics metrics from persisted scan records."""
    cutoff = datetime.now(UTC) - timedelta(days=days)
    rows = (
        db.query(ScanRecord)
        .filter(ScanRecord.created_at >= cutoff)
        .order_by(desc(ScanRecord.created_at))
        .all()
    )

    total = len(rows)
    legit = sum(1 for r in rows if r.classification == "Likely legitimate")
    suspicious = sum(1 for r in rows if r.classification == "Suspicious or uncertain")
    phishing = sum(1 for r in rows if r.classification == "Likely phishing")

    avg_risk = round(sum(r.risk_score for r in rows) / total, 2) if total else 0.0
    avg_latency = round(sum(r.inference_duration_ms for r in rows) / total, 3) if total else 0.0

    # Daily trend
    by_day: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "legitimate": 0, "suspicious": 0, "phishing": 0}
    )
    for r in rows:
        day_key = r.created_at.strftime("%Y-%m-%d")
        by_day[day_key]["total"] += 1
        if r.classification == "Likely legitimate":
            by_day[day_key]["legitimate"] += 1
        elif r.classification == "Suspicious or uncertain":
            by_day[day_key]["suspicious"] += 1
        else:
            by_day[day_key]["phishing"] += 1

    daily_trend = [
        {"date": day, **counts} for day, counts in sorted(by_day.items(), key=lambda x: x[0])
    ]

    # Risk score distribution buckets
    buckets = [
        ("0-20", 0, 20),
        ("20-40", 20, 40),
        ("40-60", 40, 60),
        ("60-80", 60, 80),
        ("80-100", 80, 101),
    ]
    risk_distribution = []
    for label, low, high in buckets:
        count = sum(1 for r in rows if low <= r.risk_score < high)
        risk_distribution.append({"bucket": label, "count": count})

    # Top risk indicators
    indicator_counter: Counter[str] = Counter()
    for r in rows:
        try:
            items = json.loads(r.indicators_json or "[]")
            for item in items:
                label = item.get("label")
                if label:
                    indicator_counter[label] += 1
        except json.JSONDecodeError:
            continue

    top_indicators = [
        {"indicator": name, "count": cnt} for name, cnt in indicator_counter.most_common(8)
    ]

    classification_breakdown = [
        {"name": "Likely legitimate", "value": legit, "color": "#10b981"},
        {"name": "Suspicious or uncertain", "value": suspicious, "color": "#f59e0b"},
        {"name": "Likely phishing", "value": phishing, "color": "#ef4444"},
    ]

    return AnalyticsResponse(
        total_scans=total,
        likely_legitimate=legit,
        suspicious=suspicious,
        likely_phishing=phishing,
        average_risk_score=avg_risk,
        average_inference_ms=avg_latency,
        daily_trend=daily_trend,
        classification_breakdown=classification_breakdown,
        risk_score_distribution=risk_distribution,
        top_risk_indicators=top_indicators,
        recent_scans=[to_history_item(r) for r in rows[:10]],
    )
