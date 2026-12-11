"""URL scanning, batch CSV scanning, history, and threat analytics endpoints."""

from __future__ import annotations

import csv
import io
import time
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from fastapi.responses import StreamingResponse
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.database.models import AuditEvent, ScanRecord
from backend.app.database.session import get_db
from backend.app.models.schemas import (
    AnalyticsResponse,
    BatchItemResult,
    BatchScanResponse,
    BatchScanSummary,
    HistoryResponse,
    ScanRequest,
    ScanResponse,
)
from backend.app.security.auth import require_admin_key
from backend.app.security.rate_limit import enforce_rate_limit
from backend.app.security.validators import sanitize_csv_cell, validate_url_input
from backend.app.services.ml_service import ml_service
from backend.app.services.scan_service import (
    compute_analytics,
    get_runtime_config,
    purge_expired_history,
    save_scan_record,
    to_history_item,
)

router = APIRouter(prefix="/api", tags=["URL Scanning & Analytics"])


@router.post(
    "/scan",
    response_model=ScanResponse,
    dependencies=[Depends(enforce_rate_limit)],
)
def scan_single_url(
    payload: ScanRequest,
    db: Session = Depends(get_db),
) -> ScanResponse:
    """Analyze a single URL string lexically without visiting or resolving it."""
    settings = get_settings()
    cleaned_url = validate_url_input(payload.url, max_length=settings.max_url_length)
    cfg = get_runtime_config(db)

    try:
        result = ml_service.predict_single(
            cleaned_url,
            phishing_threshold=cfg["phishing_threshold"],
            uncertainty_threshold=cfg["uncertainty_threshold"],
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    record_id = None
    if payload.persist:
        purge_expired_history(db, cfg["history_retention_days"])
        record = save_scan_record(db, result, scan_source="single")
        record_id = record.id

    return ScanResponse(id=record_id, **result)


@router.post(
    "/scan/batch",
    response_model=BatchScanResponse,
    dependencies=[Depends(enforce_rate_limit)],
)
async def scan_batch_csv(
    file: UploadFile = File(...),
    persist: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> BatchScanResponse:
    """Analyze a CSV upload containing a 'url' column."""
    settings = get_settings()
    filename = (file.filename or "").lower()
    if not filename.endswith(".csv"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only .csv files are accepted for batch URL scanning.",
        )

    raw_bytes = await file.read(settings.max_batch_file_bytes + 1)
    if len(raw_bytes) == 0:
        raise HTTPException(status_code=400, detail="Uploaded CSV file is empty.")
    if len(raw_bytes) > settings.max_batch_file_bytes:
        raise HTTPException(
            status_code=413,
            detail=(
                f"CSV file exceeds maximum allowed size of "
                f"{settings.max_batch_file_bytes} bytes."
            ),
        )

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=400,
            detail="CSV file must be UTF-8 encoded.",
        ) from exc

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise HTTPException(status_code=400, detail="CSV file is missing a header row.")

    url_col = next((col for col in reader.fieldnames if col.strip().lower() == "url"), None)
    if not url_col:
        raise HTTPException(
            status_code=400,
            detail="CSV header must include a 'url' column.",
        )

    rows = list(reader)
    if len(rows) == 0:
        raise HTTPException(status_code=400, detail="CSV file contains no URL rows.")
    if len(rows) > settings.max_batch_records:
        raise HTTPException(
            status_code=400,
            detail=(
                f"CSV exceeds maximum record limit of "
                f"{settings.max_batch_records} URLs per batch."
            ),
        )

    cfg = get_runtime_config(db)
    t0 = time.perf_counter()

    valid_indices: list[int] = []
    valid_urls: list[str] = []
    item_results: dict[int, BatchItemResult] = {}

    for idx, row in enumerate(rows, start=1):
        raw_val = row.get(url_col) or ""
        try:
            clean_val = validate_url_input(raw_val, max_length=settings.max_url_length)
            valid_indices.append(idx)
            valid_urls.append(clean_val)
        except HTTPException as exc:
            item_results[idx] = BatchItemResult(
                row_number=idx,
                submitted_url=str(raw_val)[:200],
                error=str(exc.detail),
            )

    try:
        predictions = ml_service.predict_batch(
            valid_urls,
            phishing_threshold=cfg["phishing_threshold"],
            uncertainty_threshold=cfg["uncertainty_threshold"],
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    if persist and predictions:
        purge_expired_history(db, cfg["history_retention_days"])
        for pred in predictions:
            save_scan_record(db, pred, scan_source="batch")

    for idx, pred in zip(valid_indices, predictions, strict=True):
        item_results[idx] = BatchItemResult(
            row_number=idx,
            submitted_url=pred["submitted_url"],
            redacted_url=pred["redacted_url"],
            classification=pred["classification"],
            risk_score=pred["risk_score"],
            phishing_probability=pred["phishing_probability"],
            severity=pred["severity"],
            scan_duration_ms=pred["scan_duration_ms"],
        )

    ordered = [item_results[i] for i in range(1, len(rows) + 1)]
    processed = [r for r in ordered if r.error is None]
    legit_cnt = sum(1 for r in processed if r.classification == "Likely legitimate")
    susp_cnt = sum(1 for r in processed if r.classification == "Suspicious or uncertain")
    phish_cnt = sum(1 for r in processed if r.classification == "Likely phishing")
    avg_risk = (
        round(sum(r.risk_score or 0.0 for r in processed) / len(processed), 2) if processed else 0.0
    )
    total_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return BatchScanResponse(
        summary=BatchScanSummary(
            total_rows=len(rows),
            processed_rows=len(processed),
            error_rows=len(rows) - len(processed),
            likely_legitimate=legit_cnt,
            suspicious=susp_cnt,
            likely_phishing=phish_cnt,
            average_risk_score=avg_risk,
            total_duration_ms=total_ms,
        ),
        results=ordered,
        model_version=ml_service.model_version,
    )


@router.get("/history", response_model=HistoryResponse)
def get_scan_history(
    search: str | None = Query(default=None, max_length=200),
    classification: str | None = Query(default=None, max_length=64),
    date_from: str | None = Query(default=None),
    date_to: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> HistoryResponse:
    """List redacted scan history with search, classification, date filters, and pagination."""
    query = db.query(ScanRecord)

    if search:
        term = f"%{search.strip()}%"
        query = query.filter(
            (ScanRecord.redacted_url.ilike(term)) | (ScanRecord.domain.ilike(term))
        )

    if classification and classification != "All":
        query = query.filter(ScanRecord.classification == classification)

    if date_from:
        try:
            dt_from = datetime.fromisoformat(date_from).replace(tzinfo=UTC)
            query = query.filter(ScanRecord.created_at >= dt_from)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid date_from format.") from exc

    if date_to:
        try:
            dt_to = datetime.fromisoformat(date_to).replace(
                hour=23, minute=59, second=59, tzinfo=UTC
            )
            query = query.filter(ScanRecord.created_at <= dt_to)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid date_to format.") from exc

    total = query.count()
    rows = (
        query.order_by(desc(ScanRecord.created_at))
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    return HistoryResponse(
        items=[to_history_item(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/history/export")
def export_history_csv(db: Session = Depends(get_db)) -> StreamingResponse:
    """Export sanitized scan history to CSV with formula-injection neutralization."""
    rows = db.query(ScanRecord).order_by(desc(ScanRecord.created_at)).limit(5000).all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "id",
            "redacted_url",
            "domain",
            "classification",
            "risk_score",
            "phishing_probability",
            "severity",
            "model_version",
            "inference_duration_ms",
            "scan_source",
            "created_at",
        ]
    )
    for r in rows:
        writer.writerow(
            [
                r.id,
                sanitize_csv_cell(r.redacted_url),
                sanitize_csv_cell(r.domain),
                sanitize_csv_cell(r.classification),
                r.risk_score,
                r.phishing_probability,
                sanitize_csv_cell(r.severity),
                sanitize_csv_cell(r.model_version),
                r.inference_duration_ms,
                sanitize_csv_cell(r.scan_source),
                r.created_at.isoformat(),
            ]
        )

    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="securescan_history.csv"'},
    )


@router.delete(
    "/history/{record_id}",
    dependencies=[Depends(require_admin_key)],
)
def delete_history_record(record_id: int, db: Session = Depends(get_db)) -> dict[str, str | int]:
    """Delete a specific scan history entry (requires admin X-Admin-Key)."""
    record = db.get(ScanRecord, record_id)
    if not record:
        raise HTTPException(status_code=404, detail="Scan history record not found.")
    db.delete(record)
    db.add(
        AuditEvent(
            event_type="history_delete",
            detail=f"Deleted scan record id={record_id}",
            success=True,
        )
    )
    db.commit()
    return {"status": "deleted", "id": record_id}


@router.get("/analytics", response_model=AnalyticsResponse)
def get_analytics(
    days: int = Query(default=30, ge=1, le=365),
    db: Session = Depends(get_db),
) -> AnalyticsResponse:
    """Return real aggregated threat analytics from persisted scan records."""
    return compute_analytics(db, days=days)
