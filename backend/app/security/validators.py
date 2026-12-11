"""Strict input validation and CSV formula-injection neutralization."""

from __future__ import annotations

import re

from fastapi import HTTPException, status

CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
EXPLICIT_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")
ALLOWED_SCHEMES = {"http", "https"}
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def validate_url_input(raw_url: str, max_length: int = 2048) -> str:
    """Validate user-submitted URL string strictly without making any network calls."""
    if not isinstance(raw_url, str):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="URL must be a string.",
        )

    cleaned = raw_url.strip()
    if not cleaned:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="URL cannot be empty.",
        )

    if len(cleaned) > max_length:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"URL exceeds maximum allowed length of {max_length} characters.",
        )

    if CONTROL_CHAR_RE.search(cleaned):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="URL contains invalid control characters.",
        )

    if any(ch.isspace() for ch in cleaned):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="URL cannot contain embedded whitespace.",
        )

    scheme_match = EXPLICIT_SCHEME_RE.match(cleaned)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        # Reject dangerous non-web schemes such as javascript:, data:, file:, vbscript:
        # Note: host:port without scheme (e.g., example.com:8080) starts with host chars,
        # so only reject known scheme:// or non-numeric port suffixes.
        rest = cleaned[scheme_match.end() :]
        if rest.startswith("//") or not rest[:1].isdigit():
            if scheme not in ALLOWED_SCHEMES:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail=f"Unsupported URL scheme '{scheme}'. Only http and https are permitted.",
                )

    if "." not in cleaned and ":" not in cleaned:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Please enter a valid URL or domain name (e.g., https://example.com).",
        )

    return cleaned


def sanitize_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula injection when exporting strings to CSV."""
    text = "" if value is None else str(value)
    if text and text[0] in FORMULA_PREFIXES:
        return f"'{text}"
    return text
