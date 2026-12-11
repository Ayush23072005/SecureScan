"""Security report aggregator reading real CI-generated vulnerability & SAST reports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from backend.app.config import get_settings


def _load_json_safe(path: Path) -> Any | None:
    if not path.exists():
        return None
    try:
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _summarize_bandit(path: Path) -> dict[str, Any]:
    data = _load_json_safe(path)
    if data is None:
        return {
            "id": "bandit",
            "name": "Python SAST (Bandit)",
            "category": "Static Application Security Testing",
            "available": False,
            "status": "unavailable",
            "timestamp": None,
            "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "total_findings": 0,
            "detail": (
                "No Bandit report found. Run CI security workflow or "
                "`bandit -r backend ml -f json -o artifacts/security/bandit.json`."
            ),
        }

    results = data.get("results", [])
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for item in results:
        sev = (item.get("issue_severity") or "low").lower()
        if sev in counts:
            counts[sev] += 1

    blocking = counts["critical"] + counts["high"]
    return {
        "id": "bandit",
        "name": "Python SAST (Bandit)",
        "category": "Static Application Security Testing",
        "available": True,
        "status": "failed" if blocking > 0 else "passed",
        "timestamp": data.get("generated_at"),
        "counts": counts,
        "total_findings": len(results),
        "detail": f"Scanned Python source files. {blocking} high/critical findings.",
    }


def _summarize_pip_audit(path: Path) -> dict[str, Any]:
    data = _load_json_safe(path)
    if data is None:
        return {
            "id": "pip_audit",
            "name": "Python Dependency Scan (pip-audit)",
            "category": "Python Dependency Vulnerability Scanning",
            "available": False,
            "status": "unavailable",
            "timestamp": None,
            "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "total_findings": 0,
            "detail": (
                "No pip-audit report found. Run CI security workflow or "
                "pip-audit against backend/requirements.txt."
            ),
        }

    dependencies = data.get("dependencies", []) if isinstance(data, dict) else data
    vuln_count = 0
    for dep in dependencies:
        vuln_count += len(dep.get("vulns", []))

    return {
        "id": "pip_audit",
        "name": "Python Dependency Scan (pip-audit)",
        "category": "Python Dependency Vulnerability Scanning",
        "available": True,
        "status": "failed" if vuln_count > 0 else "passed",
        "timestamp": None,
        "counts": {"critical": 0, "high": vuln_count, "medium": 0, "low": 0},
        "total_findings": vuln_count,
        "detail": (
            f"Audited {len(dependencies)} Python packages; {vuln_count} known vulnerabilities."
        ),
    }


def _summarize_npm_audit(path: Path) -> dict[str, Any]:
    data = _load_json_safe(path)
    if data is None:
        return {
            "id": "npm_audit",
            "name": "JavaScript Dependency Scan (npm audit)",
            "category": "JavaScript Dependency Vulnerability Scanning",
            "available": False,
            "status": "unavailable",
            "timestamp": None,
            "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "total_findings": 0,
            "detail": (
                "No npm audit report found. Run "
                "`npm audit --json > artifacts/security/npm-audit.json` inside frontend/."
            ),
        }

    vulns = data.get("metadata", {}).get("vulnerabilities", {})
    counts = {
        "critical": int(vulns.get("critical", 0)),
        "high": int(vulns.get("high", 0)),
        "medium": int(vulns.get("moderate", 0)),
        "low": int(vulns.get("low", 0)),
    }
    total = sum(counts.values())
    blocking = counts["critical"] + counts["high"]
    return {
        "id": "npm_audit",
        "name": "JavaScript Dependency Scan (npm audit)",
        "category": "JavaScript Dependency Vulnerability Scanning",
        "available": True,
        "status": "failed" if blocking > 0 else "passed",
        "timestamp": None,
        "counts": counts,
        "total_findings": total,
        "detail": (
            f"npm audit reported {counts['critical']} critical "
            f"and {counts['high']} high vulnerabilities."
        ),
    }


def _summarize_gitleaks(path: Path) -> dict[str, Any]:
    data = _load_json_safe(path)
    if data is None:
        return {
            "id": "gitleaks",
            "name": "Secret Detection (Gitleaks)",
            "category": "Secret Detection",
            "available": False,
            "status": "unavailable",
            "timestamp": None,
            "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "total_findings": 0,
            "detail": (
                "No Gitleaks report found. Generated automatically in GitHub Actions security job."
            ),
        }

    leaks = data if isinstance(data, list) else data.get("findings", [])
    leak_count = len(leaks)
    return {
        "id": "gitleaks",
        "name": "Secret Detection (Gitleaks)",
        "category": "Secret Detection",
        "available": True,
        "status": "failed" if leak_count > 0 else "passed",
        "timestamp": None,
        "counts": {"critical": leak_count, "high": 0, "medium": 0, "low": 0},
        "total_findings": leak_count,
        "detail": f"Detected {leak_count} potential hardcoded secrets.",
    }


def _summarize_trivy(path: Path) -> dict[str, Any]:
    data = _load_json_safe(path)
    if data is None:
        return {
            "id": "trivy",
            "name": "Container Image Scan (Trivy)",
            "category": "Docker Image Vulnerability Scanning",
            "available": False,
            "status": "unavailable",
            "timestamp": None,
            "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "total_findings": 0,
            "detail": (
                "No Trivy container scan report found. Generated automatically in "
                "GitHub Actions Docker/Security job."
            ),
        }

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for result in data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []) or []:
            sev = (vuln.get("Severity") or "LOW").lower()
            if sev in counts:
                counts[sev] += 1
    total = sum(counts.values())
    blocking = counts["critical"] + counts["high"]
    return {
        "id": "trivy",
        "name": "Container Image Scan (Trivy)",
        "category": "Docker Image Vulnerability Scanning",
        "available": True,
        "status": "failed" if blocking > 0 else "passed",
        "timestamp": data.get("CreatedAt"),
        "counts": counts,
        "total_findings": total,
        "detail": (
            f"Container scan found {counts['critical']} critical "
            f"and {counts['high']} high vulnerabilities."
        ),
    }


def get_security_overview() -> dict[str, Any]:
    """Aggregate real security reports from artifacts/security/."""
    settings = get_settings()
    sec_dir = Path(settings.security_reports_dir)

    checks = [
        _summarize_pip_audit(sec_dir / "pip-audit.json"),
        _summarize_npm_audit(sec_dir / "npm-audit.json"),
        _summarize_trivy(sec_dir / "trivy.json"),
        _summarize_gitleaks(sec_dir / "gitleaks.json"),
        _summarize_bandit(sec_dir / "bandit.json"),
    ]

    available_checks = [c for c in checks if c["available"]]
    passed_count = sum(1 for c in available_checks if c["status"] == "passed")
    failed_count = sum(1 for c in available_checks if c["status"] == "failed")
    unavailable_count = len(checks) - len(available_checks)

    total_vulns = sum(c["total_findings"] for c in available_checks)
    severity_totals = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for c in available_checks:
        for sev in severity_totals:
            severity_totals[sev] += c["counts"][sev]

    return {
        "reports_directory": str(sec_dir),
        "summary": {
            "total_checks": len(checks),
            "available_checks": len(available_checks),
            "passed_checks": passed_count,
            "failed_checks": failed_count,
            "unavailable_checks": unavailable_count,
            "total_findings": total_vulns,
            "severity_totals": severity_totals,
        },
        "checks": checks,
        "controls": [
            {
                "name": "SSRF / Zero-Fetch Isolation",
                "enabled": True,
                "detail": "Submitted URLs are never visited or resolved.",
            },
            {
                "name": "Rate Limiting",
                "enabled": True,
                "detail": (
                    f"{settings.rate_limit_requests} requests per "
                    f"{settings.rate_limit_window_seconds}s per IP."
                ),
            },
            {
                "name": "Security Headers & CSP",
                "enabled": True,
                "detail": "X-Content-Type-Options, X-Frame-Options, CSP, Referrer-Policy enforced.",
            },
            {
                "name": "Scan History Redaction",
                "enabled": True,
                "detail": "Userinfo, fragments, and query parameter values redacted at rest.",
            },
            {
                "name": "CSV Formula Injection Guard",
                "enabled": True,
                "detail": "Neutralizes leading =, +, -, @ characters in CSV exports.",
            },
            {
                "name": "Admin Authorization",
                "enabled": True,
                "detail": "Sensitive settings & deletions protected by X-Admin-Key.",
            },
        ],
    }
