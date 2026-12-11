# Requirements Traceability Matrix — SecureScan AI

Maps every mandatory project requirement to its concrete implementation files, automated tests, and college evaluation demonstration.

| Requirement | Implementation File(s) | Automated Verification | Demonstration |
|---|---|---|---|
| **Git Branching (`main`, `dev`, `feature/*`)** | `CONTRIBUTING.md`, `.github/PULL_REQUEST_TEMPLATE.md`, `.github/CODEOWNERS` | Git branch topology + GitHub branch protection rules | Demo 2 & Demo 6 |
| **Automated CI Pipeline on PR** | `.github/workflows/ci.yml` | Runs automatically on PRs to `dev` and `main` | Demo 3 |
| **Automated CD Deployment on `main`** | `.github/workflows/deploy.yml`, `render.yaml` | Concurrency lock + Render API/health/commit/smoke verification | Demo 6 |
| **UCI PhiUSIIL Dataset Prep & Anti-Leakage** | `ml/prepare_data.py`, `ml/config.yaml`, `artifacts/metadata/dataset_manifest.json` | `tests/ml/test_ml_pipeline.py::test_dataset_manifest_and_zero_domain_leakage` | Section 8 |
| **Shared Lexical URL Feature Extraction** | `ml/feature_extraction.py` | `tests/unit/test_feature_extraction.py`, `ml/validate_model.py` (`feature_extraction_parity`) | Demo 1 |
| **4-Model Training, Selection & Registry** | `ml/train.py`, `ml/evaluate.py`, `artifacts/metadata/model_registry.json`, `artifacts/metrics/latest_evaluation.json` | `tests/ml/test_ml_pipeline.py::test_production_model_contract` | Model Registry UI |
| **ML Quality Gates** | `ml/validate_model.py`, `ml/config.yaml`, `scripts/create_underperforming_candidate.py` | `tests/ml/test_ml_pipeline.py::test_ci_validation_sample_parity_and_quality_gates` | Demo 4 |
| **Single & Batch URL Scanning API** | `backend/app/api/routes_scan.py`, `backend/app/services/ml_service.py`, `backend/app/services/scan_service.py` | `tests/integration/test_api.py::test_single_scan_persists_redacted_history_and_analytics`, `test_batch_csv_scan_and_error_handling` | Demo 1 |
| **Zero Outbound URL Requests (SSRF Isolation)** | `ml/feature_extraction.py`, `backend/app/security/validators.py` | `tests/security/test_security_controls.py::test_scan_never_makes_outgoing_network_requests` | Demo 5 |
| **URL History Redaction & CSV Formula Guard** | `ml/feature_extraction.py` (`sanitize_url_for_storage`), `backend/app/security/validators.py` (`sanitize_csv_cell`), `frontend/src/services/api.ts` | `tests/unit/test_feature_extraction.py::test_sanitize_url_for_storage_redacts_sensitive_parts`, `tests/security/test_security_controls.py::test_csv_formula_injection_neutralization`, `frontend/src/test/App.test.tsx` | Demo 5 |
| **Security Headers, Rate Limiting & Admin Auth** | `backend/app/security/headers.py`, `rate_limit.py`, `auth.py`, `backend/app/api/routes_settings.py` | `tests/security/test_security_controls.py::test_security_headers_present`, `test_rate_limiting_enforced`, `test_admin_auth_protects_settings_and_history_delete` | Demo 5 |
| **Security Scanning (Gitleaks, Bandit, Audits, Trivy)** | `.github/workflows/ci.yml`, `backend/app/services/security_service.py` | Executed in CI `security-scan` job & locally via `bandit`, `pip-audit`, `npm audit` | Demo 5 |
| **10-Page Cybersecurity UI & State Preservation** | `frontend/src/App.tsx`, `frontend/src/hooks/AppStateContext.tsx`, `frontend/src/pages/*.tsx` | `frontend/src/test/App.test.tsx`, `npm run lint`, `tsc -b --noEmit`, `npm run build` | Demo 1 |
| **Docker Multi-Stage Non-Root Container** | `Dockerfile`, `docker-compose.yml`, `.dockerignore` | `.github/workflows/ci.yml` (`docker-validation` job) | Section 7 |
| **Health, Readiness, Version & System Metrics** | `backend/app/api/routes_health.py` | `tests/integration/test_api.py::test_health_ready_version_and_system_metrics` | System Health UI |
