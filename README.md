# SecureScan AI — Intelligent Phishing URL Detection with Automated DevSecOps & MLOps

> **Repository URL**: https://github.com/Ayush23072005/SecureScan  
> **Live Application URL**: https://securescan-ai-i595.onrender.com

## 1. Introduction & Problem Statement

Phishing URLs remain one of the most common initial access vectors in credential theft and malware delivery. Traditional signature blacklists struggle against newly registered or obfuscated URLs, while naive scanners that fetch target webpages risk Server-Side Request Forgery (SSRF) or accidental interaction with attacker infrastructure.

**SecureScan AI** is a production-ready, full-stack phishing URL risk classification platform built to demonstrate end-to-end **Software Engineering**, **Machine Learning Engineering (MLOps)**, and **DevSecOps CI/CD** practices:

- **Zero-Fetch Lexical Analysis**: Extracts 28 deterministic features directly from the URL string without ever visiting, resolving, or executing submitted URLs.
- **Reproducible MLOps**: Automates UCI PhiUSIIL dataset ingestion, validation, domain-disjoint splitting, multi-model training, probability calibration, registry tracking, and CI quality gates.
- **Automated DevSecOps**: Enforces code quality (`Ruff`, `ESLint`, `TypeScript`), automated testing (`Pytest`, `Vitest`), ML validation gates, security scanning (`Gitleaks`, `Bandit`, `pip-audit`, `npm audit`, `Trivy`), Docker validation, and gated production deployment to Render.

## 2. Objectives

1. Implement a structured Git workflow (`feature/*` -> `dev` -> `main`) with PR validation and protected branches.
2. Build an interpretable lexical phishing detection pipeline trained on the official UCI PhiUSIIL dataset without train/inference skew or domain data leakage.
3. Deliver a responsive React + TypeScript security dashboard backed by FastAPI and SQLAlchemy.
4. Enforce defense-in-depth application security controls (input validation, rate limiting, CSP & security headers, history redaction, CSV formula neutralization, admin authorization).
5. Automate validation, security scanning, Docker containerization, and Render production deployment via GitHub Actions.

## 3. Application Features

| Module | Route / Tab | Capabilities |
|---|---|---|
| **URL Scanner** | Default view | Lexical risk score (0–100), classification (`Likely legitimate`, `Suspicious or uncertain`, `Likely phishing`), confidence, detected risk indicators, 28 extracted features, synthetic presets, non-clickable URL rendering |
| **Batch Scanner** | Batch Scanner | UTF-8 CSV upload (max 500 URLs / 2 MB), per-row validation, summary KPIs, filtering, formula-safe CSV export |
| **Overview** | Overview | Real-time scan totals, active model metrics, CI/CD & API status, scan activity, classification & risk score distributions |
| **Threat Analytics** | Threat Analytics | Date-windowed trends, scan volume, top detected indicators, classification breakdown |
| **Model Registry** | Model Registry | Active model metadata, 4-algorithm comparison, confusion matrix, ROC curve, feature importance, hyperparameters |
| **CI/CD Pipelines** | CI/CD Pipelines | Live GitHub Actions workflow runs & 9-stage pipeline stepper (honest `Not Configured` / `Unavailable` state when unconfigured) |
| **Security Center** | Security Center | Real CI vulnerability/SAST reports (`pip-audit`, `npm audit`, `Trivy`, `Gitleaks`, `Bandit`) + active runtime controls |
| **Scan History** | Scan History | Redacted URL storage (`user:pass`, fragments, query values stripped), search, classification/date filters, pagination, CSV export, admin-protected deletion |
| **System Health** | System Health | Measured API uptime, request success/error rate, inference latency, CPU/memory metrics, `/api/health` & `/api/ready` probes |
| **Settings** | Settings | Configurable phishing & uncertainty thresholds, retention days, GitHub repo metadata, theme toggle, admin `X-Admin-Key` authorization |

## 4. Technology Stack

- **Frontend**: React 18, TypeScript, Vite, Tailwind CSS, Recharts, Lucide React, Vitest
- **Backend**: Python 3.11 (container/CI), FastAPI, Uvicorn, Pydantic v2, SQLAlchemy, SQLite (local) / optional PostgreSQL (`DATABASE_URL`)
- **Machine Learning**: Scikit-learn, Pandas, NumPy, Joblib, PyYAML
- **DevOps & Quality**: Git, GitHub Actions, Docker, Docker Compose, Pytest, Ruff, ESLint
- **Security**: Gitleaks, Bandit, pip-audit, npm audit, Trivy, sliding-window rate limiter, security headers + CSP

## 5. Architecture & Workflow Diagrams

### System Architecture

```mermaid
flowchart LR
    User["User / Evaluator Browser"] -->|HTTPS / REST| FastAPI["FastAPI Application\n(Security Headers + Rate Limit + CORS)"]
    FastAPI -->|Static SPA| ReactUI["React + TypeScript UI\n(Tailwind + Recharts)"]
    FastAPI -->|Lexical Features| ML["MLService\n(ml/feature_extraction.py + Joblib Model)"]
    FastAPI -->|Redacted Scans & Config| DB[("SQLite / PostgreSQL\nvia SQLAlchemy")]
    FastAPI -->|Server-side Read| GitHub["GitHub Actions REST API"]
    FastAPI -->|Read CI Reports| Reports["artifacts/security/*.json"]
```

### Machine Learning Workflow

```mermaid
flowchart TD
    UCI["UCI PhiUSIIL Zip\n(235,795 URLs)"] --> Clean["Schema Check, Deduplication & Label Normalization\n(is_phishing = 1 - uci_label)"]
    Clean --> Split["Domain-Aware Stratified Split\n(0% Registrable Domain Overlap)"]
    Split --> Feat["Shared Lexical Feature Extractor\n(28 URL-Only Features)"]
    Feat --> Train["Train 4 Candidates\n(LogReg, Decision Tree, Random Forest, Gradient Boosting)"]
    Train --> Select["Select Production Model\n(Recall + F1 + AUC + Latency + Size)"]
    Select --> Test["Evaluate Held-Out Test Set &\nExport Registry + Metrics JSON"]
    Test --> Gate["CI Quality Gate\n(ml/validate_model.py)"]
```

### Git Branching Strategy

```mermaid
flowchart LR
    Feat["feature/*"] -->|Pull Request + CI + Approval| Dev["dev (Integration)"]
    Dev -->|Pull Request + CI + Approval| Main["main (Production)"]
    Main -->|deploy.yml| Render["Live Render Docker Service"]
```

### CI/CD Pipeline

```mermaid
flowchart LR
    PR["Pull Request"] --> Q["1. Code Quality\n(Ruff, ESLint, tsc)"]
    PR --> T["2. Pytest Suites\n(Unit, Integration, Security)"]
    PR --> F["3. Frontend\n(Vitest + Vite Build)"]
    PR --> M["4. ML Gates\n(Schema, Parity, Metrics)"]
    PR --> S["5. Security Scan\n(Gitleaks, Bandit, Audits, Trivy)"]
    Q & T & F & M & S --> D["6. Docker Build & Smoke Test"]
    D -->|Merge to main| CD["deploy.yml -> Render Hook -> Live Health & Prediction Verification"]
```

## 6. Dataset & Model Evaluation Summary

- **Dataset**: [UCI PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) combined 1:1 with the public [WebFraud URL Dataset](https://github.com/andreeadance12/DatasetWebFraudDetection) (`phiusiil-webfraud-v3`) to include path-diverse legitimate and PhishTank/OpenPhish phishing URLs.
- **Label Mapping**: In UCI PhiUSIIL, native `label=1` denotes legitimate and `label=0` denotes phishing (`is_phishing = 1 - label`). WebFraud uses `verdict=1` (phishing) and `verdict=0` (legitimate).
- **Data Cleaning**: 235,795 raw PhiUSIIL rows (425 duplicates removed -> 235,370 clean rows, 9,000 stratified sample) combined with 9,048 deduplicated WebFraud URLs, split strictly by registrable domain (`domain_overlap_count=0`).
- **Baseline Model Comparison (Validation Set, trained with `www.`-apex canonicalization on `train` only and domain-separated features)**:
  - **Logistic Regression**: Accuracy `80.19%`, Phishing Recall `57.27%`, F1 `67.38%`, ROC-AUC `88.01%`
  - **Decision Tree**: Accuracy `88.73%`, Phishing Recall `82.47%`, F1 `83.94%`, ROC-AUC `93.64%`
  - **Random Forest**: Accuracy `89.70%`, Phishing Recall `84.29%`, F1 `85.39%`, ROC-AUC `95.18%`
  - **Gradient Boosting (Selected)**: Accuracy `92.07%`, Phishing Recall `89.09%`, F1 `88.92%`, ROC-AUC `97.00%`, Latency `~0.41 ms`, Artifact `0.29 MB`
- **Held-Out Test Evaluation (Unseen Domains)**:
  - Accuracy `95.58%`, Precision `97.71%`, Phishing Recall `94.39%`, F1 `96.02%`, ROC-AUC `98.86%`
- **Quality Gate Justification**: `ml/config.yaml` enforces `accuracy >= 0.85`, `phishing_recall >= 0.85`, `f1 >= 0.85`, `roc_auc >= 0.90`, `latency <= 25 ms`, and `artifact_size <= 25 MB` so any future model change or debiased retraining cannot silently regress below acceptable security tolerances.

## 7. Local Installation & Startup

### Prerequisites
- Python 3.11+ (tested on 3.11 and 3.13)
- Node.js 20+ and npm
- Git
- Docker Desktop (optional, for containerized run)

### Backend + ML Setup

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r backend\requirements-dev.txt
copy .env.example .env
```

Start the FastAPI backend (automatically serves `frontend/dist` if built):

```powershell
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload
```

### Frontend Development Server

```powershell
cd frontend
npm ci
npm run dev
```

Visit `http://localhost:5173` (API requests proxy to `http://127.0.0.1:8000`).

### Production Single-Container Docker Run

```powershell
docker compose up --build
```

Then open `http://localhost:8000` (Swagger docs at `http://localhost:8000/docs`).

## 8. Model Training & Validation Commands

```powershell
# 1. Download UCI PhiUSIIL, validate schema, remove duplicates, extract 28 features, split by domain
python -m ml.prepare_data

# 2. Train all 4 candidate models, select production winner, evaluate held-out test set
python -m ml.train

# 3. Run automated ML validation & quality gates
python -m ml.validate_model
```

## 9. Testing & Security Scans

```powershell
# Python linting & unit/integration/ML/security tests
ruff check backend ml tests scripts
pytest -v

# Frontend linting, typecheck, unit tests, and production build
cd frontend
npm run lint
npx tsc -b --noEmit
npm test
npm run build

# Security scans (generate JSON reports consumed by Security Center)
bandit -r backend ml -f json -o artifacts/security/bandit.json
pip-audit -r backend/requirements.txt -f json -o artifacts/security/pip-audit.json
```

## 10. GitHub Setup, Branch Protection & Render Deployment

> **Manual Configuration Notice**: Creating the GitHub repository, enabling branch protection rules, creating the Render Web Service, and setting GitHub Secrets require repository owner access in the GitHub and Render web consoles.

### Step A: Push Branches to GitHub

```powershell
git remote add origin https://github.com/Ayush23072005/SecureScan.git
git push -u origin main
git push -u origin dev
```

### Step B: Configure GitHub Branch Protection (Manual)
In GitHub -> **Settings -> Branches -> Add branch protection rule**:
1. Apply rule to `main` and a second rule to `dev`:
   - Enable **Require a pull request before merging** (`Required approvals: 1`).
   - Enable **Require status checks to pass before merging** and select:
     - `Code Quality`
     - `Backend & Security Unit Tests`
     - `Frontend Validation & Build`
     - `ML Quality Gates & Validation`
     - `Security Scanning`
     - `Docker Container Validation`
   - Enable **Require branches to be up to date before merging**.
   - Disable force pushes and direct pushes.

### Step C: Create Render Docker Web Service (Manual)
1. In Render Dashboard -> **New + -> Web Service**, connect your GitHub repo (`Ayush23072005/SecureScan`).
2. Select **Docker** runtime (or import `render.yaml`).
3. **Important**: Set **Auto-Deploy** to **No** (`autoDeploy: false` in `render.yaml`) so deployments occur *only* via `.github/workflows/deploy.yml` after validation passes.
4. Set **Health Check Path** to `/api/health`.
5. Configure environment variables in Render:
   - `ENVIRONMENT=production`
   - `ADMIN_API_KEY=<strong-random-secret>`
   - `CORS_ORIGINS=https://<your-render-app>.onrender.com`
   - `GITHUB_OWNER=Ayush23072005`
   - `GITHUB_REPO=SecureScan`
   - Optional: `DATABASE_URL=<postgresql-connection-string>` if persistent cloud storage is desired.

### Step D: Configure GitHub Repository Secrets (Manual)
In GitHub -> **Settings -> Secrets and variables -> Actions**:
- `RENDER_DEPLOY_HOOK_URL`: Deploy Hook URL from Render Service Settings.
- `LIVE_APP_URL`: Public HTTPS URL of your Render service (e.g., `https://securescan-ai.onrender.com`).
- `RENDER_API_KEY`: Render API key (used by `deploy.yml` to verify deploy completion).
- `RENDER_SERVICE_ID`: Render Service ID (`srv-...`).

### Rollback Procedure
If a deployment fails or introduces a regression:
1. Revert the merge commit on `main` via Pull Request (`git revert -m 1 <merge-sha>`) and merge, triggering `deploy.yml` for the restored version; **or**
2. In Render Dashboard -> **Deploys**, click **Rollback to this deploy** on the last verified live deployment.

## 11. API Reference

Interactive OpenAPI/Swagger documentation is available at `/docs` and `/redoc`.

- `GET /api/health` — Liveness probe
- `GET /api/ready` — Readiness probe (DB + loaded ML model)
- `GET /api/version` — App version, Git commit, model version, dataset version
- `POST /api/scan` — Analyze a single URL (`{"url": "https://example.com", "persist": true}`)
- `POST /api/scan/batch` — Upload `.csv` with `url` column for batch scoring
- `GET /api/history` — Paginated redacted scan history (`search`, `classification`, `date_from`, `date_to`)
- `GET /api/history/export` — Formula-safe CSV export
- `DELETE /api/history/{id}` — Delete record (requires `X-Admin-Key`)
- `GET /api/analytics` — Aggregated scan trends, distributions, top indicators
- `GET /api/models`, `/api/models/active`, `/api/models/metrics` — Model registry & evaluation reports
- `GET /api/pipelines` — Real GitHub Actions runs & pipeline stages
- `GET /api/security` — Real CI vulnerability & SAST reports
- `GET /api/system/metrics` — Live CPU, memory, uptime, request & latency telemetry
- `GET /api/settings`, `PUT /api/settings` — Public settings read / admin-protected update (`X-Admin-Key`)

## 12. Known Limitations & Troubleshooting

- **Dataset Collection Bias**: In UCI PhiUSIIL, legitimate URLs are predominantly HTTPS root domains (`path_length == 0`). Consequently, long benign URLs containing deep paths or security-related keywords can receive elevated lexical risk scores. Always treat risk scores as ML estimates rather than definitive verdicts.
- **Ephemeral Cloud Storage**: On Render's free tier without an external PostgreSQL database (`DATABASE_URL`), the local SQLite database inside the container resets on restarts or new deployments.
- **Rate Limiting**: Default limit is 60 requests/minute per IP (`RATE_LIMIT_REQUESTS`). Adjust in `.env` if needed for bulk testing.

## 13. College Evaluation Demonstration Guide

### Demo 1: Phishing URL Detection
1. Open the **URL Scanner** tab.
2. Click **Legitimate Home** (`https://www.example.com`) and verify low risk score and `Likely legitimate` badge.
3. Click **Brand Lookalike** (`https://login-verify-paypal.example.invalid/auth/update`) and compare the high risk score, `Likely phishing` badge, detected indicators (`BRAND_IMPERSONATION_SIGNAL`, `SUSPICIOUS_KEYWORDS`), and extracted features.

### Demo 2: Git Branching Workflow
```powershell
git checkout dev
git checkout -b feature/demo-improvement
# Make a small change, commit, push, and open a PR into dev
```

### Demo 3: CI Validation Failure & Recovery
1. Temporarily introduce a failing assertion in `tests/unit/test_feature_extraction.py` on a feature branch and push a PR to `dev`.
2. Show GitHub Actions failing in `Backend & Security Unit Tests`, blocking merge via branch protection.
3. Revert the failing assertion, push again, and confirm all CI checks turn green.

### Demo 4: ML Quality Gate Rejection
```powershell
python scripts/create_underperforming_candidate.py
python -m ml.validate_model --model-path artifacts/models/demo_underperforming_candidate.joblib --skip-hash-check
# Observe non-zero exit code with [FAIL] gate_accuracy, gate_phishing_recall, gate_f1_score, gate_roc_auc
del artifacts\models\demo_underperforming_candidate.joblib
python -m ml.validate_model
```

### Demo 5: Security Controls & Scanning
1. Open **Security Center** to inspect real `Bandit`, `pip-audit`, `npm audit`, `Gitleaks`, and `Trivy` findings.
2. Submit `javascript:alert(1)` in URL Scanner -> rejected with HTTP 422 validation error.
3. Exceed `RATE_LIMIT_REQUESTS` -> returns HTTP 429 with `Retry-After`.
4. Confirm `tests/security/test_security_controls.py::test_scan_never_makes_outgoing_network_requests` proves zero outbound sockets/DNS calls.

### Demo 6: Continuous Deployment
1. Merge approved `feature/*` PR into `dev`.
2. Open and approve release PR from `dev` -> `main`.
3. Show `.github/workflows/deploy.yml` running validation, triggering Render, verifying `/api/version` commit SHA, and passing the live prediction smoke test.
