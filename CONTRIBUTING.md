# Contributing to SecureScan AI

Thank you for contributing to **SecureScan AI**. This repository follows a structured Gitflow-inspired branching strategy and strict DevSecOps/MLOps validation rules.

## Branching Strategy

```text
feature/*  ──(Pull Request + CI + Approval)──▶  dev  ──(Pull Request + CI + Approval)──▶  main  ──(Auto Deploy)──▶  Render
```

### Protected Branches

1. **`main`**:
   - Production-ready code representing the live deployed application.
   - Direct commits are prohibited via GitHub branch protection.
   - Only accepts approved Pull Requests from `dev`.
   - Merging into `main` triggers the automated Continuous Deployment workflow to Render.

2. **`dev`**:
   - Integration branch for completed features.
   - Direct commits are prohibited via GitHub branch protection.
   - Receives Pull Requests from `feature/*` or `fix/*` branches.
   - All automated CI validation checks (code quality, tests, ML gates, security scans, Docker build) must pass before merging.

3. **`feature/*` (and `fix/*`)**:
   - Created from `dev` for every new feature or bug fix.
   - Examples:
     - `feature/url-feature-extraction`
     - `feature/model-training`
     - `feature/prediction-api`
     - `feature/frontend-dashboard`
     - `feature/security-scanning`
     - `feature/ci-pipeline`
     - `feature/cloud-deployment`
     - `feature/batch-scanner`

## Commit Message Conventions

Use Conventional Commits:

- `feat: ...` — New feature
- `fix: ...` — Bug fix
- `ml: ...` — ML pipeline, feature extraction, or model updates
- `sec: ...` — Security controls, headers, scanning, or dependency updates
- `ci: ...` — GitHub Actions workflows or Docker configuration
- `docs: ...` — Documentation updates
- `test: ...` — Unit, integration, or ML validation tests
- `refactor: ...` — Code refactoring without behavior change

## Local Validation Before Opening a PR

1. Python lint & tests:
   ```bash
   ruff check backend ml tests
   pytest
   ```
2. Frontend lint, typecheck & build:
   ```bash
   cd frontend
   npm run lint
   npx tsc --noEmit
   npm run build
   ```
3. ML model validation (when changing `ml/` or `artifacts/`):
   ```bash
   python -m ml.validate_model
   ```

## GitHub Settings Requiring Manual Configuration

The repository owner must manually configure the following in GitHub Repository Settings -> Branches:
- Enable branch protection rules on `main` and `dev`:
  - Require a pull request before merging (at least 1 approval).
  - Require status checks to pass before merging (`Code Quality`, `Backend & ML Tests`, `Frontend Validation`, `ML Quality Gate`, `Security Scan`, `Docker Validation`).
  - Require branches to be up to date before merging.
  - Do not allow bypassing the above settings (recommended).
