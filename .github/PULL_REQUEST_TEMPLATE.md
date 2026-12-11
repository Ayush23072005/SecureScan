## Summary

Describe the purpose of this pull request and the problem it solves.

## Type of Change

- [ ] Feature (`feature/*` -> `dev`)
- [ ] Bug fix (`fix/*` -> `dev`)
- [ ] Release (`dev` -> `main`)
- [ ] Documentation / Chore

## Related Requirements / Modules

- [ ] Backend API
- [ ] Frontend UI
- [ ] ML Pipeline / Feature Extraction
- [ ] Security / DevSecOps
- [ ] CI/CD / Docker / Deployment

## Verification Checklist

- [ ] Code passes `ruff check` and `eslint` / `tsc --noEmit` locally
- [ ] Backend and ML `pytest` suites pass
- [ ] No hardcoded secrets, tokens, or credentials introduced
- [ ] URL handling strictly avoids network requests to user-submitted URLs
- [ ] Training and inference share the exact same feature extraction module
- [ ] Documentation updated where applicable
