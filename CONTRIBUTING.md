# Contributing to ProdVet

Thank you for contributing! To keep the codebase clean and reviewable:

1. **Branching:** Create a focused branch from `main` (`feat/<short-name>`, `fix/<short-name>`, `docs/<short-name>`).
2. **Commits:** Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat(api): ...`, `fix(scanner): ...`, `test(web): ...`). Keep each commit scoped to one logical change.
3. **Tests:** Add or update unit/integration tests for every new rule, endpoint, or bug fix.
4. **Verification before opening a PR:**
   - `apps/api`: `npm run lint && npm run typecheck && npm test`
   - `apps/web`: `npm run lint && npm run typecheck`
   - `services/scanner`: `ruff check . && pytest`
