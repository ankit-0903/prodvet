# 6-Week Milestone & Commit Roadmap (3â€“4 hrs/day)

This roadmap breaks **ProdVet** into concrete milestones and GitHub Issues so every day of work produces small, inspectable, legitimate commits through feature branches and Pull Requests.

- **Target pace:** ~4â€“6 clean commits/day across code, tests, migrations, and docs (~140â€“170 commits over 6 weeks).
- **Combined strategy:** Run this alongside ongoing PRs in `modelence/modelence` (and Flagship 2 after Week 6) to cross **500+ trailing-12-month contributions** cleanly.

---

## Milestone 1 (Week 1): Foundation, Database & Auth

- [ ] **#1** Apply initial PostgreSQL schema (`users`, `repositories`, `audit_runs`, `findings`, `audit_logs`) and migration runner in `apps/api`
- [ ] **#2** Implement GitHub OAuth + JWT session cookies (`httpOnly`, `sameSite=lax`) + `/auth/me`
- [ ] **#3** Add Redis-backed sliding-window rate limiting on auth and scan creation endpoints
- [ ] **#4** Wire `apps/web` layout, navigation, and sign-in flow

## Milestone 2 (Week 2): Deterministic Python Scanner Engine

- [ ] **#5** Implement safe repo fetcher in `services/scanner` (GitHub tarball/zip download with file-size & path-traversal guards)
- [ ] **#6** Build **Secret & Env Leak Detector** (regex + Shannon entropy + `NEXT_PUBLIC_` token checks + secret redaction)
- [ ] **#7** Build **Config & Dependency Auditor** (`package.json`, `requirements.txt`, lockfile presence, CORS `*`, debug flags)
- [ ] **#8** Add comprehensive `pytest` suite with fixture repos (vulnerable vs. clean samples)

## Milestone 3 (Week 3): Auth/RBAC & Code-Pattern Analyzers

- [ ] **#9** Build **JS/TS Route & Middleware Analyzer** (detect Express/Next.js API routes lacking auth/validation middleware)
- [ ] **#10** Build **Python AST Analyzer** (detect `eval`/`exec`, `shell=True`, raw SQL f-strings, hardcoded `SECRET_KEY`)
- [ ] **#11** Connect `apps/api` $\leftrightarrow$ Redis job queue $\leftrightarrow$ `services/scanner` async worker lifecycle
- [ ] **#12** Add integration tests covering end-to-end scan submission and finding persistence

## Milestone 4 (Week 4): AI Remediation & Risk Scoring

- [ ] **#13** Implement deterministic **Fix-or-Rebuild Scoring Engine** (weighted CVSS-style severity + maintainability index)
- [ ] **#14** Add optional LLM remediation layer in `services/scanner` (explains multi-file flaws & drafts diff patches; strict PII/secret redaction before prompt call)
- [ ] **#15** Build Audit Findings Dashboard in `apps/web` (severity filters, file/line evidence viewer, status triage)

## Milestone 5 (Week 5): Reports, GitHub PR Integration & History

- [ ] **#16** Add Markdown & PDF Security Audit Report export
- [ ] **#17** Add **Before vs. After** re-scan comparison view (diff resolved vs. new findings across commits)
- [ ] **#18** Add GitHub Webhook / PR comment bot that posts summary findings on pull requests

## Milestone 6 (Week 6): Hardening, Tests, Deployment & Demo

- [ ] **#19** Add Playwright/API E2E smoke tests and security headers (`helmet`, strict CSP)
- [ ] **#20** Deploy live demo (Vercel for `apps/web`, Render/Railway/AWS EC2 for `api`, `scanner`, Postgres, Redis) + add screenshots and live URL to `README.md`
