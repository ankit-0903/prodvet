# System Architecture

## 1. Design Goals

1. **Clear separation of concerns:**
   - `apps/web`: Next.js dashboard for connecting GitHub repos, viewing scan progress, triaging findings, and exporting remediation reports.
   - `apps/api`: Express (TypeScript) control plane handling authentication, GitHub OAuth/webhooks, tenant isolation, rate limiting, and job orchestration.
   - `services/scanner`: FastAPI (Python) worker service responsible for cloning/fetching repo snapshots safely, running deterministic static rules first, and optionally enriching findings with LLM remediation guidance.
2. **Deterministic before AI:**
   - Secret detection, dependency vulnerability checks, missing middleware detection, and CORS/cookie/header audits run deterministically without LLMs.
   - LLM analysis is strictly layered on top to explain business risk, detect multi-file auth bypass patterns, and propose concrete patchesâ€”reducing cost and hallucination.
3. **Auditability & Multi-Tenancy:**
   - Every scan, finding status change, and report export is logged in PostgreSQL (`audit_logs`).
   - API keys and GitHub tokens are never returned to the client and are encrypted/redacted in logs.

---

## 2. Core Scan Lifecycle

1. User submits a GitHub repository URL (or selects a repo via GitHub OAuth) in `apps/web`.
2. `apps/api` validates input with Zod, enforces per-user rate limits via Redis, creates an `audit_runs` row (`status = queued`), and pushes a job payload onto a Redis queue.
3. `services/scanner` picks up the job, fetches the target repository archive/tree (size- and timeout-bounded), and executes the rule pipeline:
   - **Rule Pack A â€” Secrets & Config:** `.env` committed, hardcoded API keys/JWT secrets, `NEXT_PUBLIC_*` exposing private tokens.
   - **Rule Pack B â€” Auth & Access Control:** Unprotected API routes, missing session/role checks, weak JWT config, permissive CORS (`*` with credentials).
   - **Rule Pack C â€” Database & Injection:** Raw SQL string interpolation, missing input validation, unsafe ORM rules.
   - **Rule Pack D â€” Dependencies & Hygiene:** Outdated/vulnerable packages, missing lockfile, missing rate-limiting.
4. Findings are scored (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) with file paths, line numbers, evidence snippets (redacted for secrets), and remediation guidance, then persisted to PostgreSQL.
5. `apps/web` displays the live scan status, risk score, **Fix-or-Rebuild verdict**, and downloadable Markdown/PDF report.

---

## 3. Repository Layout

```text
prodvet/
â”œâ”€â”€ apps/
â”‚   â”œâ”€â”€ web/                 # Next.js 15 App Router frontend (TypeScript)
â”‚   â””â”€â”€ api/                 # Express API gateway & orchestrator (TypeScript)
â”œâ”€â”€ services/
â”‚   â””â”€â”€ scanner/             # FastAPI static + AI security scanner (Python)
â”œâ”€â”€ db/
â”‚   â””â”€â”€ migrations/          # Versioned SQL migrations for PostgreSQL
â”œâ”€â”€ docs/
â”‚   â”œâ”€â”€ architecture.md      # System design & data flow
â”‚   â””â”€â”€ roadmap.md           # Milestone & issue backlog
â”œâ”€â”€ .github/
â”‚   â”œâ”€â”€ workflows/           # CI checks (lint, typecheck, tests)
â”‚   â”œâ”€â”€ ISSUE_TEMPLATE/
â”‚   â””â”€â”€ PULL_REQUEST_TEMPLATE.md
â”œâ”€â”€ docker-compose.yml
â”œâ”€â”€ .env.example
â”œâ”€â”€ CONTRIBUTING.md
â””â”€â”€ LICENSE
```
