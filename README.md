# ProdVet

**Security, Architecture & Production-Readiness Auditor for AI-Built ("Vibe-Coded") Web Applications.**

Modern AI coding tools (Lovable, Bolt, Replit, Cursor, v0) let teams ship MVPs in hoursâ€”but routinely leave behind exposed secrets, missing authentication/RBAC checks, permissive database rules, N+1 queries, and fragile error handling. **ProdVet** connects to a GitHub repository, runs static + heuristic + LLM-assisted audits via isolated Python workers, and generates a prioritized **Fix-or-Rebuild Report** with actionable remediation patches.

---

## Architecture Overview

```text
Next.js (TypeScript)  --->  Express API Gateway (TS)  --->  PostgreSQL (Audit & Findings DB)
        |                            |
        |                            v
        |                      Redis (Job Queue & Cache)
        |                            |
        v                            v
  GitHub OAuth / PRs        FastAPI Scanner Workers (Python)
                             - Secret & env leak scanner
                             - Auth / RBAC & route guard analyzer
                             - Dependency CVE & lockfile check
                             - LLM-assisted architecture & risk scoring
```

See [docs/architecture.md](docs/architecture.md) for the detailed system design and [docs/roadmap.md](docs/roadmap.md) for the milestone backlog.

---

## Tech Stack

| Layer               | Technology                                                          |
| ------------------- | ------------------------------------------------------------------- |
| **Frontend**        | Next.js 15 (App Router), TypeScript, Tailwind CSS                   |
| **API Gateway**     | Node.js, Express, TypeScript, Zod, PostgreSQL (`pg`), Redis         |
| **Scanner Workers** | Python 3.13, FastAPI, Pydantic v2, AST/Regex & Dependency Analyzers |
| **Infrastructure**  | Docker Compose, PostgreSQL 16, Redis 7, GitHub Actions CI           |

---

## Quick Start (Local Development)

1. **Clone & configure environment**

   ```bash
   cp .env.example .env
   ```

2. **Start PostgreSQL and Redis**

   ```bash
   docker compose up -d postgres redis
   ```

3. **Run the API Gateway (`apps/api`)**

   ```bash
   cd apps/api
   npm install
   npm run dev
   ```

4. **Run the Python Scanner Worker (`services/scanner`)**

   ```bash
   cd services/scanner
   python -m venv .venv
   # Windows: .venv\Scripts\activate | Linux/macOS: source .venv/bin/activate
   pip install -e ".[dev]"
   uvicorn app.main:app --reload --port 8001
   ```

5. **Run the Frontend (`apps/web`)**
   ```bash
   cd apps/web
   npm install
   npm run dev
   ```

---

## Engineering Standards

- Every feature is developed on a branch (`feat/...`, `fix/...`) and merged via Pull Request.
- Conventional Commits (`feat(api): ...`, `fix(scanner): ...`, `test: ...`, `docs: ...`).
- Automated CI runs linting, type-checking, and unit tests on every push and PR.

---

## License

MIT â€” see [LICENSE](LICENSE).
