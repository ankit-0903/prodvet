import request, { type Response } from "supertest";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { loadEnv } from "../src/config/env.js";
import type { QueryExecutor } from "../src/db/pool.js";
import type { AuditJobPayload, AuditJobQueue } from "../src/services/auditQueue.js";
import { SESSION_COOKIE_NAME, signSessionToken } from "../src/utils/jwt.js";

function createTestEnv() {
  return loadEnv({
    NODE_ENV: "test",
    JWT_SECRET: "test-jwt-secret-minimum-16-chars",
    TOKEN_ENCRYPTION_KEY: "test-encryption-key-minimum-16-chars",
  });
}

function extractCookiePair(res: Response, name: string): string {
  const header = res.headers["set-cookie"];
  const list = Array.isArray(header) ? header : header ? [String(header)] : [];
  const match = list.find((entry) => entry.startsWith(`${name}=`));
  if (!match) {
    throw new Error(`Missing Set-Cookie for ${name}`);
  }
  return match.split(";")[0];
}

function createMemoryQueue(options?: { failEnqueue?: boolean }): AuditJobQueue & {
  jobs: AuditJobPayload[];
} {
  const jobs: AuditJobPayload[] = [];
  return {
    jobs,
    enqueue: async (job) => {
      if (options?.failEnqueue) {
        throw new Error("Redis ECONNREFUSED");
      }
      jobs.push(job);
    },
    dequeue: async () => jobs.shift() ?? null,
    length: async () => jobs.length,
  };
}

function createInMemoryAuditDb() {
  const now = new Date();
  const repositories = [
    {
      id: "repo-user-a",
      user_id: "user-a",
      github_repo_url: "https://github.com/ankit-0903/prodvet",
      owner: "ankit-0903",
      name: "prodvet",
      default_branch: "main",
      created_at: now,
    },
    {
      id: "repo-user-b",
      user_id: "user-b",
      github_repo_url: "https://github.com/other/secret-app",
      owner: "other",
      name: "secret-app",
      default_branch: "main",
      created_at: now,
    },
  ];

  const auditRuns: Array<{
    id: string;
    repository_id: string;
    triggered_by: string | null;
    commit_sha: string | null;
    status: "queued" | "running" | "completed" | "failed";
    risk_score: number | null;
    verdict: "production_ready" | "fix_required" | "rebuild_recommended" | null;
    summary: string | null;
    started_at: Date | null;
    completed_at: Date | null;
    created_at: Date;
  }> = [
    {
      id: "audit-a-1",
      repository_id: "repo-user-a",
      triggered_by: "user-a",
      commit_sha: "abc1234",
      status: "completed",
      risk_score: 65,
      verdict: "fix_required",
      summary: "2 issues found",
      started_at: now,
      completed_at: now,
      created_at: now,
    },
    {
      id: "audit-b-1",
      repository_id: "repo-user-b",
      triggered_by: "user-b",
      commit_sha: "def5678",
      status: "completed",
      risk_score: 10,
      verdict: "production_ready",
      summary: "Clean",
      started_at: now,
      completed_at: now,
      created_at: now,
    },
  ];

  const findings: Array<{
    id: string;
    audit_run_id: string;
    rule_id: string;
    category: string;
    severity: "critical" | "high" | "medium" | "low";
    title: string;
    description: string;
    file_path: string;
    line_number: number | null;
    evidence_redacted: string | null;
    remediation: string;
    status: "open" | "acknowledged" | "fixed" | "false_positive";
    created_at: Date;
  }> = [
    {
      id: "finding-a-1",
      audit_run_id: "audit-a-1",
      rule_id: "PY_SQLI",
      category: "database",
      severity: "critical",
      title: "Dynamic SQL query",
      description: "SQL built from f-string",
      file_path: "app/db.py",
      line_number: 22,
      evidence_redacted: 'cursor.execute(f"SELECT ...")',
      remediation: "Use parameterized queries",
      status: "open",
      created_at: now,
    },
    {
      id: "finding-a-2",
      audit_run_id: "audit-a-1",
      rule_id: "CFG_DEBUG",
      category: "config",
      severity: "medium",
      title: "DEBUG=True enabled",
      description: "Debug enabled",
      file_path: "app/settings.py",
      line_number: 4,
      evidence_redacted: "DEBUG = True",
      remediation: "Disable debug mode in prod",
      status: "open",
      created_at: now,
    },
    {
      id: "finding-b-1",
      audit_run_id: "audit-b-1",
      rule_id: "DEP_LOCK",
      category: "dependencies",
      severity: "low",
      title: "Missing lockfile",
      description: "No lockfile",
      file_path: "package.json",
      line_number: null,
      evidence_redacted: null,
      remediation: "Commit lockfile",
      status: "open",
      created_at: now,
    },
  ];

  const auditLogs: string[] = [];

  const db: QueryExecutor = {
    query: async (text, params = []) => {
      if (
        text.includes("FROM repositories") &&
        text.includes("WHERE id = $1 AND user_id = $2")
      ) {
        const repo = repositories.find(
          (r) => r.id === String(params[0]) && r.user_id === String(params[1]),
        );
        return { rows: repo ? [repo] : [], rowCount: repo ? 1 : 0 } as never;
      }

      if (text.includes("INSERT INTO audit_runs")) {
        const created = {
          id: `audit-${auditRuns.length + 1}`,
          repository_id: String(params[0]),
          triggered_by: params[1] ? String(params[1]) : null,
          commit_sha: null,
          status: "queued" as const,
          risk_score: null,
          verdict: null,
          summary: null,
          started_at: null,
          completed_at: null,
          created_at: new Date(),
        };
        auditRuns.unshift(created);
        return { rows: [created], rowCount: 1 } as never;
      }

      if (text.includes("SET status = 'failed'")) {
        const run = auditRuns.find((a) => a.id === String(params[0]));
        if (run) {
          run.status = "failed";
          run.summary = String(params[1]);
          run.completed_at = new Date();
        }
        return { rows: run ? [run] : [], rowCount: run ? 1 : 0 } as never;
      }

      if (
        text.includes("FROM audit_runs ar") &&
        text.includes("WHERE ar.repository_id = $1 AND r.user_id = $2")
      ) {
        const repoId = String(params[0]);
        const userId = String(params[1]);
        const owned = repositories.some((r) => r.id === repoId && r.user_id === userId);
        const rows = owned ? auditRuns.filter((a) => a.repository_id === repoId) : [];
        return { rows, rowCount: rows.length } as never;
      }

      if (
        text.includes("FROM audit_runs ar") &&
        text.includes("WHERE ar.id = $1 AND r.user_id = $2")
      ) {
        const run = auditRuns.find((a) => a.id === String(params[0]));
        const repo = run
          ? repositories.find(
              (r) => r.id === run.repository_id && r.user_id === String(params[1]),
            )
          : undefined;
        if (!run || !repo) {
          return { rows: [], rowCount: 0 } as never;
        }
        return {
          rows: [
            {
              ...run,
              repository_owner: repo.owner,
              repository_name: repo.name,
              repository_url: repo.github_repo_url,
              repository_default_branch: repo.default_branch,
            },
          ],
          rowCount: 1,
        } as never;
      }

      if (
        text.includes("FROM findings f") &&
        text.includes("WHERE f.audit_run_id = $1 AND r.user_id = $2")
      ) {
        const run = auditRuns.find((a) => a.id === String(params[0]));
        const repo = run
          ? repositories.find(
              (r) => r.id === run.repository_id && r.user_id === String(params[1]),
            )
          : undefined;
        if (!run || !repo) {
          return { rows: [], rowCount: 0 } as never;
        }
        const rows = findings.filter((f) => f.audit_run_id === run.id);
        return { rows, rowCount: rows.length } as never;
      }

      if (text.includes("UPDATE findings f") && text.includes("SET status = $3")) {
        const finding = findings.find((f) => f.id === String(params[0]));
        const run = finding
          ? auditRuns.find((a) => a.id === finding.audit_run_id)
          : undefined;
        const repo = run
          ? repositories.find(
              (r) => r.id === run.repository_id && r.user_id === String(params[1]),
            )
          : undefined;
        if (!finding || !repo) {
          return { rows: [], rowCount: 0 } as never;
        }
        finding.status = params[2] as typeof finding.status;
        return { rows: [finding], rowCount: 1 } as never;
      }

      if (text.includes("INSERT INTO audit_logs")) {
        auditLogs.push(String(params[1]));
        return { rows: [{ id: "log-1" }], rowCount: 1 } as never;
      }

      return { rows: [], rowCount: 0 } as never;
    },
  };

  return { db, repositories, auditRuns, findings, auditLogs };
}

async function getCsrfContext(app: ReturnType<typeof createApp>, sessionCookie?: string) {
  const req = request(app).get("/api/auth/csrf");
  if (sessionCookie) {
    req.set("Cookie", sessionCookie);
  }
  const csrfRes = await req;
  const csrfCookie = extractCookiePair(csrfRes, "prodvet_csrf");
  const csrfToken = (csrfRes.body as { csrfToken: string }).csrfToken;
  return { csrfCookie, csrfToken };
}

describe("Audits API routes", () => {
  it("requires authentication on all audit endpoints without breaking /api 404s", async () => {
    const env = createTestEnv();
    const { db } = createInMemoryAuditDb();
    const app = createApp(env, { db, auditQueue: createMemoryQueue() });

    expect((await request(app).post("/api/repositories/repo-user-a/scans")).status).toBe(
      401,
    );
    expect((await request(app).get("/api/repositories/repo-user-a/audits")).status).toBe(
      401,
    );
    expect((await request(app).get("/api/audits/audit-a-1")).status).toBe(401);
    expect(
      (await request(app).patch("/api/findings/finding-a-1").send({ status: "fixed" }))
        .status,
    ).toBe(401);
    expect((await request(app).get("/api/does-not-exist")).status).toBe(404);
  });

  it("enforces CSRF on POST /scans and PATCH /findings", async () => {
    const env = createTestEnv();
    const { db } = createInMemoryAuditDb();
    const app = createApp(env, { db, auditQueue: createMemoryQueue() });
    const jwt = signSessionToken(
      { id: "user-a", githubId: 101, username: "ankit-0903" },
      env.JWT_SECRET,
    );
    const sessionCookie = `${SESSION_COOKIE_NAME}=${jwt}`;

    const postNoCsrf = await request(app)
      .post("/api/repositories/repo-user-a/scans")
      .set("Cookie", sessionCookie)
      .send({});
    expect(postNoCsrf.status).toBe(403);

    const patchNoCsrf = await request(app)
      .patch("/api/findings/finding-a-1")
      .set("Cookie", sessionCookie)
      .send({ status: "acknowledged" });
    expect(patchNoCsrf.status).toBe(403);
  });

  it("triggers scans, lists repo audits, retrieves details/breakdown, and updates findings", async () => {
    const env = createTestEnv();
    const { db, auditLogs } = createInMemoryAuditDb();
    const queue = createMemoryQueue();
    const app = createApp(env, { db, auditQueue: queue });

    const jwt = signSessionToken(
      { id: "user-a", githubId: 101, username: "ankit-0903" },
      env.JWT_SECRET,
    );
    const sessionCookie = `${SESSION_COOKIE_NAME}=${jwt}`;
    const { csrfCookie, csrfToken } = await getCsrfContext(app, sessionCookie);

    const triggerRes = await request(app)
      .post("/api/repositories/repo-user-a/scans")
      .set("Cookie", [sessionCookie, csrfCookie])
      .set("x-csrf-token", csrfToken)
      .send({ ref: "release/v1" });

    expect(triggerRes.status).toBe(202);
    expect(triggerRes.body.auditRun).toMatchObject({
      repositoryId: "repo-user-a",
      status: "queued",
    });
    expect(queue.jobs).toEqual([
      {
        auditRunId: triggerRes.body.auditRun.id,
        repositoryId: "repo-user-a",
        userId: "user-a",
        ref: "release/v1",
      },
    ]);

    const queuedDetailRes = await request(app)
      .get(`/api/scans/${triggerRes.body.auditRun.id}`)
      .set("Cookie", sessionCookie);
    expect(queuedDetailRes.status).toBe(200);
    expect(queuedDetailRes.body.categoryBreakdown).toBeNull();
    expect(queuedDetailRes.body.scoreProjection).toBeNull();

    const listRes = await request(app)
      .get("/api/repositories/repo-user-a/audits")
      .set("Cookie", sessionCookie);
    expect(listRes.status).toBe(200);
    expect(listRes.body.audits).toHaveLength(2);

    const detailRes = await request(app)
      .get("/api/audits/audit-a-1")
      .set("Cookie", sessionCookie);
    expect(detailRes.status).toBe(200);
    expect(detailRes.body.auditRun).toMatchObject({
      id: "audit-a-1",
      repositoryOwner: "ankit-0903",
      repositoryName: "prodvet",
    });
    expect(detailRes.body.findings).toHaveLength(2);
    expect(detailRes.body.breakdown).toEqual({
      critical: 1,
      high: 0,
      medium: 1,
      low: 0,
      total: 2,
    });

    const patchRes = await request(app)
      .patch("/api/findings/finding-a-1")
      .set("Cookie", [sessionCookie, csrfCookie])
      .set("x-csrf-token", csrfToken)
      .send({ status: "fixed" });
    expect(patchRes.status).toBe(200);
    expect(patchRes.body.finding.status).toBe("fixed");
    expect(auditLogs).toEqual(["scan.requested", "finding.status_updated"]);
  });

  it("blocks cross-tenant access and marks audit failed when queue push fails", async () => {
    const env = createTestEnv();
    const { db, auditRuns } = createInMemoryAuditDb();
    const failingQueue = createMemoryQueue({ failEnqueue: true });
    const app = createApp(env, { db, auditQueue: failingQueue });

    const jwt = signSessionToken(
      { id: "user-a", githubId: 101, username: "ankit-0903" },
      env.JWT_SECRET,
    );
    const sessionCookie = `${SESSION_COOKIE_NAME}=${jwt}`;
    const { csrfCookie, csrfToken } = await getCsrfContext(app, sessionCookie);

    const badRefRes = await request(app)
      .post("/api/repositories/repo-user-a/scans")
      .set("Cookie", [sessionCookie, csrfCookie])
      .set("x-csrf-token", csrfToken)
      .send({ ref: "../etc/passwd" });
    expect(badRefRes.status).toBe(400);

    const badStatusRes = await request(app)
      .patch("/api/findings/finding-a-1")
      .set("Cookie", [sessionCookie, csrfCookie])
      .set("x-csrf-token", csrfToken)
      .send({ status: "ignored" });
    expect(badStatusRes.status).toBe(400);

    expect(
      (
        await request(app)
          .post("/api/repositories/repo-user-b/scans")
          .set("Cookie", [sessionCookie, csrfCookie])
          .set("x-csrf-token", csrfToken)
          .send({})
      ).status,
    ).toBe(404);
    expect(
      (
        await request(app)
          .get("/api/repositories/repo-user-b/audits")
          .set("Cookie", sessionCookie)
      ).status,
    ).toBe(404);
    expect(
      (await request(app).get("/api/audits/audit-b-1").set("Cookie", sessionCookie))
        .status,
    ).toBe(404);
    expect(
      (
        await request(app)
          .patch("/api/findings/finding-b-1")
          .set("Cookie", [sessionCookie, csrfCookie])
          .set("x-csrf-token", csrfToken)
          .send({ status: "fixed" })
      ).status,
    ).toBe(404);

    const queueFailRes = await request(app)
      .post("/api/repositories/repo-user-a/scans")
      .set("Cookie", [sessionCookie, csrfCookie])
      .set("x-csrf-token", csrfToken)
      .send({});
    expect(queueFailRes.status).toBe(503);
    expect(auditRuns[0]?.status).toBe("failed");
    expect(auditRuns[0]?.summary).toBe("Redis ECONNREFUSED");

    const failedDetailRes = await request(app)
      .get(`/api/scans/${auditRuns[0]?.id}`)
      .set("Cookie", sessionCookie);
    expect(failedDetailRes.status).toBe(200);
    expect(failedDetailRes.body.categoryBreakdown).toBeNull();
    expect(failedDetailRes.body.scoreProjection).toBeNull();
  });

  it("exports Markdown and PDF reports with auth, tenant isolation, status guard, and audit logs", async () => {
    const env = createTestEnv();
    const { db, auditRuns, auditLogs } = createInMemoryAuditDb();
    const queue = createMemoryQueue();
    const app = createApp(env, { db, auditQueue: queue });

    expect((await request(app).get("/api/scans/audit-a-1/report")).status).toBe(401);

    const jwt = signSessionToken(
      { id: "user-a", githubId: 101, username: "ankit-0903" },
      env.JWT_SECRET,
    );
    const sessionCookie = `${SESSION_COOKIE_NAME}=${jwt}`;

    expect(
      (await request(app).get("/api/scans/audit-b-1/report").set("Cookie", sessionCookie))
        .status,
    ).toBe(404);

    expect(
      (
        await request(app)
          .get("/api/scans/audit-a-1/report?format=docx")
          .set("Cookie", sessionCookie)
      ).status,
    ).toBe(400);

    auditRuns.unshift({
      id: "audit-queued-1",
      repository_id: "repo-user-a",
      triggered_by: "user-a",
      commit_sha: null,
      status: "queued",
      risk_score: null,
      verdict: null,
      summary: null,
      started_at: null,
      completed_at: null,
      created_at: new Date(),
    });
    expect(
      (
        await request(app)
          .get("/api/scans/audit-queued-1/report?format=pdf")
          .set("Cookie", sessionCookie)
      ).status,
    ).toBe(409);

    const mdRes = await request(app)
      .get("/api/scans/audit-a-1/report?format=markdown")
      .set("Cookie", sessionCookie)
      .set("Origin", "http://localhost:3000");
    expect(mdRes.status).toBe(200);
    expect(mdRes.headers["content-type"]).toContain("text/markdown");
    expect(mdRes.headers["content-disposition"]).toMatch(
      /attachment; filename="prodvet-ankit-0903-prodvet-audit-a\.md"/,
    );
    expect(mdRes.headers["access-control-expose-headers"]?.toLowerCase()).toContain(
      "content-disposition",
    );
    expect(mdRes.headers["access-control-expose-headers"]?.toLowerCase()).toContain(
      "content-disposition",
    );
    expect(mdRes.headers["cache-control"]).toBe("no-store");
    expect(mdRes.text).toContain("# ProdVet Security Audit Report");
    expect(mdRes.text).toContain("Dynamic SQL query");

    const pdfRes = await request(app)
      .get("/api/audits/audit-a-1/report?format=pdf")
      .set("Cookie", sessionCookie)
      .set("Origin", "http://localhost:3000")
      .buffer(true)
      .parse((res, callback) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(Buffer.from(chunk)));
        res.on("end", () => callback(null, Buffer.concat(chunks)));
      });

    expect(pdfRes.status).toBe(200);
    expect(pdfRes.headers["content-type"]).toContain("application/pdf");
    expect(pdfRes.headers["content-disposition"]).toMatch(
      /attachment; filename="prodvet-ankit-0903-prodvet-audit-a\.pdf"/,
    );
    expect(pdfRes.headers["access-control-expose-headers"]?.toLowerCase()).toContain(
      "content-disposition",
    );
    expect(pdfRes.headers["access-control-expose-headers"]?.toLowerCase()).toContain(
      "content-disposition",
    );
    const pdfBuffer = pdfRes.body as Buffer;
    expect(pdfBuffer.subarray(0, 8).toString("ascii")).toBe("%PDF-1.4");
    expect(pdfBuffer.toString("latin1").endsWith("%%EOF\n")).toBe(true);
    expect(auditLogs).toEqual(["report.exported", "report.exported"]);
  });

  it("compares two completed audits for a repo while enforcing auth, same-repo, status, and tenant checks", async () => {
    const env = createTestEnv();
    const { db, repositories, auditRuns, findings, auditLogs } = createInMemoryAuditDb();
    const queue = createMemoryQueue();
    const app = createApp(env, { db, auditQueue: queue });

    expect(
      (
        await request(app).get(
          "/api/repositories/repo-user-a/compare?base=audit-a-1&head=audit-a-2",
        )
      ).status,
    ).toBe(401);

    const jwt = signSessionToken(
      { id: "user-a", githubId: 101, username: "ankit-0903" },
      env.JWT_SECRET,
    );
    const sessionCookie = `${SESSION_COOKIE_NAME}=${jwt}`;

    // Missing query parameters -> 400
    expect(
      (
        await request(app)
          .get("/api/repositories/repo-user-a/compare?base=audit-a-1")
          .set("Cookie", sessionCookie)
      ).status,
    ).toBe(400);

    // Cross-tenant repository and cross-tenant audit IDs -> 404
    expect(
      (
        await request(app)
          .get("/api/repositories/repo-user-b/compare?base=audit-b-1&head=audit-b-1")
          .set("Cookie", sessionCookie)
      ).status,
    ).toBe(404);
    expect(
      (
        await request(app)
          .get("/api/repositories/repo-user-a/compare?base=audit-a-1&head=audit-b-1")
          .set("Cookie", sessionCookie)
      ).status,
    ).toBe(404);

    // Second repository owned by user-a to verify same-repo mismatch check -> 400
    repositories.push({
      id: "repo-user-a-2",
      user_id: "user-a",
      github_repo_url: "https://github.com/ankit-0903/other-app",
      owner: "ankit-0903",
      name: "other-app",
      default_branch: "main",
      created_at: new Date(),
    });
    auditRuns.push({
      id: "audit-a2-1",
      repository_id: "repo-user-a-2",
      triggered_by: "user-a",
      commit_sha: "999aaaa",
      status: "completed",
      risk_score: 0,
      verdict: "production_ready",
      summary: "Clean",
      started_at: new Date(),
      completed_at: new Date(),
      created_at: new Date(),
    });

    const mismatchRes = await request(app)
      .get("/api/repositories/repo-user-a/compare?base=audit-a-1&head=audit-a2-1")
      .set("Cookie", sessionCookie);
    expect(mismatchRes.status).toBe(400);
    expect(mismatchRes.body.error).toBe("audit_repository_mismatch");

    // Incomplete audit -> 409
    auditRuns.push({
      id: "audit-a-running",
      repository_id: "repo-user-a",
      triggered_by: "user-a",
      commit_sha: null,
      status: "running",
      risk_score: null,
      verdict: null,
      summary: null,
      started_at: new Date(),
      completed_at: null,
      created_at: new Date(),
    });
    const incompleteRes = await request(app)
      .get("/api/repositories/repo-user-a/compare?base=audit-a-1&head=audit-a-running")
      .set("Cookie", sessionCookie);
    expect(incompleteRes.status).toBe(409);
    expect(incompleteRes.body.error).toBe("audit_not_completed");

    // Completed head scan where PY_SQLI is resolved, CFG_DEBUG stays unchanged, and NEW_AUTH is introduced
    const later = new Date(Date.now() + 60_000);
    auditRuns.push({
      id: "audit-a-2",
      repository_id: "repo-user-a",
      triggered_by: "user-a",
      commit_sha: "xyz7890",
      status: "completed",
      risk_score: 26,
      verdict: "fix_required",
      summary: "1 fixed, 1 new",
      started_at: later,
      completed_at: later,
      created_at: later,
    });
    findings.push(
      {
        id: "finding-a2-unchanged",
        audit_run_id: "audit-a-2",
        rule_id: "CFG_DEBUG",
        category: "config",
        severity: "medium",
        title: "DEBUG=True enabled",
        description: "Debug enabled",
        file_path: "app/settings.py",
        line_number: 6,
        evidence_redacted: "DEBUG = True",
        remediation: "Disable debug mode in prod",
        status: "open",
        created_at: later,
      },
      {
        id: "finding-a2-new",
        audit_run_id: "audit-a-2",
        rule_id: "AUTH_NO_MIDDLEWARE",
        category: "auth",
        severity: "high",
        title: "Missing auth check",
        description: "Route handler has no auth guard",
        file_path: "src/routes.ts",
        line_number: 18,
        evidence_redacted: "router.post('/admin', ...)",
        remediation: "Require session middleware",
        status: "open",
        created_at: later,
      },
    );

    const compareRes = await request(app)
      .get("/api/repositories/repo-user-a/compare?base=audit-a-1&head=audit-a-2")
      .set("Cookie", sessionCookie);

    expect(compareRes.status).toBe(200);
    expect(compareRes.body.summary.riskScoreDelta).toBe(-39);
    expect(compareRes.body.summary.resolvedCount).toBe(1);
    expect(compareRes.body.summary.newCount).toBe(1);
    expect(compareRes.body.summary.unchangedCount).toBe(1);
    expect(compareRes.body.resolved.map((f: { ruleId: string }) => f.ruleId)).toEqual([
      "PY_SQLI",
    ]);
    expect(compareRes.body.new.map((f: { ruleId: string }) => f.ruleId)).toEqual([
      "AUTH_NO_MIDDLEWARE",
    ]);
    expect(compareRes.body.unchanged[0].base.lineNumber).toBe(4);
    expect(compareRes.body.unchanged[0].head.lineNumber).toBe(6);
    expect(auditLogs).toContain("audit.compared");
  });
});
