import request, { type Response } from "supertest";
import { describe, expect, it, vi } from "vitest";
import { createApp } from "../src/app.js";
import { loadEnv } from "../src/config/env.js";
import type { TransactionalExecutor } from "../src/db/pool.js";
import type { RedisExecutor, RedisQueueClient } from "../src/db/redis.js";
import {
  SLIDING_WINDOW_DECREMENT_LUA,
  SLIDING_WINDOW_INCREMENT_LUA,
} from "../src/middleware/rateLimit.js";
import { RedisAuditJobQueue } from "../src/services/auditQueue.js";
import { HttpScannerClient } from "../src/services/scannerClient.js";
import { encryptSecret } from "../src/utils/crypto.js";
import { SESSION_COOKIE_NAME, signSessionToken } from "../src/utils/jwt.js";
import { processNextAuditJob } from "../src/workers/auditWorker.js";

function createTestEnv() {
  return loadEnv({
    NODE_ENV: "test",
    JWT_SECRET: "integration-jwt-secret-minimum-16",
    TOKEN_ENCRYPTION_KEY: "integration-encryption-key-min-16",
    SCANNER_SERVICE_URL: "http://scanner.internal:8001",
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

function createFullInMemoryRedis(): RedisExecutor &
  RedisQueueClient & {
    evalCalls: Array<{ script: string; args: Array<string | number> }>;
  } {
  const lists = new Map<string, string[]>();
  const zsets = new Map<string, Array<{ score: number; member: string }>>();
  const evalCalls: Array<{ script: string; args: Array<string | number> }> = [];

  return {
    evalCalls,
    ping: async () => "PONG",
    del: async (...keys) => {
      let deleted = 0;
      for (const key of keys) {
        if (lists.delete(key) || zsets.delete(key)) {
          deleted += 1;
        }
      }
      return deleted;
    },
    eval: async (script, _numkeys, ...args) => {
      evalCalls.push({ script, args });
      const key = String(args[0]);
      if (script === SLIDING_WINDOW_DECREMENT_LUA) {
        const entries = zsets.get(key) ?? [];
        entries.pop();
        zsets.set(key, entries);
        return 1;
      }

      if (script !== SLIDING_WINDOW_INCREMENT_LUA) {
        throw new Error("Unexpected Lua script passed to Redis eval");
      }

      const now = Number(args[1]);
      const windowMs = Number(args[2]);
      const member = String(args[3]);
      const limit = Number(args[4]);
      const windowStart = now - windowMs;

      const entries = (zsets.get(key) ?? [])
        .filter((e) => e.score > windowStart)
        .sort((a, b) => a.score - b.score);

      if (entries.length < limit) {
        entries.push({ score: now, member });
        entries.sort((a, b) => a.score - b.score);
        zsets.set(key, entries);
        const oldestScore = entries[0]?.score ?? now;
        return [entries.length, oldestScore + windowMs];
      }

      zsets.set(key, entries);
      const releaseIdx = entries.length - limit;
      const releaseScore = entries[releaseIdx]?.score ?? now;
      return [entries.length + 1, releaseScore + windowMs];
    },
    lpush: async (key, ...elements) => {
      const list = lists.get(key) ?? [];
      for (const el of elements) {
        list.unshift(el);
      }
      lists.set(key, list);
      return list.length;
    },
    rpop: async (key) => {
      const list = lists.get(key) ?? [];
      return list.pop() ?? null;
    },
    brpop: async (key) => {
      const list = lists.get(key) ?? [];
      const popped = list.pop();
      return popped === undefined ? null : [key, popped];
    },
    llen: async (key) => (lists.get(key) ?? []).length,
    quit: async () => "OK",
  };
}

interface StoredAuditRun {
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
}

interface StoredFinding {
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
}

interface StoredAuditLog {
  id: string;
  actor_user_id: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  metadata: Record<string, unknown>;
  created_at: Date;
}

const SEVERITY_ORDER: Record<StoredFinding["severity"], number> = {
  critical: 1,
  high: 2,
  medium: 3,
  low: 4,
};

function createTransactionalAuditDb(options: {
  encryptedTokenUserA: string;
  failOnMarkCompleted?: boolean;
}) {
  const now = new Date();
  const users = [
    {
      id: "user-a",
      github_id: 101,
      username: "ankit-0903",
      encrypted_github_token: options.encryptedTokenUserA,
    },
    {
      id: "user-b",
      github_id: 202,
      username: "other-user",
      encrypted_github_token: null,
    },
  ];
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
      github_repo_url: "https://github.com/other-user/private-api",
      owner: "other-user",
      name: "private-api",
      default_branch: "main",
      created_at: now,
    },
  ];

  let committedAuditRuns: StoredAuditRun[] = [];
  let committedFindings: StoredFinding[] = [];
  const auditLogs: StoredAuditLog[] = [];

  interface MutableDbState {
    auditRuns: StoredAuditRun[];
    findings: StoredFinding[];
  }

  const runStatement = async (
    state: MutableDbState,
    text: string,
    params: readonly unknown[] = [],
  ) => {
    if (text.includes("SELECT encrypted_github_token FROM users")) {
      const user = users.find((u) => u.id === String(params[0]));
      return {
        rows: user ? [{ encrypted_github_token: user.encrypted_github_token }] : [],
        rowCount: user ? 1 : 0,
      } as never;
    }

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
      const created: StoredAuditRun = {
        id: `scan-${state.auditRuns.length + 1}`,
        repository_id: String(params[0]),
        triggered_by: params[1] ? String(params[1]) : null,
        commit_sha: null,
        status: "queued",
        risk_score: null,
        verdict: null,
        summary: null,
        started_at: null,
        completed_at: null,
        created_at: new Date(),
      };
      state.auditRuns.unshift(created);
      return { rows: [created], rowCount: 1 } as never;
    }

    if (text.includes("SET status = 'running'")) {
      const run = state.auditRuns.find(
        (a) => a.id === String(params[0]) && a.status === "queued",
      );
      if (!run) {
        return { rows: [], rowCount: 0 } as never;
      }
      run.status = "running";
      run.started_at = run.started_at ?? new Date();
      return { rows: [run], rowCount: 1 } as never;
    }

    if (text.includes("INSERT INTO findings")) {
      const inserted: StoredFinding[] = [];
      for (let i = 0; i < params.length; i += 10) {
        const created: StoredFinding = {
          id: `finding-${state.findings.length + 1}`,
          audit_run_id: String(params[i]),
          rule_id: String(params[i + 1]),
          category: String(params[i + 2]),
          severity: params[i + 3] as StoredFinding["severity"],
          title: String(params[i + 4]),
          description: String(params[i + 5]),
          file_path: String(params[i + 6]),
          line_number: params[i + 7] === null ? null : Number(params[i + 7]),
          evidence_redacted: params[i + 8] === null ? null : String(params[i + 8]),
          remediation: String(params[i + 9]),
          status: "open",
          created_at: new Date(),
        };
        state.findings.push(created);
        inserted.push(created);
      }
      return { rows: inserted, rowCount: inserted.length } as never;
    }

    if (text.includes("SET status = 'completed'")) {
      if (options.failOnMarkCompleted) {
        throw new Error(
          `Database write failed near token=${options.encryptedTokenUserA}`,
        );
      }
      const run = state.auditRuns.find((a) => a.id === String(params[0]));
      if (!run) {
        return { rows: [], rowCount: 0 } as never;
      }
      run.status = "completed";
      run.commit_sha = params[1] === null ? null : String(params[1]);
      run.risk_score = Number(params[2]);
      run.verdict = params[3] as StoredAuditRun["verdict"];
      run.summary = String(params[4]);
      run.completed_at = new Date();
      return { rows: [run], rowCount: 1 } as never;
    }

    if (text.includes("SET status = 'failed'")) {
      const run = state.auditRuns.find((a) => a.id === String(params[0]));
      if (!run) {
        return { rows: [], rowCount: 0 } as never;
      }
      run.status = "failed";
      run.summary = String(params[1]);
      run.completed_at = new Date();
      return { rows: [run], rowCount: 1 } as never;
    }

    if (
      text.includes("FROM audit_runs ar") &&
      text.includes("WHERE ar.id = $1 AND r.user_id = $2")
    ) {
      const run = state.auditRuns.find((a) => a.id === String(params[0]));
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
      const run = state.auditRuns.find((a) => a.id === String(params[0]));
      const repo = run
        ? repositories.find(
            (r) => r.id === run.repository_id && r.user_id === String(params[1]),
          )
        : undefined;
      if (!run || !repo) {
        return { rows: [], rowCount: 0 } as never;
      }
      const matching = state.findings.filter((f) => f.audit_run_id === run.id);
      const hasProductionSeverityOrderBy =
        /ORDER BY[\s\S]*CASE f\.severity[\s\S]*WHEN 'critical' THEN 1[\s\S]*WHEN 'high' THEN 2[\s\S]*WHEN 'medium' THEN 3[\s\S]*ELSE 4[\s\S]*END ASC/i.test(
          text,
        );
      if (!hasProductionSeverityOrderBy) {
        return { rows: matching, rowCount: matching.length } as never;
      }
      const rows = [...matching].sort((a, b) => {
        const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
        if (sevDiff !== 0) {
          return sevDiff;
        }
        const pathDiff = a.file_path.localeCompare(b.file_path);
        if (pathDiff !== 0) {
          return pathDiff;
        }
        return (
          (a.line_number ?? Number.MAX_SAFE_INTEGER) -
          (b.line_number ?? Number.MAX_SAFE_INTEGER)
        );
      });
      return { rows, rowCount: rows.length } as never;
    }

    if (text.includes("INSERT INTO audit_logs")) {
      const created: StoredAuditLog = {
        id: `log-${auditLogs.length + 1}`,
        actor_user_id: params[0] ? String(params[0]) : null,
        action: String(params[1]),
        resource_type: String(params[2]),
        resource_id: params[3] ? String(params[3]) : null,
        metadata: JSON.parse(String(params[4] ?? "{}")),
        created_at: new Date(),
      };
      auditLogs.push(created);
      return { rows: [created], rowCount: 1 } as never;
    }

    return { rows: [], rowCount: 0 } as never;
  };

  const poolState: MutableDbState = {
    get auditRuns() {
      return committedAuditRuns;
    },
    set auditRuns(value) {
      committedAuditRuns = value;
    },
    get findings() {
      return committedFindings;
    },
    set findings(value) {
      committedFindings = value;
    },
  };

  const db: TransactionalExecutor = {
    query: (text, params = []) => runStatement(poolState, text, params),
    connect: async () => {
      let inTransaction = false;
      let stagedState: MutableDbState | null = null;
      return {
        query: async (text, params = []) => {
          if (text === "BEGIN") {
            inTransaction = true;
            stagedState = {
              auditRuns: committedAuditRuns.map((a) => ({ ...a })),
              findings: committedFindings.map((f) => ({ ...f })),
            };
            return { rows: [], rowCount: 0 } as never;
          }
          if (text === "COMMIT") {
            if (inTransaction && stagedState) {
              committedAuditRuns = stagedState.auditRuns;
              committedFindings = stagedState.findings;
            }
            inTransaction = false;
            stagedState = null;
            return { rows: [], rowCount: 0 } as never;
          }
          if (text === "ROLLBACK") {
            // Only discard writes staged on this checked-out transaction client;
            // autocommit writes via db.query() remain persisted.
            inTransaction = false;
            stagedState = null;
            return { rows: [], rowCount: 0 } as never;
          }
          const targetState = inTransaction && stagedState ? stagedState : poolState;
          return runStatement(targetState, text, params);
        },
        release: () => {
          inTransaction = false;
          stagedState = null;
        },
      };
    },
  };

  return {
    db,
    getAuditRuns: () => committedAuditRuns,
    getFindings: () => committedFindings,
    getAuditLogs: () => auditLogs,
  };
}

describe("Issue #29 scan submission, worker lifecycle, and persistence integration", () => {
  it("runs POST /scans -> Redis queue -> AuditWorker -> scanner contract -> GET /api/scans/:id without leaking tokens", async () => {
    const env = createTestEnv();
    const oauthSecret = "gho_super_secret_integration_token_999";
    const encryptedToken = encryptSecret(oauthSecret, env.TOKEN_ENCRYPTION_KEY);
    const store = createTransactionalAuditDb({ encryptedTokenUserA: encryptedToken });
    const redis = createFullInMemoryRedis();
    const queue = new RedisAuditJobQueue(redis);

    const app = createApp(env, {
      db: store.db,
      redis,
      auditQueue: queue,
    });

    const tokenA = signSessionToken(
      { id: "user-a", githubId: 101, username: "ankit-0903" },
      env.JWT_SECRET,
    );
    const tokenB = signSessionToken(
      { id: "user-b", githubId: 202, username: "other-user" },
      env.JWT_SECRET,
    );
    const cookieA = `${SESSION_COOKIE_NAME}=${tokenA}`;
    const cookieB = `${SESSION_COOKIE_NAME}=${tokenB}`;

    // 1. Auth, CSRF, and tenant checks on POST /api/repositories/:id/scans and GET /api/scans/:id
    expect((await request(app).post("/api/repositories/repo-user-a/scans")).status).toBe(
      401,
    );
    expect((await request(app).get("/api/scans/scan-1")).status).toBe(401);
    expect(
      (
        await request(app)
          .post("/api/repositories/repo-user-a/scans")
          .set("Cookie", cookieA)
          .send({})
      ).status,
    ).toBe(403);

    const csrfRes = await request(app).get("/api/auth/csrf").set("Cookie", cookieA);
    const csrfCookie = extractCookiePair(csrfRes, "prodvet_csrf");
    const csrfToken = String(csrfRes.body.csrfToken);

    expect(
      (
        await request(app)
          .post("/api/repositories/repo-user-b/scans")
          .set("Cookie", [cookieA, csrfCookie])
          .set("x-csrf-token", csrfToken)
          .send({})
      ).status,
    ).toBe(404);

    // 2. Submit valid scan -> 202 queued + scan.requested logged
    const scanPost = await request(app)
      .post("/api/repositories/repo-user-a/scans")
      .set("Cookie", [cookieA, csrfCookie])
      .set("x-csrf-token", csrfToken)
      .send({});

    expect(scanPost.status).toBe(202);
    const scanId = String(scanPost.body.auditRun.id);
    expect(scanPost.body.auditRun.status).toBe("queued");

    // 3. Process queued job using HttpScannerClient simulating FastAPI POST /scan contract
    let capturedScannerReq: Record<string, unknown> | null = null;
    const scannerClient = new HttpScannerClient({
      baseUrl: env.SCANNER_SERVICE_URL,
      fetchImpl: (async (_url, init) => {
        capturedScannerReq = JSON.parse(String(init?.body ?? "{}")) as Record<
          string,
          unknown
        >;
        return new Response(
          JSON.stringify({
            owner: "ankit-0903",
            repo: "prodvet",
            ref: "main",
            commit_sha: "9f86d081884c7d659a2feaa0c55ad015",
            files_scanned: 14,
            risk_score: 82,
            verdict: "rebuild_recommended",
            summary: "4 findings identified (1 critical, 1 high, 1 medium, 1 low)",
            findings: [
              // Deliberately unsorted from scanner to verify DB read ordering
              {
                rule_id: "DEP_MISSING_LOCKFILE",
                category: "dependencies",
                severity: "low",
                title: "Missing lockfile",
                description: "No lockfile checked in",
                file_path: "package.json",
                line_number: null,
                evidence_redacted: null,
                remediation: "Commit package-lock.json",
              },
              {
                rule_id: "PY_SQL_INJECTION",
                category: "database",
                severity: "critical",
                title: "SQL injection in query builder",
                description: "Formatted f-string passed to execute()",
                file_path: "services/app/db.py",
                line_number: 19,
                evidence_redacted:
                  'cursor.execute(f"SELECT * FROM users WHERE id={uid}")',
                remediation: "Use parameterized query bindings",
              },
              {
                rule_id: "CFG_DEBUG_ENABLED",
                category: "config",
                severity: "medium",
                title: "DEBUG=True hardcoded",
                description: "Debug mode should be off in production",
                file_path: "services/app/settings.py",
                line_number: 5,
                evidence_redacted: "DEBUG = True",
                remediation: "Read DEBUG from environment",
              },
              {
                rule_id: "ROUTE_MISSING_AUTH",
                category: "auth",
                severity: "high",
                title: "Unauthenticated POST route",
                description: "Missing requireAuth middleware",
                file_path: "apps/api/admin.ts",
                line_number: 11,
                evidence_redacted: 'router.post("/admin/reset", handler)',
                remediation: "Attach requireAuth middleware",
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }) as typeof fetch,
    });

    const outcome = await processNextAuditJob({
      db: store.db,
      queue,
      scannerClient,
      tokenEncryptionKey: env.TOKEN_ENCRYPTION_KEY,
    });

    expect(outcome).toEqual({ status: "completed", findingCount: 4 });
    expect(capturedScannerReq).toEqual({
      owner: "ankit-0903",
      repo: "prodvet",
      ref: "main",
      github_token: oauthSecret,
    });

    // Replaying duplicate job for already-completed scan must be safely skipped
    await queue.enqueue({
      auditRunId: scanId,
      repositoryId: "repo-user-a",
      userId: "user-a",
      ref: "main",
    });
    const replayOutcome = await processNextAuditJob({
      db: store.db,
      queue,
      scannerClient,
      tokenEncryptionKey: env.TOKEN_ENCRYPTION_KEY,
    });
    expect(replayOutcome?.status).toBe("skipped");

    // 4. Tenant B cannot read Tenant A's scan via GET /api/scans/:id
    expect(
      (await request(app).get(`/api/scans/${scanId}`).set("Cookie", cookieB)).status,
    ).toBe(404);

    // 5. Tenant A retrieves GET /api/scans/:id with sorted findings, breakdown, and zero token leaks
    const scanGet = await request(app).get(`/api/scans/${scanId}`).set("Cookie", cookieA);
    expect(scanGet.status).toBe(200);
    expect(scanGet.body.auditRun).toMatchObject({
      id: scanId,
      status: "completed",
      riskScore: 82,
      verdict: "rebuild_recommended",
      commitSha: "9f86d081884c7d659a2feaa0c55ad015",
    });
    expect(scanGet.body.breakdown).toEqual({
      critical: 1,
      high: 1,
      medium: 1,
      low: 1,
      total: 4,
    });
    expect(scanGet.body.categoryBreakdown).toHaveLength(6);
    expect(scanGet.body.scoreProjection).toMatchObject({
      activeRiskScore: 70,
      projectedVerdict: "rebuild_recommended",
      openFindingCount: 4,
      resolvedFindingCount: 0,
    });
    expect(
      (scanGet.body.findings as Array<{ severity: string }>).map((f) => f.severity),
    ).toEqual(["critical", "high", "medium", "low"]);

    // 6. Verify audit logs and strict non-leakage of credentials
    const logs = store.getAuditLogs();
    expect(logs.map((l) => l.action)).toEqual(["scan.requested", "scan.completed"]);

    const serializedResponses = JSON.stringify([scanPost.body, scanGet.body, logs]);
    expect(serializedResponses).not.toContain(oauthSecret);
    expect(serializedResponses).not.toContain(encryptedToken);
    expect(serializedResponses).not.toContain(env.JWT_SECRET);
  });

  it("rolls back findings transaction on DB error and scrubs secrets in scan.failed logs", async () => {
    const env = createTestEnv();
    const oauthSecret = "ghp_secret_must_never_leak_987654";
    const encryptedToken = encryptSecret(oauthSecret, env.TOKEN_ENCRYPTION_KEY);
    const store = createTransactionalAuditDb({
      encryptedTokenUserA: encryptedToken,
      failOnMarkCompleted: true,
    });
    const redis = createFullInMemoryRedis();
    const queue = new RedisAuditJobQueue(redis);

    const app = createApp(env, {
      db: store.db,
      redis,
      auditQueue: queue,
    });

    const tokenA = signSessionToken(
      { id: "user-a", githubId: 101, username: "ankit-0903" },
      env.JWT_SECRET,
    );
    const cookieA = `${SESSION_COOKIE_NAME}=${tokenA}`;
    const csrfRes = await request(app).get("/api/auth/csrf").set("Cookie", cookieA);
    const csrfCookie = extractCookiePair(csrfRes, "prodvet_csrf");
    const csrfToken = String(csrfRes.body.csrfToken);

    const scanPost = await request(app)
      .post("/api/repositories/repo-user-a/scans")
      .set("Cookie", [cookieA, csrfCookie])
      .set("x-csrf-token", csrfToken)
      .send({});
    expect(scanPost.status).toBe(202);
    const scanId = String(scanPost.body.auditRun.id);

    const outcome = await processNextAuditJob({
      db: store.db,
      queue,
      tokenEncryptionKey: env.TOKEN_ENCRYPTION_KEY,
      scannerClient: {
        scanRepository: async (input) => ({
          owner: input.owner,
          repo: input.repo,
          ref: input.ref,
          commitSha: "deadbeef",
          filesScanned: 2,
          riskScore: 30,
          verdict: "fix_required",
          summary: "1 finding",
          findings: [
            {
              ruleId: "CFG_1",
              category: "config",
              severity: "medium",
              title: "Insecure config",
              description: "Test finding that must roll back",
              filePath: "app.config.ts",
              lineNumber: 3,
              evidenceRedacted: "debug: true",
              remediation: "Set debug: false",
            },
          ],
        }),
      },
    });

    expect(outcome?.status).toBe("failed");
    // Transaction rollback guarantees zero partial findings persisted
    expect(store.getFindings()).toHaveLength(0);

    const failedRun = store.getAuditRuns().find((r) => r.id === scanId);
    expect(failedRun?.status).toBe("failed");
    expect(failedRun?.summary).toContain("[REDACTED]");
    expect(failedRun?.summary).not.toContain(encryptedToken);
    expect(failedRun?.summary).not.toContain(oauthSecret);

    const logs = store.getAuditLogs();
    expect(logs.map((l) => l.action)).toEqual(["scan.requested", "scan.failed"]);
    expect(JSON.stringify(logs)).not.toContain(encryptedToken);
    expect(JSON.stringify(logs)).not.toContain(oauthSecret);
  });

  it("enforces Redis sliding-window rate limits with 429 and recovers after window expiry", async () => {
    const env = createTestEnv();
    const store = createTransactionalAuditDb({
      encryptedTokenUserA: encryptSecret("gho_dummy_token", env.TOKEN_ENCRYPTION_KEY),
    });
    const redis = createFullInMemoryRedis();
    const queue = new RedisAuditJobQueue(redis);

    const app = createApp(env, {
      db: store.db,
      redis,
      auditQueue: queue,
    });

    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date(1_700_000_000_000));
    try {
      const tokenA = signSessionToken(
        { id: "user-a", githubId: 101, username: "ankit-0903" },
        env.JWT_SECRET,
      );
      const cookieA = `${SESSION_COOKIE_NAME}=${tokenA}`;

      for (let i = 0; i < 60; i += 1) {
        const okRes = await request(app)
          .get("/api/repositories/repo-user-a/audits")
          .set("Cookie", cookieA);
        expect(okRes.status).toBe(200);
        expect(okRes.headers["x-ratelimit-limit"]).toBe("60");
      }

      const blockedRes = await request(app)
        .get("/api/repositories/repo-user-a/audits")
        .set("Cookie", cookieA);
      expect(blockedRes.status).toBe(429);
      expect(blockedRes.headers["retry-after"]).toBeDefined();
      expect(blockedRes.body.message).toMatch(/too many audit requests/i);

      // Verify the production Lua script actually ran ZREMRANGEBYSCORE + ZCARD + ZADD
      expect(redis.evalCalls[0]?.script).toBe(SLIDING_WINDOW_INCREMENT_LUA);
      expect(SLIDING_WINDOW_INCREMENT_LUA).toContain("ZREMRANGEBYSCORE");

      // Advance Date past the 15-minute sliding window; client should be admitted again
      vi.advanceTimersByTime(15 * 60 * 1000 + 1);
      const recoveredRes = await request(app)
        .get("/api/repositories/repo-user-a/audits")
        .set("Cookie", cookieA);
      expect(recoveredRes.status).toBe(200);
      expect(recoveredRes.headers["x-ratelimit-remaining"]).toBe("59");
    } finally {
      vi.useRealTimers();
    }
  });
});
