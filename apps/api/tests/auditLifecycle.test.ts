import { describe, expect, it, vi } from "vitest";
import {
  withTransaction,
  type QueryExecutor,
  type TransactionalExecutor,
} from "../src/db/pool.js";
import type { RedisQueueClient } from "../src/db/redis.js";
import {
  createQueuedAuditRun,
  findAuditRunByIdForUser,
  listAuditRunsByRepositoryForUser,
  markAuditRunCompleted,
  markAuditRunFailed,
  markAuditRunRunning,
} from "../src/repositories/auditRunsRepo.js";
import {
  computeAuditScoreProjection,
  insertFindingsForAuditRun,
  listFindingsByAuditRunForUser,
  summarizeFindingsByCategory,
  summarizeFindingSeverities,
  updateFindingStatusForUser,
} from "../src/repositories/findingsRepo.js";
import { RedisAuditJobQueue, type AuditJobPayload } from "../src/services/auditQueue.js";
import {
  HttpScannerClient,
  ScannerClientError,
  sanitizeDiagnosticMessage,
} from "../src/services/scannerClient.js";
import { encryptSecret } from "../src/utils/crypto.js";
import {
  createAuditWorker,
  processAuditJob,
  processNextAuditJob,
} from "../src/workers/auditWorker.js";

function createInMemoryRedisQueueClient(): RedisQueueClient {
  const lists = new Map<string, string[]>();
  return {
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

describe("withTransaction", () => {
  it("commits and releases a checked-out client when fn succeeds", async () => {
    const queries: string[] = [];
    let released = false;
    const txDb: TransactionalExecutor = {
      query: async () => ({ rows: [], rowCount: 0 }) as never,
      connect: async () => ({
        query: async (text) => {
          queries.push(text);
          return { rows: [], rowCount: 0 } as never;
        },
        release: () => {
          released = true;
        },
      }),
    };

    const output = await withTransaction(txDb, async (tx) => {
      await tx.query("SELECT 42");
      return "done";
    });

    expect(output).toBe("done");
    expect(queries).toEqual(["BEGIN", "SELECT 42", "COMMIT"]);
    expect(released).toBe(true);
  });

  it("rolls back and releases the client when fn throws", async () => {
    const queries: string[] = [];
    let released = false;
    const txDb: TransactionalExecutor = {
      query: async () => ({ rows: [], rowCount: 0 }) as never,
      connect: async () => ({
        query: async (text) => {
          queries.push(text);
          return { rows: [], rowCount: 0 } as never;
        },
        release: () => {
          released = true;
        },
      }),
    };

    await expect(
      withTransaction(txDb, async () => {
        throw new Error("boom");
      }),
    ).rejects.toThrow("boom");

    expect(queries).toEqual(["BEGIN", "ROLLBACK"]);
    expect(released).toBe(true);
  });
});

describe("auditRunsRepo and findingsRepo", () => {
  it("maps queued/running/completed/failed transitions and queries", async () => {
    const now = new Date();
    const calls: Array<{ text: string; params?: readonly unknown[] }> = [];
    const db: QueryExecutor = {
      query: async (text, params) => {
        calls.push({ text, params });
        if (text.includes("INSERT INTO audit_runs")) {
          return {
            rows: [
              {
                id: "audit-1",
                repository_id: params?.[0],
                triggered_by: params?.[1],
                commit_sha: null,
                status: "queued",
                risk_score: null,
                verdict: null,
                summary: null,
                started_at: null,
                completed_at: null,
                created_at: now,
              },
            ],
            rowCount: 1,
          } as never;
        }
        if (text.includes("SET status = 'running'")) {
          return {
            rows: [
              {
                id: "audit-1",
                repository_id: "repo-1",
                triggered_by: "user-1",
                commit_sha: null,
                status: "running",
                risk_score: null,
                verdict: null,
                summary: null,
                started_at: now,
                completed_at: null,
                created_at: now,
              },
            ],
            rowCount: 1,
          } as never;
        }
        if (text.includes("SET status = 'completed'")) {
          return {
            rows: [
              {
                id: "audit-1",
                repository_id: "repo-1",
                triggered_by: "user-1",
                commit_sha: params?.[1],
                status: "completed",
                risk_score: params?.[2],
                verdict: params?.[3],
                summary: params?.[4],
                started_at: now,
                completed_at: now,
                created_at: now,
              },
            ],
            rowCount: 1,
          } as never;
        }
        if (text.includes("SET status = 'failed'")) {
          return {
            rows: [
              {
                id: "audit-1",
                repository_id: "repo-1",
                triggered_by: "user-1",
                commit_sha: null,
                status: "failed",
                risk_score: null,
                verdict: null,
                summary: params?.[1],
                started_at: now,
                completed_at: now,
                created_at: now,
              },
            ],
            rowCount: 1,
          } as never;
        }
        if (text.includes("r.owner AS repository_owner")) {
          return {
            rows: [
              {
                id: "audit-1",
                repository_id: "repo-1",
                triggered_by: "user-1",
                commit_sha: "abc123",
                status: "completed",
                risk_score: 72,
                verdict: "fix_required",
                summary: "Needs fixes",
                started_at: now,
                completed_at: now,
                created_at: now,
                repository_owner: "ankit-0903",
                repository_name: "prodvet",
                repository_url: "https://github.com/ankit-0903/prodvet",
                repository_default_branch: "main",
              },
            ],
            rowCount: 1,
          } as never;
        }
        return { rows: [], rowCount: 0 } as never;
      },
    };

    const queued = await createQueuedAuditRun(db, {
      repositoryId: "repo-1",
      triggeredBy: "user-1",
    });
    expect(queued.status).toBe("queued");

    const running = await markAuditRunRunning(db, "audit-1");
    expect(running?.status).toBe("running");

    const completed = await markAuditRunCompleted(db, "audit-1", {
      commitSha: "abc123",
      riskScore: 140,
      verdict: "fix_required",
      summary: "Needs fixes",
    });
    expect(completed?.riskScore).toBe(100);

    const failed = await markAuditRunFailed(db, "audit-1", "Scanner timed out");
    expect(failed?.status).toBe("failed");

    const withRepo = await findAuditRunByIdForUser(db, "audit-1", "user-1");
    expect(withRepo?.repositoryOwner).toBe("ankit-0903");

    const listed = await listAuditRunsByRepositoryForUser(db, "repo-1", "user-1", 500);
    expect(listed).toEqual([]);
    expect(calls[calls.length - 1]?.params).toEqual(["repo-1", "user-1", 100]);
  });

  it("inserts batched findings, updates status, and computes severity summary", async () => {
    const now = new Date();
    const calls: Array<{ text: string; params?: readonly unknown[] }> = [];
    const db: QueryExecutor = {
      query: async (text, params) => {
        calls.push({ text, params });
        if (text.includes("INSERT INTO findings")) {
          return {
            rows: [
              {
                id: "f-1",
                audit_run_id: "audit-1",
                rule_id: "SEC_ENV",
                category: "secrets",
                severity: "critical",
                title: "Committed secret",
                description: "Secret committed",
                file_path: ".env",
                line_number: 2,
                evidence_redacted: "API_KEY=sk_***",
                remediation: "Rotate key",
                status: "open",
                created_at: now,
              },
            ],
            rowCount: 1,
          } as never;
        }
        if (text.includes("UPDATE findings")) {
          return {
            rows: [
              {
                id: "f-1",
                audit_run_id: "audit-1",
                rule_id: "SEC_ENV",
                category: "secrets",
                severity: "critical",
                title: "Committed secret",
                description: "Secret committed",
                file_path: ".env",
                line_number: 2,
                evidence_redacted: "API_KEY=sk_***",
                remediation: "Rotate key",
                status: params?.[2],
                created_at: now,
              },
            ],
            rowCount: 1,
          } as never;
        }
        return { rows: [], rowCount: 0 } as never;
      },
    };

    expect(await insertFindingsForAuditRun(db, "audit-1", [])).toEqual([]);

    const inserted = await insertFindingsForAuditRun(db, "audit-1", [
      {
        ruleId: "SEC_ENV",
        category: "secrets",
        severity: "critical",
        title: "Committed secret",
        description: "Secret committed",
        filePath: ".env",
        lineNumber: 2,
        evidenceRedacted: "API_KEY=sk_***",
        remediation: "Rotate key",
      },
    ]);
    expect(inserted).toHaveLength(1);
    expect(inserted[0]?.ruleId).toBe("SEC_ENV");

    const updated = await updateFindingStatusForUser(db, "f-1", "user-1", "fixed");
    expect(updated?.status).toBe("fixed");

    expect(await listFindingsByAuditRunForUser(db, "audit-1", "user-1")).toEqual([]);
    expect(
      summarizeFindingSeverities([
        { severity: "critical" },
        { severity: "high" },
        { severity: "high" },
        { severity: "low" },
      ]),
    ).toEqual({ critical: 1, high: 2, medium: 0, low: 1, total: 4 });
  });

  it("computes category breakdown and triage-aware Fix-or-Rebuild score projections", () => {
    const categories = summarizeFindingsByCategory([
      { category: "secrets", severity: "critical" },
      { category: "config", severity: "medium" },
      { category: "dependencies", severity: "low" },
    ]);

    expect(categories).toHaveLength(6);
    expect(categories[0]).toMatchObject({
      category: "secrets",
      findingCount: 1,
      critical: 1,
      weightedPoints: 34,
      riskScore: 34,
      status: "fail",
    });

    const initialProjection = computeAuditScoreProjection([
      { category: "secrets", severity: "critical", status: "open" },
      { category: "config", severity: "medium", status: "acknowledged" },
      { category: "dependencies", severity: "low", status: "open" },
    ]);
    expect(initialProjection).toMatchObject({
      activeRiskScore: 53,
      projectedVerdict: "rebuild_recommended",
      openFindingCount: 3,
      resolvedFindingCount: 0,
    });

    const afterFixingSecret = computeAuditScoreProjection([
      { category: "secrets", severity: "critical", status: "fixed" },
      { category: "config", severity: "medium", status: "acknowledged" },
      { category: "dependencies", severity: "low", status: "false_positive" },
    ]);
    expect(afterFixingSecret).toMatchObject({
      activeRiskScore: 7,
      projectedVerdict: "fix_required",
      openFindingCount: 1,
      resolvedFindingCount: 2,
    });

    const allResolved = computeAuditScoreProjection([
      { category: "secrets", severity: "critical", status: "fixed" },
    ]);
    expect(allResolved).toMatchObject({
      activeRiskScore: 0,
      projectedVerdict: "production_ready",
      openFindingCount: 0,
      resolvedFindingCount: 1,
    });

    // 2 critical database findings: 2 * 25 * 1.25 = 62.5 -> rounds half-up to 63 (matches scanner)
    const twoCriticalDb = [
      {
        category: "database" as const,
        severity: "critical" as const,
        status: "open" as const,
      },
      {
        category: "database" as const,
        severity: "critical" as const,
        status: "open" as const,
      },
    ];
    expect(summarizeFindingsByCategory(twoCriticalDb)[2]).toMatchObject({
      category: "database",
      weightedPoints: 63,
      riskScore: 63,
    });
    expect(computeAuditScoreProjection(twoCriticalDb)).toMatchObject({
      activeRiskScore: 63,
      projectedVerdict: "rebuild_recommended",
    });
  });
});

describe("RedisAuditJobQueue", () => {
  it("enqueues and dequeues validated jobs in FIFO order", async () => {
    const redis = createInMemoryRedisQueueClient();
    const queue = new RedisAuditJobQueue(redis, "test:queue");

    const job1: AuditJobPayload = {
      auditRunId: "audit-1",
      repositoryId: "repo-1",
      userId: "user-1",
      ref: "main",
    };
    const job2: AuditJobPayload = {
      auditRunId: "audit-2",
      repositoryId: "repo-2",
      userId: "user-1",
      ref: "develop",
    };

    await queue.enqueue(job1);
    await queue.enqueue(job2);
    expect(await queue.length()).toBe(2);

    expect(await queue.dequeue(0)).toEqual(job1);
    expect(await queue.dequeue(2)).toEqual(job2);
    expect(await queue.dequeue(0)).toBeNull();
  });

  it("discards malformed queue messages without throwing", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    const redis = createInMemoryRedisQueueClient();
    await redis.lpush("test:queue", "not-json");
    await redis.lpush("test:queue", JSON.stringify({ auditRunId: "" }));

    const queue = new RedisAuditJobQueue(redis, "test:queue");
    expect(await queue.dequeue()).toBeNull();
    expect(await queue.dequeue()).toBeNull();
    warnSpy.mockRestore();
  });
});

describe("HttpScannerClient and sanitizeDiagnosticMessage", () => {
  it("scrubs GitHub tokens and basic-auth URLs", () => {
    const clean = sanitizeDiagnosticMessage(
      "Fetch failed for https://x-access:ghp_1234567890abcdef@github.com/a/b with Bearer abc.def.ghi",
      ["ghp_1234567890abcdef"],
    );
    expect(clean).not.toContain("ghp_1234567890abcdef");
    expect(clean).not.toContain("abc.def.ghi");
    expect(clean).toContain("[REDACTED]");
  });

  it("posts ScanRequest and normalizes ScanResult", async () => {
    let capturedBody = "";
    const client = new HttpScannerClient({
      baseUrl: "http://scanner.local/",
      fetchImpl: (async (_url, init) => {
        capturedBody = String(init?.body ?? "");
        return new Response(
          JSON.stringify({
            owner: "ankit-0903",
            repo: "prodvet",
            ref: "main",
            commit_sha: "deadbeef",
            files_scanned: 12,
            risk_score: 88,
            verdict: "rebuild_recommended",
            summary: "Critical issues detected",
            category_breakdown: [
              {
                category: "database",
                finding_count: 1,
                critical: 1,
                high: 0,
                medium: 0,
                low: 0,
                weighted_points: 31,
                risk_score: 31,
                status: "fail",
              },
            ],
            verdict_rationale: ["Database SQL injection detected."],
            findings: [
              {
                rule_id: "PY_SQLI",
                category: "database",
                severity: "critical",
                title: "SQL injection",
                description: "Dynamic SQL query",
                file_path: "app.py",
                line_number: 14,
                evidence_redacted: 'cursor.execute(f"...")',
                remediation: "Use bind parameters",
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }) as typeof fetch,
    });

    const result = await client.scanRepository({
      owner: "ankit-0903",
      repo: "prodvet",
      ref: "main",
      githubToken: "gho_secret_token_value",
    });

    expect(JSON.parse(capturedBody)).toEqual({
      owner: "ankit-0903",
      repo: "prodvet",
      ref: "main",
      github_token: "gho_secret_token_value",
    });
    expect(result).toMatchObject({
      commitSha: "deadbeef",
      filesScanned: 12,
      riskScore: 88,
      verdict: "rebuild_recommended",
      verdictRationale: ["Database SQL injection detected."],
    });
    expect(result.categoryBreakdown?.[0]).toMatchObject({
      category: "database",
      weightedPoints: 31,
      riskScore: 31,
      status: "fail",
    });
    expect(result.findings[0]).toMatchObject({
      ruleId: "PY_SQLI",
      filePath: "app.py",
      lineNumber: 14,
    });
  });

  it("redacts tokens when scanner responds with an error", async () => {
    const token = "gho_top_secret_oauth_token";
    const client = new HttpScannerClient({
      baseUrl: "http://scanner.local",
      fetchImpl: (async () =>
        new Response(JSON.stringify({ detail: `Upstream error for ${token}` }), {
          status: 502,
        })) as typeof fetch,
    });

    await expect(
      client.scanRepository({
        owner: "ankit-0903",
        repo: "prodvet",
        ref: "main",
        githubToken: token,
      }),
    ).rejects.toMatchObject({
      name: ScannerClientError.name,
      statusCode: 502,
      message: "Upstream error for [REDACTED]",
    });
  });
});

describe("auditWorker", () => {
  it("runs a queued audit job, decrypts token, persists findings atomically, and marks completed", async () => {
    const encKey = "worker-test-encryption-key-32bytes";
    const plainToken = "gho_worker_plaintext_token";
    const encryptedToken = encryptSecret(plainToken, encKey);

    const state = {
      status: "queued" as "queued" | "running" | "completed" | "failed",
      riskScore: null as number | null,
      verdict: null as string | null,
      summary: null as string | null,
      findingsInserted: 0,
      auditLogs: [] as string[],
    };

    const db: QueryExecutor = {
      query: async (text, params = []) => {
        if (text.includes("FROM repositories")) {
          return {
            rows: [
              {
                id: "repo-1",
                user_id: "user-1",
                github_repo_url: "https://github.com/ankit-0903/prodvet",
                owner: "ankit-0903",
                name: "prodvet",
                default_branch: "main",
                created_at: new Date(),
              },
            ],
            rowCount: 1,
          } as never;
        }
        if (text.includes("SET status = 'running'")) {
          if (state.status !== "queued") {
            return { rows: [], rowCount: 0 } as never;
          }
          state.status = "running";
          return {
            rows: [{ id: "audit-1", status: "running" }],
            rowCount: 1,
          } as never;
        }
        if (text.includes("SELECT encrypted_github_token FROM users")) {
          return {
            rows: [{ encrypted_github_token: encryptedToken }],
            rowCount: 1,
          } as never;
        }
        if (text.includes("INSERT INTO findings")) {
          state.findingsInserted += 1;
          return {
            rows: [
              {
                id: "f-1",
                audit_run_id: "audit-1",
                rule_id: "SEC_1",
                category: "secrets",
                severity: "high",
                title: "Leak",
                description: "Desc",
                file_path: ".env",
                line_number: 1,
                evidence_redacted: "VAL=***",
                remediation: "Fix",
                status: "open",
                created_at: new Date(),
              },
            ],
            rowCount: 1,
          } as never;
        }
        if (text.includes("SET status = 'completed'")) {
          state.status = "completed";
          state.riskScore = Number(params[2]);
          state.verdict = String(params[3]);
          state.summary = String(params[4]);
          return {
            rows: [{ id: "audit-1", status: "completed" }],
            rowCount: 1,
          } as never;
        }
        if (text.includes("INSERT INTO audit_logs")) {
          state.auditLogs.push(String(params[1]));
          return { rows: [{ id: "log-1" }], rowCount: 1 } as never;
        }
        return { rows: [], rowCount: 0 } as never;
      },
    };

    let receivedToken: string | null | undefined;
    const queue = new RedisAuditJobQueue(createInMemoryRedisQueueClient());
    await queue.enqueue({
      auditRunId: "audit-1",
      repositoryId: "repo-1",
      userId: "user-1",
      ref: "main",
    });

    const outcome = await processNextAuditJob({
      db,
      queue,
      tokenEncryptionKey: encKey,
      scannerClient: {
        scanRepository: async (input) => {
          receivedToken = input.githubToken;
          return {
            owner: input.owner,
            repo: input.repo,
            ref: input.ref,
            commitSha: "cafebabe",
            filesScanned: 5,
            riskScore: 42,
            verdict: "fix_required",
            summary: "1 finding",
            findings: [
              {
                ruleId: "SEC_1",
                category: "secrets",
                severity: "high",
                title: "Leak",
                description: "Desc",
                filePath: ".env",
                lineNumber: 1,
                evidenceRedacted: "VAL=***",
                remediation: "Fix",
              },
            ],
          };
        },
      },
    });

    expect(receivedToken).toBe(plainToken);
    expect(outcome).toEqual({ status: "completed", findingCount: 1 });
    expect(state).toMatchObject({
      status: "completed",
      riskScore: 42,
      verdict: "fix_required",
      findingsInserted: 1,
      auditLogs: ["scan.completed"],
    });
  });

  it("marks run failed and redacts secrets when scanner throws", async () => {
    const encKey = "worker-test-encryption-key-32bytes";
    const plainToken = "ghp_sensitive_token_12345";
    const encryptedToken = encryptSecret(plainToken, encKey);
    let storedFailureSummary = "";
    const auditLogs: string[] = [];

    const db: QueryExecutor = {
      query: async (text, params = []) => {
        if (text.includes("FROM repositories")) {
          return {
            rows: [
              {
                id: "repo-1",
                user_id: "user-1",
                github_repo_url: "https://github.com/ankit-0903/prodvet",
                owner: "ankit-0903",
                name: "prodvet",
                default_branch: "main",
                created_at: new Date(),
              },
            ],
            rowCount: 1,
          } as never;
        }
        if (text.includes("SET status = 'running'")) {
          return { rows: [{ id: "audit-1", status: "running" }], rowCount: 1 } as never;
        }
        if (text.includes("SELECT encrypted_github_token FROM users")) {
          return {
            rows: [{ encrypted_github_token: encryptedToken }],
            rowCount: 1,
          } as never;
        }
        if (text.includes("SET status = 'failed'")) {
          storedFailureSummary = String(params[1]);
          return { rows: [{ id: "audit-1", status: "failed" }], rowCount: 1 } as never;
        }
        if (text.includes("INSERT INTO audit_logs")) {
          auditLogs.push(String(params[1]));
          return { rows: [{ id: "log-1" }], rowCount: 1 } as never;
        }
        return { rows: [], rowCount: 0 } as never;
      },
    };

    const outcome = await processAuditJob(
      {
        db,
        tokenEncryptionKey: encKey,
        scannerClient: {
          scanRepository: async () => {
            throw new Error(`Clone failed with token ${plainToken}`);
          },
        },
      },
      {
        auditRunId: "audit-1",
        repositoryId: "repo-1",
        userId: "user-1",
        ref: "main",
      },
    );

    expect(outcome.status).toBe("failed");
    expect(storedFailureSummary).toBe("Clone failed with token [REDACTED]");
    expect(storedFailureSummary).not.toContain(plainToken);
    expect(auditLogs).toEqual(["scan.failed"]);
  });

  it("starts and stops background AuditWorker cleanly", async () => {
    const queue = new RedisAuditJobQueue(createInMemoryRedisQueueClient());
    let stopHookCalled = false;
    const worker = createAuditWorker({
      db: { query: async () => ({ rows: [], rowCount: 0 }) as never },
      queue,
      scannerClient: {
        scanRepository: async () => {
          throw new Error("should not be called");
        },
      },
      tokenEncryptionKey: "worker-test-encryption-key-32bytes",
      dequeueTimeoutSeconds: 0,
      idleSleepMs: 10,
      onStop: () => {
        stopHookCalled = true;
      },
    });

    worker.start();
    await new Promise((resolve) => setTimeout(resolve, 25));
    await worker.stop();
    expect(stopHookCalled).toBe(true);
  });
});
