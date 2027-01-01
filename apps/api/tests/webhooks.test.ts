import crypto from "node:crypto";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { loadEnv } from "../src/config/env.js";
import type { QueryExecutor } from "../src/db/pool.js";
import { verifyGitHubWebhookSignature } from "../src/routes/webhooks.js";
import type { AuditJobPayload, AuditJobQueue } from "../src/services/auditQueue.js";
import { createGitHubOAuthClient } from "../src/services/githubOAuth.js";
import {
  createGitHubPrCommentClient,
  formatPrAuditComment,
  type GitHubPrCommentClient,
} from "../src/services/githubPrComment.js";
import type { ScannerClient } from "../src/services/scannerClient.js";
import { encryptSecret } from "../src/utils/crypto.js";
import { processAuditJob } from "../src/workers/auditWorker.js";

const TEST_WEBHOOK_SECRET = "prodvet-webhook-test-secret-0123456789";

function createTestEnv(webhookSecret: string = TEST_WEBHOOK_SECRET) {
  return loadEnv({
    NODE_ENV: "test",
    JWT_SECRET: "test-jwt-secret-minimum-16-chars",
    TOKEN_ENCRYPTION_KEY: "test-encryption-key-minimum-16-chars",
    APP_WEB_URL: "https://prodvet.example.com",
    GITHUB_WEBHOOK_SECRET: webhookSecret,
  });
}

function signPayload(rawBody: Buffer | string, secret: string): string {
  const digest = crypto.createHmac("sha256", secret).update(rawBody).digest("hex");
  return `sha256=${digest}`;
}

function createMemoryQueue(options?: { failEnqueue?: boolean }): AuditJobQueue & {
  jobs: AuditJobPayload[];
} {
  const jobs: AuditJobPayload[] = [];
  return {
    jobs,
    enqueue: async (job) => {
      if (options?.failEnqueue) {
        throw new Error(`Redis ECONNREFUSED ${TEST_WEBHOOK_SECRET}`);
      }
      jobs.push(job);
    },
    dequeue: async () => jobs.shift() ?? null,
    length: async () => jobs.length,
  };
}

function createInMemoryWebhookDb(tokenEncryptionKey: string) {
  const now = new Date();
  const users = [
    {
      id: "user-1",
      encrypted_github_token: encryptSecret(
        "gho_super_secret_oauth_token_9999",
        tokenEncryptionKey,
      ),
    },
  ];

  const repositories = [
    {
      id: "repo-1",
      user_id: "user-1",
      github_repo_url: "https://github.com/ankit-0903/prodvet",
      owner: "ankit-0903",
      name: "prodvet",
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
  }> = [];

  const insertedFindings: unknown[][] = [];
  const auditLogEntries: Array<{ action: string; metadata: unknown }> = [];

  const executor: QueryExecutor = {
    query: async (text, params = []) => {
      if (
        text.includes("FROM repositories") &&
        text.includes("LOWER(owner) = LOWER($1) AND LOWER(name) = LOWER($2)")
      ) {
        const owner = String(params[0]).toLowerCase();
        const name = String(params[1]).toLowerCase();
        const rows = repositories.filter(
          (r) => r.owner.toLowerCase() === owner && r.name.toLowerCase() === name,
        );
        return { rows, rowCount: rows.length } as never;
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
        const run = {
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
        auditRuns.push(run);
        return { rows: [run], rowCount: 1 } as never;
      }

      if (text.includes("SET status = 'running'")) {
        const run = auditRuns.find(
          (a) => a.id === String(params[0]) && a.status === "queued",
        );
        if (run) {
          run.status = "running";
          run.started_at = new Date();
        }
        return { rows: run ? [run] : [], rowCount: run ? 1 : 0 } as never;
      }

      if (text.includes("SET status = 'completed'")) {
        const run = auditRuns.find((a) => a.id === String(params[0]));
        if (run) {
          run.status = "completed";
          run.commit_sha = params[1] ? String(params[1]) : null;
          run.risk_score = Number(params[2]);
          run.verdict = params[3] as typeof run.verdict;
          run.summary = String(params[4]);
          run.completed_at = new Date();
        }
        return { rows: run ? [run] : [], rowCount: run ? 1 : 0 } as never;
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

      if (text.includes("FROM users WHERE id = $1")) {
        const user = users.find((u) => u.id === String(params[0]));
        return {
          rows: user ? [{ encrypted_github_token: user.encrypted_github_token }] : [],
          rowCount: user ? 1 : 0,
        } as never;
      }

      if (text.includes("INSERT INTO findings")) {
        insertedFindings.push(params);
        return { rows: [], rowCount: 1 } as never;
      }

      if (text.includes("INSERT INTO audit_logs")) {
        auditLogEntries.push({
          action: String(params[1]),
          metadata: params[4] ? JSON.parse(String(params[4])) : {},
        });
        return { rows: [{ id: "log-1" }], rowCount: 1 } as never;
      }

      return { rows: [], rowCount: 0 } as never;
    },
  };

  const db = Object.assign(executor, {
    connect: async () => ({
      query: executor.query,
      release: () => undefined,
    }),
  });

  return { db, auditRuns, insertedFindings, auditLogEntries };
}

function makePullRequestPayload(overrides?: {
  action?: string;
  owner?: string;
  name?: string;
  pullNumber?: number;
  headSha?: string;
  headFullName?: string;
}) {
  const owner = overrides?.owner ?? "Ankit-0903";
  const name = overrides?.name ?? "ProdVet";
  const fullName = `${owner}/${name}`;
  return {
    action: overrides?.action ?? "opened",
    repository: {
      name,
      full_name: fullName,
      owner: { login: owner },
    },
    pull_request: {
      number: overrides?.pullNumber ?? 42,
      head: {
        sha: overrides?.headSha ?? "0123456789abcdef0123456789abcdef01234567",
        ref: "feat/security-fix",
        repo: {
          full_name: overrides?.headFullName ?? fullName,
        },
      },
    },
  };
}

describe("verifyGitHubWebhookSignature", () => {
  it("validates constant-time HMAC-SHA256 digests and rejects invalid inputs", () => {
    const body = Buffer.from('{"action":"opened"}', "utf8");
    const sig = signPayload(body, TEST_WEBHOOK_SECRET);

    expect(verifyGitHubWebhookSignature(body, sig, TEST_WEBHOOK_SECRET)).toBe(true);
    expect(
      verifyGitHubWebhookSignature(body, sig.toUpperCase(), TEST_WEBHOOK_SECRET),
    ).toBe(true);
    expect(verifyGitHubWebhookSignature(body, sig, "wrong-secret")).toBe(false);
    expect(
      verifyGitHubWebhookSignature(
        Buffer.from('{"action":"closed"}', "utf8"),
        sig,
        TEST_WEBHOOK_SECRET,
      ),
    ).toBe(false);
    expect(verifyGitHubWebhookSignature(body, undefined, TEST_WEBHOOK_SECRET)).toBe(
      false,
    );
    expect(verifyGitHubWebhookSignature(body, "sha1=deadbeef", TEST_WEBHOOK_SECRET)).toBe(
      false,
    );
    expect(verifyGitHubWebhookSignature(undefined, sig, TEST_WEBHOOK_SECRET)).toBe(false);
  });
});

describe("formatPrAuditComment & GitHubPrCommentClient", () => {
  it("formats redacted PR comments without leaking raw credentials or injection markup", () => {
    const comment = formatPrAuditComment({
      auditRunId: "audit-123",
      repositoryOwner: "ankit-0903",
      repositoryName: "prodvet",
      commitSha: "0123456789abcdef0123456789abcdef01234567",
      riskScore: 76,
      verdict: "rebuild_recommended",
      summary: "Found ghp_secretTokenValue123456 and Bearer superSecretToken123",
      findings: [
        {
          ruleId: "CFG_DEBUG",
          category: "config",
          severity: "medium",
          title: "Debug mode\n## Injected Heading",
          description: "Debug flag set",
          filePath: "src/settings.py",
          lineNumber: 4,
          evidenceRedacted: "DEBUG = True",
          remediation: "Set DEBUG = False",
        },
        {
          ruleId: "SEC_GH",
          category: "secrets",
          severity: "critical",
          title: "Leaked ghp_1234567890abcdef1234 token",
          description: "Hardcoded credential",
          filePath: "src/a`b/ghp_pathSecretToken123456.ts",
          lineNumber: 12,
          evidenceRedacted: 'TOKEN="RAW_DO_NOT_EMIT_IN_COMMENT"',
          remediation: "Move to env var",
        },
      ],
      appWebUrl: "https://prodvet.example.com/",
      maxTopFindings: 1,
    });

    expect(comment).toContain("## ProdVet Security Audit Summary");
    expect(comment).toContain("**76/100** (**Rebuild Recommended**)");
    expect(comment).toContain("| 1 | 0 | 1 | 0 | 2 |");
    expect(comment).toContain("Top Findings (1 of 2)");
    expect(comment).toContain("**[CRITICAL]**");
    expect(comment).toContain("``src/a`b/[REDACTED].ts:12``");
    expect(comment).not.toContain("ghp_pathSecretToken123456");
    expect(comment).toContain("...and 1 additional finding(s)");
    expect(comment).toContain("https://prodvet.example.com/audits/audit-123");
    expect(comment).not.toContain("ghp_secretTokenValue123456");
    expect(comment).not.toContain("superSecretToken123");
    expect(comment).not.toContain("ghp_1234567890abcdef1234");
    expect(comment).not.toContain("RAW_DO_NOT_EMIT_IN_COMMENT");
    expect(comment).not.toMatch(/^## Injected Heading/m);
  });

  it("preserves full filename and line number when redacting paths longer than 500 characters", () => {
    const deepDir = "nested-dir/".repeat(52);
    const longPath = `packages/${deepDir}ghp_longPathSecret123456/settings.py`;
    expect(longPath.length).toBeGreaterThan(550);

    const comment = formatPrAuditComment({
      auditRunId: "audit-long-path",
      repositoryOwner: "ankit-0903",
      repositoryName: "prodvet",
      commitSha: null,
      riskScore: 30,
      verdict: "fix_required",
      summary: "Scanned repository.",
      findings: [
        {
          ruleId: "CFG_SECRET_PATH",
          category: "secrets",
          severity: "high",
          title: "Secret-like directory name",
          description: "Path check",
          filePath: longPath,
          lineNumber: 12,
          evidenceRedacted: null,
          remediation: "Rename directory",
        },
      ],
    });

    expect(comment).toContain("[REDACTED]/settings.py:12");
    expect(comment).not.toContain("ghp_longPathSecret123456");
  });

  it("rejects invalid repository identifiers before issuing network requests", async () => {
    const client = createGitHubPrCommentClient();
    await expect(
      client.postPullRequestComment({
        owner: "../evil",
        repo: "prodvet",
        pullNumber: 1,
        body: "test",
        githubToken: "token-123",
      }),
    ).rejects.toThrow(/Invalid GitHub repository owner/);
  });
});

describe("POST /api/webhooks/github", () => {
  it("returns 503 when GITHUB_WEBHOOK_SECRET is not configured", async () => {
    const env = createTestEnv("");
    const { db } = createInMemoryWebhookDb(env.TOKEN_ENCRYPTION_KEY);
    const app = createApp(env, { db, auditQueue: createMemoryQueue() });

    const res = await request(app)
      .post("/api/webhooks/github")
      .set("X-GitHub-Event", "ping")
      .send({ zen: "keep it logically awesome" });

    expect(res.status).toBe(503);
    expect(res.body.error).toBe("webhook_unconfigured");
  });

  it("rejects missing or invalid X-Hub-Signature-256 signatures with 401", async () => {
    const env = createTestEnv();
    const { db } = createInMemoryWebhookDb(env.TOKEN_ENCRYPTION_KEY);
    const queue = createMemoryQueue();
    const app = createApp(env, { db, auditQueue: queue });

    const rawBody = JSON.stringify(makePullRequestPayload());
    const badRes = await request(app)
      .post("/api/webhooks/github")
      .set("Content-Type", "application/json")
      .set("X-GitHub-Event", "pull_request")
      .set("X-Hub-Signature-256", signPayload(rawBody, "wrong-secret"))
      .send(rawBody);

    expect(badRes.status).toBe(401);
    expect(badRes.body.error).toBe("invalid_signature");
    expect(queue.jobs).toHaveLength(0);
  });

  it("accepts signed ping and ignores unsupported events/actions without queuing scans", async () => {
    const env = createTestEnv();
    const { db } = createInMemoryWebhookDb(env.TOKEN_ENCRYPTION_KEY);
    const queue = createMemoryQueue();
    const app = createApp(env, { db, auditQueue: queue });

    const pingBody = JSON.stringify({ zen: "Design for failure." });
    const pingRes = await request(app)
      .post("/api/webhooks/github")
      .set("Content-Type", "application/json")
      .set("X-GitHub-Event", "ping")
      .set("X-Hub-Signature-256", signPayload(pingBody, TEST_WEBHOOK_SECRET))
      .send(pingBody);
    expect(pingRes.status).toBe(200);
    expect(pingRes.body.status).toBe("ok");

    const pushBody = JSON.stringify({ ref: "refs/heads/main" });
    const pushRes = await request(app)
      .post("/api/webhooks/github")
      .set("Content-Type", "application/json")
      .set("X-GitHub-Event", "push")
      .set("X-Hub-Signature-256", signPayload(pushBody, TEST_WEBHOOK_SECRET))
      .send(pushBody);
    expect(pushRes.status).toBe(200);
    expect(pushRes.body.reason).toBe("unsupported_event");

    const closedBody = JSON.stringify(makePullRequestPayload({ action: "closed" }));
    const closedRes = await request(app)
      .post("/api/webhooks/github")
      .set("Content-Type", "application/json")
      .set("X-GitHub-Event", "pull_request")
      .set("X-Hub-Signature-256", signPayload(closedBody, TEST_WEBHOOK_SECRET))
      .send(closedBody);
    expect(closedRes.status).toBe(200);
    expect(closedRes.body.reason).toBe("unsupported_action");
    expect(queue.jobs).toHaveLength(0);
  });

  it("ignores unconnected repositories and queues scans with PR metadata for connected pull requests", async () => {
    const env = createTestEnv();
    const { db, auditRuns, auditLogEntries } = createInMemoryWebhookDb(
      env.TOKEN_ENCRYPTION_KEY,
    );
    const queue = createMemoryQueue();
    const app = createApp(env, { db, auditQueue: queue });

    // Unconnected repository
    const unknownBody = JSON.stringify(
      makePullRequestPayload({ owner: "stranger", name: "other" }),
    );
    const unknownRes = await request(app)
      .post("/api/webhooks/github")
      .set("Content-Type", "application/json")
      .set("X-GitHub-Event", "pull_request")
      .set("X-Hub-Signature-256", signPayload(unknownBody, TEST_WEBHOOK_SECRET))
      .send(unknownBody);
    expect(unknownRes.status).toBe(200);
    expect(unknownRes.body.reason).toBe("repository_not_connected");
    expect(queue.jobs).toHaveLength(0);

    // Same-repo PR (synchronize) -> commit SHA ref
    const syncPayload = makePullRequestPayload({
      action: "synchronize",
      pullNumber: 19,
      headSha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    });
    const syncBody = JSON.stringify(syncPayload);
    const syncRes = await request(app)
      .post("/api/webhooks/github")
      .set("Content-Type", "application/json")
      .set("X-GitHub-Event", "pull_request")
      .set("X-Hub-Signature-256", signPayload(syncBody, TEST_WEBHOOK_SECRET))
      .send(syncBody);

    expect(syncRes.status).toBe(202);
    expect(syncRes.body.status).toBe("queued");
    expect(syncRes.body.pullNumber).toBe(19);
    expect(queue.jobs).toHaveLength(1);
    expect(queue.jobs[0]).toEqual({
      auditRunId: "audit-1",
      repositoryId: "repo-1",
      userId: "user-1",
      ref: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      prComment: {
        owner: "ankit-0903",
        repo: "prodvet",
        pullNumber: 19,
        commitSha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      },
    });

    // Fork PR (reopened) -> refs/pull/<number>/head ref
    const forkPayload = makePullRequestPayload({
      action: "reopened",
      pullNumber: 25,
      headFullName: "contributor/prodvet",
    });
    const forkBody = JSON.stringify(forkPayload);
    const forkRes = await request(app)
      .post("/api/webhooks/github")
      .set("Content-Type", "application/json")
      .set("X-GitHub-Event", "pull_request")
      .set("X-Hub-Signature-256", signPayload(forkBody, TEST_WEBHOOK_SECRET))
      .send(forkBody);

    expect(forkRes.status).toBe(202);
    expect(queue.jobs[1]?.ref).toBe("refs/pull/25/head");
    expect(auditRuns).toHaveLength(2);
    expect(auditLogEntries.map((entry) => entry.action)).toEqual([
      "webhook.pull_request",
      "webhook.pull_request",
    ]);
  });

  it("marks queued run failed cleanly without leaking webhook secrets when queue enqueue fails", async () => {
    const env = createTestEnv();
    const { db, auditRuns } = createInMemoryWebhookDb(env.TOKEN_ENCRYPTION_KEY);
    const queue = createMemoryQueue({ failEnqueue: true });
    const app = createApp(env, { db, auditQueue: queue });

    const rawBody = JSON.stringify(makePullRequestPayload());
    const res = await request(app)
      .post("/api/webhooks/github")
      .set("Content-Type", "application/json")
      .set("X-GitHub-Event", "pull_request")
      .set("X-Hub-Signature-256", signPayload(rawBody, TEST_WEBHOOK_SECRET))
      .send(rawBody);

    expect(res.status).toBe(503);
    expect(res.body.error).toBe("queue_unavailable");
    expect(auditRuns[0]?.status).toBe("failed");
    expect(auditRuns[0]?.summary).toContain("[REDACTED]");
    expect(auditRuns[0]?.summary).not.toContain(TEST_WEBHOOK_SECRET);
  });

  it("preserves leading and trailing whitespace in GITHUB_WEBHOOK_SECRET", async () => {
    const paddedSecret = "  padded-webhook-secret  ";
    const env = createTestEnv(paddedSecret);
    const { db } = createInMemoryWebhookDb(env.TOKEN_ENCRYPTION_KEY);
    const app = createApp(env, { db, auditQueue: createMemoryQueue() });

    const pingBody = JSON.stringify({ zen: "Keep whitespace intact." });
    const res = await request(app)
      .post("/api/webhooks/github")
      .set("Content-Type", "application/json")
      .set("X-GitHub-Event", "ping")
      .set("X-Hub-Signature-256", signPayload(pingBody, paddedSecret))
      .send(pingBody);

    expect(res.status).toBe(200);
    expect(res.body.status).toBe("ok");
  });
});

describe("GitHub OAuth scopes for PR comments", () => {
  it("requests repo scope so connected tokens can post PR comments", () => {
    const oauthClient = createGitHubOAuthClient(createTestEnv());
    const authUrl = new URL(oauthClient.buildAuthorizeUrl("state-123"));
    const scopes = (authUrl.searchParams.get("scope") ?? "").split(/\s+/);
    expect(scopes).toContain("read:user");
    expect(scopes).toContain("user:email");
    expect(scopes).toContain("repo");
  });
});

describe("processAuditJob PR comment delivery", () => {
  it("posts formatted PR comment on scan completion and keeps scan completed on comment failures", async () => {
    const env = createTestEnv();
    const { db, auditRuns, auditLogEntries } = createInMemoryWebhookDb(
      env.TOKEN_ENCRYPTION_KEY,
    );
    auditRuns.push({
      id: "audit-pr-1",
      repository_id: "repo-1",
      triggered_by: "user-1",
      commit_sha: null,
      status: "queued",
      risk_score: null,
      verdict: null,
      summary: null,
      started_at: null,
      completed_at: null,
      created_at: new Date(),
    });

    const postedComments: Array<{
      owner: string;
      repo: string;
      pullNumber: number;
      body: string;
    }> = [];
    const prCommentClient: GitHubPrCommentClient = {
      postPullRequestComment: async (input) => {
        postedComments.push({
          owner: input.owner,
          repo: input.repo,
          pullNumber: input.pullNumber,
          body: input.body,
        });
        return {
          id: 901,
          htmlUrl: "https://github.com/ankit-0903/prodvet/pull/42#issuecomment-901",
        };
      },
    };

    const scannerClient: ScannerClient = {
      scanRepository: async () => ({
        owner: "ankit-0903",
        repo: "prodvet",
        ref: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        commitSha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        filesScanned: 12,
        riskScore: 42,
        verdict: "fix_required",
        summary: "Scanned 12 files: 1 high issue found.",
        findings: [
          {
            ruleId: "AUTH_MISSING_GUARD",
            category: "auth",
            severity: "high",
            title: "Missing route auth guard",
            description: "Handler modifies state without auth middleware",
            filePath: "src/routes/items.ts",
            lineNumber: 33,
            evidenceRedacted: "router.post('/items', ...)",
            remediation: "Attach requireAuth middleware",
          },
        ],
      }),
    };

    const outcome = await processAuditJob(
      {
        db,
        scannerClient,
        tokenEncryptionKey: env.TOKEN_ENCRYPTION_KEY,
        prCommentClient,
        appWebUrl: env.APP_WEB_URL,
      },
      {
        auditRunId: "audit-pr-1",
        repositoryId: "repo-1",
        userId: "user-1",
        ref: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        prComment: {
          owner: "ankit-0903",
          repo: "prodvet",
          pullNumber: 42,
        },
      },
    );

    expect(outcome).toEqual({ status: "completed", findingCount: 1 });
    expect(postedComments).toHaveLength(1);
    expect(postedComments[0]?.pullNumber).toBe(42);
    expect(postedComments[0]?.body).toContain("**42/100** (**Fix Required**)");
    expect(postedComments[0]?.body).toContain("Missing route auth guard");
    expect(postedComments[0]?.body).not.toContain("gho_super_secret_oauth_token_9999");
    expect(auditLogEntries.map((e) => e.action)).toContain("pr_comment.posted");

    // Verify comment post failure never rolls back completed scan and scrubs secret tokens
    auditRuns.push({
      id: "audit-pr-2",
      repository_id: "repo-1",
      triggered_by: "user-1",
      commit_sha: null,
      status: "queued",
      risk_score: null,
      verdict: null,
      summary: null,
      started_at: null,
      completed_at: null,
      created_at: new Date(),
    });
    const failingCommentClient: GitHubPrCommentClient = {
      postPullRequestComment: async () => {
        throw new Error("GitHub API error for token gho_super_secret_oauth_token_9999");
      },
    };

    const failOutcome = await processAuditJob(
      {
        db,
        scannerClient,
        tokenEncryptionKey: env.TOKEN_ENCRYPTION_KEY,
        prCommentClient: failingCommentClient,
      },
      {
        auditRunId: "audit-pr-2",
        repositoryId: "repo-1",
        userId: "user-1",
        ref: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        prComment: {
          owner: "ankit-0903",
          repo: "prodvet",
          pullNumber: 43,
        },
      },
    );

    expect(failOutcome).toEqual({ status: "completed", findingCount: 1 });
    expect(auditRuns[1]?.status).toBe("completed");
    const commentFailLog = auditLogEntries.find((e) => e.action === "pr_comment.failed");
    expect(commentFailLog).toBeDefined();
    expect(JSON.stringify(commentFailLog?.metadata)).not.toContain(
      "gho_super_secret_oauth_token_9999",
    );

    // Verify mutable ref (refs/pull/44/head) does not fall back to stale prComment.commitSha when scanner omits commitSha
    auditRuns.push({
      id: "audit-pr-3",
      repository_id: "repo-1",
      triggered_by: "user-1",
      commit_sha: null,
      status: "queued",
      risk_score: null,
      verdict: null,
      summary: null,
      started_at: null,
      completed_at: null,
      created_at: new Date(),
    });
    const mutableComments: string[] = [];
    const mutableCommentClient: GitHubPrCommentClient = {
      postPullRequestComment: async (input) => {
        mutableComments.push(input.body);
        return {
          id: 902,
          htmlUrl: "https://github.com/ankit-0903/prodvet/pull/44#issuecomment-902",
        };
      },
    };
    const mutableScannerClient: ScannerClient = {
      scanRepository: async () => ({
        owner: "ankit-0903",
        repo: "prodvet",
        ref: "refs/pull/44/head",
        commitSha: null,
        filesScanned: 4,
        riskScore: 0,
        verdict: "production_ready",
        summary: "Clean scan",
        findings: [],
      }),
    };

    const mutableOutcome = await processAuditJob(
      {
        db,
        scannerClient: mutableScannerClient,
        tokenEncryptionKey: env.TOKEN_ENCRYPTION_KEY,
        prCommentClient: mutableCommentClient,
      },
      {
        auditRunId: "audit-pr-3",
        repositoryId: "repo-1",
        userId: "user-1",
        ref: "refs/pull/44/head",
        prComment: {
          owner: "ankit-0903",
          repo: "prodvet",
          pullNumber: 44,
          commitSha: "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        },
      },
    );

    expect(mutableOutcome).toEqual({ status: "completed", findingCount: 0 });
    expect(mutableComments[0]).toContain("**Commit:** N/A");
    expect(mutableComments[0]).not.toContain("deadbeef");
  });
});
