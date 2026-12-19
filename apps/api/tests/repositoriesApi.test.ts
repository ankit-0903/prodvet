import request, { type Response } from "supertest";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { loadEnv } from "../src/config/env.js";
import type { QueryExecutor } from "../src/db/pool.js";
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

function createInMemoryReposDb(options?: { failAuditLog?: boolean }) {
  const rows: Array<{
    id: string;
    user_id: string;
    github_repo_url: string;
    owner: string;
    name: string;
    default_branch: string;
    created_at: Date;
  }> = [];
  const auditActions: string[] = [];

  const db: QueryExecutor = {
    query: async (text, params = []) => {
      if (text.includes("INSERT INTO repositories")) {
        const userId = String(params[0]);
        const url = String(params[1]);
        const owner = String(params[2]);
        const name = String(params[3]);
        const explicitBranch = (params[4] as string | null) ?? null;

        const existing = rows.find(
          (r) => r.user_id === userId && r.owner === owner && r.name === name,
        );
        if (existing) {
          existing.github_repo_url = url;
          if (explicitBranch !== null) {
            existing.default_branch = explicitBranch;
          }
          return { rows: [existing], rowCount: 1 } as never;
        }

        const created = {
          id: `repo-${rows.length + 1}`,
          user_id: userId,
          github_repo_url: url,
          owner,
          name,
          default_branch: explicitBranch ?? "main",
          created_at: new Date(),
        };
        rows.unshift(created);
        return { rows: [created], rowCount: 1 } as never;
      }

      if (text.includes("FROM repositories") && text.includes("WHERE user_id = $1")) {
        const userId = String(params[0]);
        return {
          rows: rows.filter((r) => r.user_id === userId),
          rowCount: rows.filter((r) => r.user_id === userId).length,
        } as never;
      }

      if (text.includes("INSERT INTO audit_logs")) {
        if (options?.failAuditLog) {
          throw new Error("audit log write failed");
        }
        auditActions.push(String(params[1]));
        return {
          rows: [
            {
              id: "audit-1",
              actor_user_id: params[0],
              action: params[1],
              resource_type: params[2],
              resource_id: params[3],
              metadata: JSON.parse(String(params[4] ?? "{}")),
              created_at: new Date(),
            },
          ],
          rowCount: 1,
        } as never;
      }

      return { rows: [], rowCount: 0 } as never;
    },
  };

  return { db, auditActions };
}

describe("GET & POST /api/repositories", () => {
  it("returns 401 before CSRF check when unauthenticated, and 403 without CSRF when authenticated", async () => {
    const env = createTestEnv();
    const { db } = createInMemoryReposDb();
    const app = createApp(env, { db });

    const getRes = await request(app).get("/api/repositories");
    expect(getRes.status).toBe(401);

    // Unauthenticated POST without CSRF must still return 401 (not 403)
    const unauthPostRes = await request(app)
      .post("/api/repositories")
      .send({ githubRepoUrl: "https://github.com/ankit-0903/prodvet" });
    expect(unauthPostRes.status).toBe(401);

    // Authenticated POST without CSRF must return 403
    const token = signSessionToken(
      { id: "user-a", githubId: 101, username: "alice" },
      env.JWT_SECRET,
    );
    const noCsrfPostRes = await request(app)
      .post("/api/repositories")
      .set("Cookie", `${SESSION_COOKIE_NAME}=${token}`)
      .send({ githubRepoUrl: "https://github.com/ankit-0903/prodvet" });
    expect(noCsrfPostRes.status).toBe(403);
    expect(noCsrfPostRes.body.error).toBe("invalid_csrf_token");
  });

  it("normalizes case, preserves branch on re-registration, isolates tenants, and tolerates audit errors", async () => {
    const env = createTestEnv();
    const { db, auditActions } = createInMemoryReposDb();
    const app = createApp(env, { db });

    const tokenA = signSessionToken(
      { id: "user-a", githubId: 101, username: "alice" },
      env.JWT_SECRET,
    );
    const tokenB = signSessionToken(
      { id: "user-b", githubId: 202, username: "bob" },
      env.JWT_SECRET,
    );

    const cookieA = `${SESSION_COOKIE_NAME}=${tokenA}`;
    const csrfResA = await request(app).get("/api/auth/csrf").set("Cookie", cookieA);
    const csrfCookieA = extractCookiePair(csrfResA, "prodvet_csrf");
    const csrfTokenA = String(csrfResA.body.csrfToken);

    const badUrlRes = await request(app)
      .post("/api/repositories")
      .set("Cookie", [cookieA, csrfCookieA])
      .set("x-csrf-token", csrfTokenA)
      .send({ githubRepoUrl: "https://github.com/ankit-0903/prodvet/../other" });
    expect(badUrlRes.status).toBe(400);
    expect(badUrlRes.body.error).toBe("invalid_github_url");

    const createRes = await request(app)
      .post("/api/repositories")
      .set("Cookie", [cookieA, csrfCookieA])
      .set("x-csrf-token", csrfTokenA)
      .send({
        githubRepoUrl: "https://github.com/Ankit-0903/ProdVet.git/",
        defaultBranch: "develop",
      });
    expect(createRes.status).toBe(201);
    expect(createRes.body.repository).toMatchObject({
      owner: "ankit-0903",
      name: "prodvet",
      githubRepoUrl: "https://github.com/ankit-0903/prodvet",
      defaultBranch: "develop",
      userId: "user-a",
    });

    // Re-registering same repo with different casing & omitted defaultBranch keeps "develop"
    const reRegisterRes = await request(app)
      .post("/api/repositories")
      .set("Cookie", [cookieA, csrfCookieA])
      .set("x-csrf-token", csrfTokenA)
      .send({ githubRepoUrl: "https://github.com/ankit-0903/prodvet" });
    expect(reRegisterRes.status).toBe(201);
    expect(reRegisterRes.body.repository.defaultBranch).toBe("develop");

    const listA = await request(app).get("/api/repositories").set("Cookie", cookieA);
    expect(listA.status).toBe(200);
    expect(listA.body.repositories).toHaveLength(1);

    const listB = await request(app)
      .get("/api/repositories")
      .set("Cookie", `${SESSION_COOKIE_NAME}=${tokenB}`);
    expect(listB.status).toBe(200);
    expect(listB.body.repositories).toHaveLength(0);
    expect(auditActions).toEqual(["repository.registered", "repository.registered"]);

    // Tolerate audit log failures after DB upsert succeeds
    const { db: auditFailDb } = createInMemoryReposDb({ failAuditLog: true });
    const resilientApp = createApp(env, { db: auditFailDb });
    const resilientRes = await request(resilientApp)
      .post("/api/repositories")
      .set("Cookie", [cookieA, csrfCookieA])
      .set("x-csrf-token", csrfTokenA)
      .send({ githubRepoUrl: "https://github.com/ankit-0903/prodvet" });
    expect(resilientRes.status).toBe(201);
    expect(resilientRes.body.repository.name).toBe("prodvet");
  });
});
