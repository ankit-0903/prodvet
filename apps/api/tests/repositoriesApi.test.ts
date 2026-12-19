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

function createInMemoryReposDb() {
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
        const defaultBranch = String(params[4]);

        const existing = rows.find(
          (r) => r.user_id === userId && r.owner === owner && r.name === name,
        );
        if (existing) {
          existing.github_repo_url = url;
          existing.default_branch = defaultBranch;
          return { rows: [existing], rowCount: 1 } as never;
        }

        const created = {
          id: `repo-${rows.length + 1}`,
          user_id: userId,
          github_repo_url: url,
          owner,
          name,
          default_branch: defaultBranch,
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
  it("returns 401 when unauthenticated", async () => {
    const env = createTestEnv();
    const { db } = createInMemoryReposDb();
    const app = createApp(env, { db });

    const getRes = await request(app).get("/api/repositories");
    expect(getRes.status).toBe(401);

    const csrfRes = await request(app).get("/api/auth/csrf");
    const csrfCookie = extractCookiePair(csrfRes, "prodvet_csrf");
    const postRes = await request(app)
      .post("/api/repositories")
      .set("Cookie", csrfCookie)
      .set("x-csrf-token", String(csrfRes.body.csrfToken))
      .send({ githubRepoUrl: "https://github.com/ankit-0903/prodvet" });
    expect(postRes.status).toBe(401);
  });

  it("registers valid repos, rejects malformed URLs, and isolates tenants", async () => {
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
      .send({ githubRepoUrl: "https://gitlab.com/not/github" });
    expect(badUrlRes.status).toBe(400);
    expect(badUrlRes.body.error).toBe("invalid_github_url");

    const createRes = await request(app)
      .post("/api/repositories")
      .set("Cookie", [cookieA, csrfCookieA])
      .set("x-csrf-token", csrfTokenA)
      .send({ githubRepoUrl: "https://github.com/ankit-0903/prodvet.git/" });
    expect(createRes.status).toBe(201);
    expect(createRes.body.repository).toMatchObject({
      owner: "ankit-0903",
      name: "prodvet",
      githubRepoUrl: "https://github.com/ankit-0903/prodvet",
      defaultBranch: "main",
      userId: "user-a",
    });

    const listA = await request(app).get("/api/repositories").set("Cookie", cookieA);
    expect(listA.status).toBe(200);
    expect(listA.body.repositories).toHaveLength(1);

    const listB = await request(app)
      .get("/api/repositories")
      .set("Cookie", `${SESSION_COOKIE_NAME}=${tokenB}`);
    expect(listB.status).toBe(200);
    expect(listB.body.repositories).toHaveLength(0);

    expect(auditActions).toEqual(["repository.registered"]);
  });
});
