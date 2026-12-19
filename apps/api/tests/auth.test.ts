import request, { type Response } from "supertest";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { loadEnv } from "../src/config/env.js";
import type { QueryExecutor } from "../src/db/pool.js";
import type { GitHubOAuthClient } from "../src/services/githubOAuth.js";
import { decryptSecret } from "../src/utils/crypto.js";

function createTestEnv() {
  return loadEnv({
    NODE_ENV: "test",
    APP_WEB_URL: "http://localhost:3000",
    JWT_SECRET: "test-jwt-secret-minimum-16-chars",
    TOKEN_ENCRYPTION_KEY: "test-encryption-key-minimum-16-chars",
    GITHUB_CLIENT_ID: "gh-client-id",
    GITHUB_CLIENT_SECRET: "gh-client-secret",
    GITHUB_CALLBACK_URL: "http://localhost:4000/api/auth/github/callback",
  });
}

function getSetCookies(res: Response): string[] {
  const header = res.headers["set-cookie"];
  if (!header) return [];
  return Array.isArray(header) ? header : [String(header)];
}

function extractCookiePair(res: Response, name: string): string {
  const match = getSetCookies(res).find((entry) => entry.startsWith(`${name}=`));
  if (!match) {
    throw new Error(`Missing Set-Cookie for ${name}`);
  }
  return match.split(";")[0];
}

function createInMemoryAuthDb(options?: {
  failFindUser?: boolean;
  failLogoutAudit?: boolean;
}) {
  const usersById = new Map<
    string,
    {
      id: string;
      github_id: number;
      username: string;
      email: string | null;
      avatar_url: string | null;
      encrypted_github_token: string | null;
      created_at: Date;
      updated_at: Date;
    }
  >();
  const auditLogs: Array<{ action: string; actorUserId: string | null }> = [];

  const db: QueryExecutor = {
    query: async (text, params = []) => {
      if (text.includes("INSERT INTO users")) {
        const now = new Date();
        const record = {
          id: "11111111-1111-4111-8111-111111111111",
          github_id: Number(params[0]),
          username: String(params[1]),
          email: (params[2] as string | null) ?? null,
          avatar_url: (params[3] as string | null) ?? null,
          encrypted_github_token: (params[4] as string | null) ?? null,
          created_at: now,
          updated_at: now,
        };
        usersById.set(record.id, record);
        return { rows: [record], rowCount: 1 } as never;
      }

      if (text.includes("FROM users WHERE id = $1")) {
        if (options?.failFindUser) {
          throw new Error("DB connection lost");
        }
        const found = usersById.get(String(params[0]));
        return { rows: found ? [found] : [], rowCount: found ? 1 : 0 } as never;
      }

      if (text.includes("INSERT INTO audit_logs")) {
        const action = String(params[1]);
        if (options?.failLogoutAudit && action === "auth.logout") {
          throw new Error("Audit insert failed");
        }
        const now = new Date();
        auditLogs.push({
          actorUserId: (params[0] as string | null) ?? null,
          action,
        });
        return {
          rows: [
            {
              id: "22222222-2222-4222-8222-222222222222",
              actor_user_id: params[0] ?? null,
              action,
              resource_type: params[2],
              resource_id: params[3] ?? null,
              metadata: JSON.parse(String(params[4] ?? "{}")),
              created_at: now,
            },
          ],
          rowCount: 1,
        } as never;
      }

      return { rows: [], rowCount: 0 } as never;
    },
  };

  return { db, usersById, auditLogs };
}

function createStubGitHubOAuth(): GitHubOAuthClient {
  return {
    buildAuthorizeUrl(state: string) {
      return `https://github.com/login/oauth/authorize?client_id=gh-client-id&state=${state}`;
    },
    async exchangeCodeForToken() {
      return "gho_live_secret_token_999";
    },
    async fetchUserProfile() {
      return {
        githubId: 116156711,
        username: "ankit-0903",
        email: "ankit@example.com",
        avatarUrl: "https://avatars.githubusercontent.com/u/116156711",
      };
    },
  };
}

describe("GitHub OAuth & session routes", () => {
  it("returns 401 on GET /api/auth/me when unauthenticated", async () => {
    const { db } = createInMemoryAuthDb();
    const app = createApp(createTestEnv(), { db });

    const res = await request(app).get("/api/auth/me");
    expect(res.status).toBe(401);
    expect(res.body.error).toBe("unauthorized");
  });

  it("returns 503 on GET /api/auth/github when OAuth credentials are unset", async () => {
    const { db } = createInMemoryAuthDb();
    const env = loadEnv({ NODE_ENV: "test" });
    const app = createApp(env, { db });

    const res = await request(app).get("/api/auth/github");
    expect(res.status).toBe(503);
    expect(res.body.error).toBe("oauth_unconfigured");
  });

  it("rejects callback with 400 for missing or unsigned OAuth state", async () => {
    const { db } = createInMemoryAuthDb();
    const app = createApp(createTestEnv(), {
      db,
      githubOAuth: createStubGitHubOAuth(),
    });

    const missingStateRes = await request(app).get(
      "/api/auth/github/callback?code=abc&state=forged",
    );
    expect(missingStateRes.status).toBe(400);
    expect(missingStateRes.body.error).toBe("invalid_oauth_state");

    const unsignedMatchRes = await request(app)
      .get("/api/auth/github/callback?code=abc&state=unsigned-state")
      .set("Cookie", "prodvet_oauth_state=unsigned-state");
    expect(unsignedMatchRes.status).toBe(400);
    expect(unsignedMatchRes.body.error).toBe("invalid_oauth_state");
  });

  it("completes signed OAuth flow, enforces CSRF on logout, and clears session", async () => {
    const env = createTestEnv();
    const { db, usersById, auditLogs } = createInMemoryAuthDb();
    const app = createApp(env, {
      db,
      githubOAuth: createStubGitHubOAuth(),
    });

    const startRes = await request(app).get("/api/auth/github");
    expect(startRes.status).toBe(302);

    const stateSetCookie = getSetCookies(startRes).find((c) =>
      c.startsWith("prodvet_oauth_state="),
    );
    expect(stateSetCookie).toContain("HttpOnly");
    expect(stateSetCookie).toContain("Secure");
    expect(stateSetCookie).toContain("SameSite=Lax");

    const stateCookiePair = extractCookiePair(startRes, "prodvet_oauth_state");
    const state = new URL(String(startRes.headers.location)).searchParams.get("state");
    expect(state).toBeTruthy();

    const callbackRes = await request(app)
      .get(`/api/auth/github/callback?code=valid-code&state=${state}`)
      .set("Cookie", stateCookiePair);
    expect(callbackRes.status).toBe(302);
    expect(callbackRes.headers.location).toBe("http://localhost:3000/dashboard");

    const sessionSetCookie = getSetCookies(callbackRes).find((c) =>
      c.startsWith("prodvet_session="),
    );
    expect(sessionSetCookie).toContain("HttpOnly");
    expect(sessionSetCookie).toContain("Secure");
    expect(sessionSetCookie).toContain("SameSite=Lax");
    const sessionCookiePair = extractCookiePair(callbackRes, "prodvet_session");

    const storedUser = usersById.get("11111111-1111-4111-8111-111111111111");
    expect(storedUser?.encrypted_github_token).toBeTruthy();
    expect(storedUser?.encrypted_github_token).not.toContain("gho_live_secret_token_999");
    expect(
      decryptSecret(storedUser!.encrypted_github_token!, env.TOKEN_ENCRYPTION_KEY),
    ).toBe("gho_live_secret_token_999");

    const meRes = await request(app).get("/api/auth/me").set("Cookie", sessionCookiePair);
    expect(meRes.status).toBe(200);
    expect(meRes.body.user).toMatchObject({
      id: "11111111-1111-4111-8111-111111111111",
      githubId: 116156711,
      username: "ankit-0903",
      email: "ankit@example.com",
    });
    expect(JSON.stringify(meRes.body)).not.toContain("gho_live_secret_token_999");
    expect(JSON.stringify(meRes.body)).not.toContain("encrypted_github_token");

    const csrfRejectedLogout = await request(app)
      .post("/api/auth/logout")
      .set("Cookie", sessionCookiePair);
    expect(csrfRejectedLogout.status).toBe(403);
    expect(csrfRejectedLogout.body.error).toBe("invalid_csrf_token");

    const csrfRes = await request(app)
      .get("/api/auth/csrf")
      .set("Cookie", sessionCookiePair);
    expect(csrfRes.status).toBe(200);
    const csrfCookiePair = extractCookiePair(csrfRes, "prodvet_csrf");
    const csrfToken = String(csrfRes.body.csrfToken);

    const logoutRes = await request(app)
      .post("/api/auth/logout")
      .set("Cookie", [sessionCookiePair, csrfCookiePair])
      .set("x-csrf-token", csrfToken);
    expect(logoutRes.status).toBe(200);
    expect(logoutRes.body).toEqual({ ok: true });
    expect(extractCookiePair(logoutRes, "prodvet_session")).toBe("prodvet_session=");

    expect(auditLogs.map((entry) => entry.action)).toEqual(["auth.login", "auth.logout"]);
  });

  it("handles DB rejections safely in /me and /logout", async () => {
    const env = createTestEnv();
    const { db } = createInMemoryAuthDb({
      failFindUser: true,
      failLogoutAudit: true,
    });
    const app = createApp(env, {
      db,
      githubOAuth: createStubGitHubOAuth(),
    });

    const startRes = await request(app).get("/api/auth/github");
    const state = new URL(String(startRes.headers.location)).searchParams.get("state");
    const callbackRes = await request(app)
      .get(`/api/auth/github/callback?code=valid&state=${state}`)
      .set("Cookie", extractCookiePair(startRes, "prodvet_oauth_state"));
    const sessionCookiePair = extractCookiePair(callbackRes, "prodvet_session");

    const meErrRes = await request(app)
      .get("/api/auth/me")
      .set("Cookie", sessionCookiePair);
    expect(meErrRes.status).toBe(500);
    expect(meErrRes.body).toEqual({
      error: "internal_server_error",
      message: "An unexpected error occurred",
    });

    const csrfRes = await request(app)
      .get("/api/auth/csrf")
      .set("Cookie", sessionCookiePair);
    const logoutRes = await request(app)
      .post("/api/auth/logout")
      .set("Cookie", [sessionCookiePair, extractCookiePair(csrfRes, "prodvet_csrf")])
      .set("x-csrf-token", String(csrfRes.body.csrfToken));
    expect(logoutRes.status).toBe(200);
    expect(logoutRes.body).toEqual({ ok: true });
    expect(extractCookiePair(logoutRes, "prodvet_session")).toBe("prodvet_session=");
  });
});
