import request from "supertest";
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

function createInMemoryAuthDb() {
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
        const found = usersById.get(String(params[0]));
        return { rows: found ? [found] : [], rowCount: found ? 1 : 0 } as never;
      }

      if (text.includes("INSERT INTO audit_logs")) {
        const now = new Date();
        auditLogs.push({
          actorUserId: (params[0] as string | null) ?? null,
          action: String(params[1]),
        });
        return {
          rows: [
            {
              id: "22222222-2222-4222-8222-222222222222",
              actor_user_id: params[0] ?? null,
              action: params[1],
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

  it("rejects callback with 400 when OAuth state is missing or mismatched", async () => {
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

    const mismatchRes = await request(app)
      .get("/api/auth/github/callback?code=abc&state=wrong-state")
      .set("Cookie", "prodvet_oauth_state=expected-state");
    expect(mismatchRes.status).toBe(400);
    expect(mismatchRes.body.error).toBe("invalid_oauth_state");
  });

  it("completes OAuth callback, encrypts token, authenticates /me, and logs out", async () => {
    const env = createTestEnv();
    const { db, usersById, auditLogs } = createInMemoryAuthDb();
    const app = createApp(env, {
      db,
      githubOAuth: createStubGitHubOAuth(),
    });
    const agent = request.agent(app);

    const startRes = await agent.get("/api/auth/github");
    expect(startRes.status).toBe(302);
    const location = startRes.headers.location as string;
    const state = new URL(location).searchParams.get("state");
    expect(state).toBeTruthy();

    const callbackRes = await agent.get(
      `/api/auth/github/callback?code=valid-code&state=${state}`,
    );
    expect(callbackRes.status).toBe(302);
    expect(callbackRes.headers.location).toBe("http://localhost:3000/dashboard");

    const setCookies = callbackRes.headers["set-cookie"] as unknown as string[];
    const sessionCookie = setCookies.find((c) => c.startsWith("prodvet_session="));
    expect(sessionCookie).toContain("HttpOnly");
    expect(sessionCookie).toContain("SameSite=Lax");

    const storedUser = usersById.get("11111111-1111-4111-8111-111111111111");
    expect(storedUser?.encrypted_github_token).toBeTruthy();
    expect(storedUser?.encrypted_github_token).not.toContain("gho_live_secret_token_999");
    expect(
      decryptSecret(storedUser!.encrypted_github_token!, env.TOKEN_ENCRYPTION_KEY),
    ).toBe("gho_live_secret_token_999");

    const meRes = await agent.get("/api/auth/me");
    expect(meRes.status).toBe(200);
    expect(meRes.body.user).toMatchObject({
      id: "11111111-1111-4111-8111-111111111111",
      githubId: 116156711,
      username: "ankit-0903",
      email: "ankit@example.com",
    });
    expect(JSON.stringify(meRes.body)).not.toContain("gho_live_secret_token_999");
    expect(JSON.stringify(meRes.body)).not.toContain("encrypted_github_token");

    const logoutRes = await agent.post("/api/auth/logout");
    expect(logoutRes.status).toBe(200);
    expect(logoutRes.body).toEqual({ ok: true });

    const afterLogoutMe = await agent.get("/api/auth/me");
    expect(afterLogoutMe.status).toBe(401);

    expect(auditLogs.map((entry) => entry.action)).toEqual(["auth.login", "auth.logout"]);
  });
});
