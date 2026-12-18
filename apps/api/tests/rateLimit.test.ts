import express from "express";
import request from "supertest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createApp } from "../src/app.js";
import { loadEnv } from "../src/config/env.js";
import type { QueryExecutor } from "../src/db/pool.js";
import { createRedisClient, type RedisExecutor } from "../src/db/redis.js";
import {
  createRateLimiter,
  keyByUserOrIp,
  RedisSlidingWindowStore,
  SLIDING_WINDOW_INCREMENT_LUA,
} from "../src/middleware/rateLimit.js";
import { SESSION_COOKIE_NAME, signSessionToken } from "../src/utils/jwt.js";

/**
 * In-memory sorted-set simulator matching SLIDING_WINDOW_INCREMENT_LUA semantics.
 */
function createInMemorySlidingWindowRedis(): {
  redis: RedisExecutor;
  evalCalls: Array<{ script: string; args: Array<string | number> }>;
} {
  const sortedSets = new Map<string, Array<{ score: number; member: string }>>();
  const evalCalls: Array<{ script: string; args: Array<string | number> }> = [];

  const redis: RedisExecutor = {
    ping: async () => "PONG",
    del: async (...keys) => {
      let deleted = 0;
      for (const k of keys) {
        if (sortedSets.delete(k)) deleted += 1;
      }
      return deleted;
    },
    quit: async () => "OK",
    eval: async (script, _numkeys, ...args) => {
      evalCalls.push({ script, args });
      const key = String(args[0]);

      if (script === SLIDING_WINDOW_INCREMENT_LUA) {
        const now = Number(args[1]);
        const windowMs = Number(args[2]);
        const member = String(args[3]);
        const limit = Number(args[4]);
        const windowStart = now - windowMs;

        const active = (sortedSets.get(key) ?? []).filter(
          (entry) => entry.score > windowStart,
        );

        if (active.length < limit) {
          active.push({ score: now, member });
          active.sort((a, b) => a.score - b.score);
          sortedSets.set(key, active);

          const oldestScore = active[0]?.score ?? now;
          return [active.length, oldestScore + windowMs];
        }

        sortedSets.set(key, active);
        const releaseIdx = active.length - limit;
        const releaseScore = active[releaseIdx]?.score ?? now;
        return [active.length + 1, releaseScore + windowMs];
      }

      const existing = sortedSets.get(key) ?? [];
      existing.pop();
      sortedSets.set(key, existing);
      return 1;
    },
  };

  return { redis, evalCalls };
}

describe("createRedisClient", () => {
  it("configures bounded connect and command timeouts", async () => {
    const client = createRedisClient("redis://localhost:6379");
    expect(client.options.connectTimeout).toBe(5_000);
    expect(client.options.commandTimeout).toBe(3_000);
    expect(client.options.maxRetriesPerRequest).toBe(2);
    client.disconnect();
  });
});

describe("RedisSlidingWindowStore", () => {
  it("invokes atomic Lua script with limit, excludes rejected hits, and resets keys", async () => {
    let clock = 1_000_000;
    const { redis, evalCalls } = createInMemorySlidingWindowRedis();
    const store = new RedisSlidingWindowStore({
      redis,
      prefix: "test:rl:",
      now: () => clock,
    });
    store.init({ windowMs: 10_000, limit: 2 } as never);

    const first = await store.increment("ip:1.2.3.4");
    expect(first.totalHits).toBe(1);
    expect(first.resetTime?.getTime()).toBe(1_010_000);
    expect(evalCalls[0]?.args.slice(0, 3)).toEqual([
      "test:rl:ip:1.2.3.4",
      1_000_000,
      10_000,
    ]);
    expect(evalCalls[0]?.args[4]).toBe(2);

    clock += 2_000;
    const second = await store.increment("ip:1.2.3.4");
    expect(second.totalHits).toBe(2);
    expect(second.resetTime?.getTime()).toBe(1_010_000);

    // Rejected hit does NOT get added to sorted set
    clock += 1_000;
    const rejected = await store.increment("ip:1.2.3.4");
    expect(rejected.totalHits).toBe(3);
    expect(rejected.resetTime?.getTime()).toBe(1_010_000);

    // Retrying right after first hit expires (1_010_000) succeeds immediately
    clock = 1_010_000;
    const recovered = await store.increment("ip:1.2.3.4");
    expect(recovered.totalHits).toBe(2);
    expect(recovered.resetTime?.getTime()).toBe(1_012_000);

    await store.resetKey("ip:1.2.3.4");
    const afterReset = await store.increment("ip:1.2.3.4");
    expect(afterReset.totalHits).toBe(1);
  });
});

afterEach(() => {
  vi.useRealTimers();
});

describe("createRateLimiter middleware", () => {
  it("recovers capacity when retrying staggered requests at the advertised deadline", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-01-01T00:00:00.000Z"));
    const { redis } = createInMemorySlidingWindowRedis();
    const app = express();

    app.use(
      "/limited",
      createRateLimiter({
        redis,
        prefix: "test:api:",
        windowMs: 60_000,
        limit: 2,
        message: "Quota exceeded",
      }),
    );
    app.get("/limited", (_req, res) => {
      res.status(200).json({ ok: true });
    });

    // t=0s: hit 1 succeeds
    const r1 = await request(app).get("/limited");
    expect(r1.status).toBe(200);
    expect(r1.headers["x-ratelimit-limit"]).toBe("2");
    expect(r1.headers["x-ratelimit-remaining"]).toBe("1");

    // t=10s: hit 2 succeeds
    vi.advanceTimersByTime(10_000);
    const r2 = await request(app).get("/limited");
    expect(r2.status).toBe(200);
    expect(r2.headers["x-ratelimit-remaining"]).toBe("0");

    // t=20s: hit 3 is rejected with Retry-After: 40s until t=60s
    vi.advanceTimersByTime(10_000);
    const r3 = await request(app).get("/limited");
    expect(r3.status).toBe(429);
    expect(Number(r3.headers["retry-after"])).toBe(40);
    expect(r3.body).toEqual({
      error: "rate_limited",
      message: "Quota exceeded",
    });

    // t=60s (advertised Retry-After deadline): first hit expired, rejected hit was excluded -> succeeds
    vi.advanceTimersByTime(Number(r3.headers["retry-after"]) * 1000);
    const r4 = await request(app).get("/limited");
    expect(r4.status).toBe(200);
    expect(r4.headers["x-ratelimit-remaining"]).toBe("0");
  });

  it("extracts verified session identity in /api/auth routes before applying rate limiter", async () => {
    const env = loadEnv({
      NODE_ENV: "test",
      JWT_SECRET: "test-jwt-secret-minimum-16-chars",
      TOKEN_ENCRYPTION_KEY: "test-encryption-key-minimum-16-chars",
    });
    const { redis, evalCalls } = createInMemorySlidingWindowRedis();
    const db: QueryExecutor = {
      query: async (_text, params = []) =>
        ({
          rows: [
            {
              id: String(params[0]),
              github_id: 1,
              username: String(params[0]),
              email: null,
              avatar_url: null,
              created_at: new Date(),
              updated_at: new Date(),
            },
          ],
          rowCount: 1,
        }) as never,
    };

    const app = createApp(env, { db, redis });
    const tokenUser1 = signSessionToken(
      { id: "user-alpha", githubId: 1, username: "alpha" },
      env.JWT_SECRET,
    );
    const tokenUser2 = signSessionToken(
      { id: "user-beta", githubId: 2, username: "beta" },
      env.JWT_SECRET,
    );

    const res1 = await request(app)
      .get("/api/auth/me")
      .set("Cookie", `${SESSION_COOKIE_NAME}=${tokenUser1}`);
    const res2 = await request(app)
      .get("/api/auth/me")
      .set("Cookie", `${SESSION_COOKIE_NAME}=${tokenUser2}`);
    const resAnon = await request(app).get("/api/auth/me");

    expect(res1.status).toBe(200);
    expect(res2.status).toBe(200);
    expect(resAnon.status).toBe(401);

    const usedKeys = evalCalls.map((call) => String(call.args[0]));
    expect(usedKeys[0]).toBe("prodvet:rl:auth:user:user-alpha");
    expect(usedKeys[1]).toBe("prodvet:rl:auth:user:user-beta");
    expect(usedKeys[2]).toMatch(/^prodvet:rl:auth:ip:/);
  });

  it("derives keyByUserOrIp from req.user when set or normalized IP", () => {
    const withUser = keyByUserOrIp({
      user: { id: "u-9", githubId: 9, username: "n" },
      ip: "1.2.3.4",
    } as never);
    const anon = keyByUserOrIp({ ip: "::ffff:127.0.0.1" } as never);

    expect(withUser).toBe("user:u-9");
    expect(anon.startsWith("ip:")).toBe(true);
  });

  it("fails open when Redis errors so transient outages do not block traffic", async () => {
    const brokenRedis: RedisExecutor = {
      ping: async () => {
        throw new Error("Redis down");
      },
      eval: async () => {
        throw new Error("Redis down");
      },
      del: async () => 0,
      quit: async () => "OK",
    };

    const app = express();
    app.use(
      "/resilient",
      createRateLimiter({
        redis: brokenRedis,
        prefix: "test:resilient:",
        windowMs: 60_000,
        limit: 2,
      }),
    );
    app.get("/resilient", (_req, res) => {
      res.status(200).json({ ok: true });
    });

    const res = await request(app).get("/resilient");
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ ok: true });
  });
});
