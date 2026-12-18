import express, { type NextFunction, type Response } from "express";
import request from "supertest";
import { describe, expect, it } from "vitest";
import type { RedisExecutor } from "../src/db/redis.js";
import {
  createRateLimiter,
  keyByUserOrIp,
  RedisSlidingWindowStore,
  SLIDING_WINDOW_INCREMENT_LUA,
} from "../src/middleware/rateLimit.js";
import type { AuthenticatedRequest } from "../src/middleware/requireAuth.js";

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
        const windowStart = now - windowMs;

        const active = (sortedSets.get(key) ?? []).filter(
          (entry) => entry.score > windowStart,
        );
        active.push({ score: now, member });
        active.sort((a, b) => a.score - b.score);
        sortedSets.set(key, active);

        const oldestScore = active[0]?.score ?? now;
        return [active.length, oldestScore + windowMs];
      }

      const existing = sortedSets.get(key) ?? [];
      existing.pop();
      sortedSets.set(key, existing);
      return 1;
    },
  };

  return { redis, evalCalls };
}

describe("RedisSlidingWindowStore", () => {
  it("invokes atomic Lua script, enforces expiration, and resets keys", async () => {
    let clock = 1_000_000;
    const { redis, evalCalls } = createInMemorySlidingWindowRedis();
    const store = new RedisSlidingWindowStore({
      redis,
      prefix: "test:rl:",
      now: () => clock,
    });
    store.init({ windowMs: 10_000 } as never);

    const first = await store.increment("ip:1.2.3.4");
    expect(first.totalHits).toBe(1);
    expect(first.resetTime?.getTime()).toBe(1_010_000);
    expect(evalCalls[0]?.args.slice(0, 3)).toEqual([
      "test:rl:ip:1.2.3.4",
      1_000_000,
      10_000,
    ]);

    clock += 2_000;
    const second = await store.increment("ip:1.2.3.4");
    expect(second.totalHits).toBe(2);
    expect(second.resetTime?.getTime()).toBe(1_010_000);

    // Advance past the first window expiration (10s after 1_000_000)
    clock = 1_012_001;
    const afterExpiry = await store.increment("ip:1.2.3.4");
    expect(afterExpiry.totalHits).toBe(1);

    await store.resetKey("ip:1.2.3.4");
    const afterReset = await store.increment("ip:1.2.3.4");
    expect(afterReset.totalHits).toBe(1);
  });
});

describe("createRateLimiter middleware", () => {
  it("sets X-RateLimit headers and returns 429 with Retry-After when limit exceeded", async () => {
    let clock = 5_000_000;
    const { redis } = createInMemorySlidingWindowRedis();
    const app = express();

    app.use(
      "/limited",
      createRateLimiter({
        redis,
        prefix: "test:api:",
        windowMs: 60_000,
        limit: 2,
        now: () => clock,
        message: "Quota exceeded",
      }),
    );
    app.get("/limited", (_req, res) => {
      res.status(200).json({ ok: true });
    });

    const r1 = await request(app).get("/limited");
    expect(r1.status).toBe(200);
    expect(r1.headers["x-ratelimit-limit"]).toBe("2");
    expect(r1.headers["x-ratelimit-remaining"]).toBe("1");

    const r2 = await request(app).get("/limited");
    expect(r2.status).toBe(200);
    expect(r2.headers["x-ratelimit-remaining"]).toBe("0");

    const r3 = await request(app).get("/limited");
    expect(r3.status).toBe(429);
    expect(r3.headers["retry-after"]).toBeTruthy();
    expect(r3.body).toEqual({
      error: "rate_limited",
      message: "Quota exceeded",
    });

    // Advance past 60s sliding window
    clock += 61_000;
    const r4 = await request(app).get("/limited");
    expect(r4.status).toBe(200);
    expect(r4.headers["x-ratelimit-remaining"]).toBe("1");
  });

  it("isolates quotas per authenticated user and falls back to IP", async () => {
    const { redis } = createInMemorySlidingWindowRedis();
    const app = express();

    app.use((req: AuthenticatedRequest, _res: Response, next: NextFunction) => {
      const uid = req.header("x-test-user");
      if (uid) {
        req.user = { id: uid, githubId: 1, username: uid };
      }
      next();
    });

    app.use(
      "/scoped",
      createRateLimiter({
        redis,
        prefix: "test:scoped:",
        windowMs: 60_000,
        limit: 1,
        keyGenerator: keyByUserOrIp,
      }),
    );
    app.get("/scoped", (_req, res) => {
      res.status(200).json({ ok: true });
    });

    expect((await request(app).get("/scoped").set("x-test-user", "u1")).status).toBe(200);
    expect((await request(app).get("/scoped").set("x-test-user", "u1")).status).toBe(429);
    expect((await request(app).get("/scoped").set("x-test-user", "u2")).status).toBe(200);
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
