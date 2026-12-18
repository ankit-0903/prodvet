import request from "supertest";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { loadEnv } from "../src/config/env.js";
import type { QueryExecutor } from "../src/db/pool.js";
import type { RedisExecutor } from "../src/db/redis.js";

const healthyDb: QueryExecutor = {
  query: async () => ({ rows: [{ "?column?": 1 }], rowCount: 1 }) as never,
};

const failingDb: QueryExecutor = {
  query: async () => {
    throw new Error("ECONNREFUSED");
  },
};

const healthyRedis: RedisExecutor = {
  ping: async () => "PONG",
  eval: async () => [1, Date.now() + 60_000],
  del: async () => 1,
  quit: async () => "OK",
};

const failingRedis: RedisExecutor = {
  ping: async () => {
    throw new Error("ECONNREFUSED");
  },
  eval: async () => {
    throw new Error("ECONNREFUSED");
  },
  del: async () => 0,
  quit: async () => "OK",
};

describe("GET /health", () => {
  it("returns 200 OK with service metadata", async () => {
    const app = createApp(loadEnv({ NODE_ENV: "test" }));
    const res = await request(app).get("/health");

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      status: "ok",
      service: "prodvet-api",
      environment: "test",
    });
    expect(typeof res.body.timestamp).toBe("string");
  });
});

describe("GET /health/ready", () => {
  it("returns 503 when database and redis are unconfigured", async () => {
    const app = createApp(loadEnv({ NODE_ENV: "test" }));
    const res = await request(app).get("/health/ready");

    expect(res.status).toBe(503);
    expect(res.body).toMatchObject({
      status: "degraded",
      checks: { database: "unconfigured", redis: "unconfigured" },
    });
  });

  it("returns 200 when both database and redis are healthy", async () => {
    const app = createApp(loadEnv({ NODE_ENV: "test" }), {
      db: healthyDb,
      redis: healthyRedis,
    });
    const res = await request(app).get("/health/ready");

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      status: "ok",
      checks: { database: "up", redis: "up" },
    });
  });

  it("returns 503 when database fails even if redis is up", async () => {
    const app = createApp(loadEnv({ NODE_ENV: "test" }), {
      db: failingDb,
      redis: healthyRedis,
    });
    const res = await request(app).get("/health/ready");

    expect(res.status).toBe(503);
    expect(res.body).toMatchObject({
      status: "degraded",
      checks: { database: "down", redis: "up" },
    });
  });

  it("returns 503 when redis fails even if database is up", async () => {
    const app = createApp(loadEnv({ NODE_ENV: "test" }), {
      db: healthyDb,
      redis: failingRedis,
    });
    const res = await request(app).get("/health/ready");

    expect(res.status).toBe(503);
    expect(res.body).toMatchObject({
      status: "degraded",
      checks: { database: "up", redis: "down" },
    });
  });
});
