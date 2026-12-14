import request from "supertest";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { loadEnv } from "../src/config/env.js";
import type { QueryExecutor } from "../src/db/pool.js";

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
  it("returns 503 when database is not configured", async () => {
    const app = createApp(loadEnv({ NODE_ENV: "test" }));
    const res = await request(app).get("/health/ready");

    expect(res.status).toBe(503);
    expect(res.body).toMatchObject({
      status: "degraded",
      checks: { database: "unconfigured" },
    });
  });

  it("returns 200 when database responds to SELECT 1", async () => {
    const healthyDb: QueryExecutor = {
      query: async () => ({ rows: [{ "?column?": 1 }], rowCount: 1 }) as never,
    };
    const app = createApp(loadEnv({ NODE_ENV: "test" }), { db: healthyDb });
    const res = await request(app).get("/health/ready");

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      status: "ok",
      checks: { database: "up" },
    });
  });

  it("returns 503 when database query fails", async () => {
    const failingDb: QueryExecutor = {
      query: async () => {
        throw new Error("ECONNREFUSED");
      },
    };
    const app = createApp(loadEnv({ NODE_ENV: "test" }), { db: failingDb });
    const res = await request(app).get("/health/ready");

    expect(res.status).toBe(503);
    expect(res.body).toMatchObject({
      status: "degraded",
      checks: { database: "down" },
    });
  });
});
