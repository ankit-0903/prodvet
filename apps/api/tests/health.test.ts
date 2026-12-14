import request from "supertest";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { loadEnv } from "../src/config/env.js";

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
