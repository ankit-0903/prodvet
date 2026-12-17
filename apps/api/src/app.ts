import cookieParser from "cookie-parser";
import cors from "cors";
import express from "express";
import helmet from "helmet";
import { loadEnv, type Env } from "./config/env.js";
import { checkDatabaseReady, type QueryExecutor } from "./db/pool.js";
import { createAuthRouter } from "./routes/auth.js";
import type { GitHubOAuthClient } from "./services/githubOAuth.js";

export interface AppDeps {
  db?: QueryExecutor;
  githubOAuth?: GitHubOAuthClient;
}

/**
 * Create and configure the Express API application.
 */
export function createApp(env: Env = loadEnv(), deps: AppDeps = {}) {
  const app = express();

  app.use(helmet());
  app.use(
    cors({
      origin: env.CORS_ORIGIN,
      credentials: true,
    }),
  );
  app.use(cookieParser());
  app.use(express.json({ limit: "1mb" }));

  app.get("/health", (_req, res) => {
    res.status(200).json({
      status: "ok",
      service: "prodvet-api",
      environment: env.NODE_ENV,
      timestamp: new Date().toISOString(),
    });
  });

  app.get("/health/ready", async (_req, res) => {
    if (!deps.db) {
      res.status(503).json({
        status: "degraded",
        service: "prodvet-api",
        checks: { database: "unconfigured" },
        timestamp: new Date().toISOString(),
      });
      return;
    }

    const dbReady = await checkDatabaseReady(deps.db);
    res.status(dbReady ? 200 : 503).json({
      status: dbReady ? "ok" : "degraded",
      service: "prodvet-api",
      checks: { database: dbReady ? "up" : "down" },
      timestamp: new Date().toISOString(),
    });
  });

  app.use(
    "/api/auth",
    createAuthRouter(env, { db: deps.db, githubOAuth: deps.githubOAuth }),
  );

  return app;
}
