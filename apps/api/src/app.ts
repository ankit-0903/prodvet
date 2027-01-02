import cookieParser from "cookie-parser";
import cors from "cors";
import { doubleCsrf } from "csrf-csrf";
import express, { type NextFunction, type Request, type Response } from "express";
import helmet from "helmet";
import { loadEnv, type Env } from "./config/env.js";
import { checkDatabaseReady, type QueryExecutor } from "./db/pool.js";
import { checkRedisReady, type RedisExecutor } from "./db/redis.js";
import { createAuditsRouter } from "./routes/audits.js";
import { createAuthRouter } from "./routes/auth.js";
import { createRepositoriesRouter } from "./routes/repositories.js";
import { createWebhooksRouter, type RawBodyRequest } from "./routes/webhooks.js";
import {
  isRedisQueueClient,
  RedisAuditJobQueue,
  type AuditJobQueue,
} from "./services/auditQueue.js";
import type { GitHubOAuthClient } from "./services/githubOAuth.js";
import { SESSION_COOKIE_NAME } from "./utils/jwt.js";

export interface AppDeps {
  db?: QueryExecutor;
  redis?: RedisExecutor;
  auditQueue?: AuditJobQueue;
  githubOAuth?: GitHubOAuthClient;
}

/**
 * Create and configure the Express API application.
 */
export function createApp(env: Env = loadEnv(), deps: AppDeps = {}) {
  const app = express();

  app.set("trust proxy", 1);
  app.use(helmet());
  app.use(
    cors({
      origin: env.CORS_ORIGIN,
      credentials: true,
      exposedHeaders: ["Content-Disposition"],
    }),
  );
  app.use(cookieParser(env.JWT_SECRET));
  app.use(
    express.json({
      limit: "1mb",
      verify: (req, _res, buf) => {
        (req as RawBodyRequest).rawBody = buf;
      },
    }),
  );

  const { invalidCsrfTokenError, generateCsrfToken, doubleCsrfProtection } = doubleCsrf({
    getSecret: () => env.JWT_SECRET,
    getSessionIdentifier: (req) => {
      const cookies = req.cookies as Record<string, unknown> | undefined;
      const rawSession = cookies?.[SESSION_COOKIE_NAME];
      return typeof rawSession === "string" && rawSession.length > 0
        ? rawSession
        : "anonymous";
    },
    cookieName: "prodvet_csrf",
    cookieOptions: {
      httpOnly: true,
      sameSite: "lax",
      secure: true,
      path: "/",
    },
    size: 64,
    ignoredMethods: ["GET", "HEAD", "OPTIONS"],
  });

  app.get("/health", (_req, res) => {
    res.status(200).json({
      status: "ok",
      service: "prodvet-api",
      environment: env.NODE_ENV,
      timestamp: new Date().toISOString(),
    });
  });

  app.get("/health/ready", async (_req, res) => {
    const [dbReady, redisReady] = await Promise.all([
      deps.db ? checkDatabaseReady(deps.db) : Promise.resolve(null),
      deps.redis ? checkRedisReady(deps.redis) : Promise.resolve(null),
    ]);

    const checks = {
      database: dbReady === null ? "unconfigured" : dbReady ? "up" : "down",
      redis: redisReady === null ? "unconfigured" : redisReady ? "up" : "down",
    };

    const allReady = dbReady === true && redisReady === true;
    res.status(allReady ? 200 : 503).json({
      status: allReady ? "ok" : "degraded",
      service: "prodvet-api",
      checks,
      timestamp: new Date().toISOString(),
    });
  });

  app.get("/api/auth/csrf", (req, res) => {
    res.status(200).json({ csrfToken: generateCsrfToken(req, res) });
  });

  app.use(
    "/api/auth",
    doubleCsrfProtection,
    createAuthRouter(env, {
      db: deps.db,
      redis: deps.redis,
      githubOAuth: deps.githubOAuth,
    }),
  );

  app.use(
    "/api/repositories",
    createRepositoriesRouter(env, {
      db: deps.db,
      redis: deps.redis,
      csrfProtection: doubleCsrfProtection,
    }),
  );

  const auditQueue =
    deps.auditQueue ??
    (isRedisQueueClient(deps.redis) ? new RedisAuditJobQueue(deps.redis) : undefined);

  app.use(
    "/api/webhooks",
    createWebhooksRouter(env, {
      db: deps.db,
      redis: deps.redis,
      auditQueue,
    }),
  );

  app.use(
    "/api",
    createAuditsRouter(env, {
      db: deps.db,
      redis: deps.redis,
      auditQueue,
      csrfProtection: doubleCsrfProtection,
    }),
  );

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err === invalidCsrfTokenError) {
      res.status(403).json({
        error: "invalid_csrf_token",
        message: "Invalid or missing CSRF token",
      });
      return;
    }

    res.status(500).json({
      error: "internal_server_error",
      message: "An unexpected error occurred",
    });
  });

  return app;
}
