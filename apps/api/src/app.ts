import cors from "cors";
import express from "express";
import helmet from "helmet";
import { loadEnv, type Env } from "./config/env.js";

/**
 * Create and configure the Express API application.
 */
export function createApp(env: Env = loadEnv()) {
  const app = express();

  app.use(helmet());
  app.use(
    cors({
      origin: env.CORS_ORIGIN,
      credentials: true,
    }),
  );
  app.use(express.json({ limit: "1mb" }));

  app.get("/health", (_req, res) => {
    res.status(200).json({
      status: "ok",
      service: "prodvet-api",
      environment: env.NODE_ENV,
      timestamp: new Date().toISOString(),
    });
  });

  return app;
}
