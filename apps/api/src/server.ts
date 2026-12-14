import { createApp } from "./app.js";
import { loadEnv } from "./config/env.js";
import { closePool, createPool } from "./db/pool.js";

const env = loadEnv();
const pool = createPool(env.DATABASE_URL);
const app = createApp(env, { db: pool });

const server = app.listen(env.API_PORT, () => {
  console.log(`[prodvet-api] listening on http://localhost:${env.API_PORT}`);
});

async function shutdown(signal: string): Promise<void> {
  console.log(`[prodvet-api] received ${signal}, shutting down...`);
  server.close(async () => {
    await closePool(pool);
    process.exit(0);
  });
}

process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("SIGTERM", () => void shutdown("SIGTERM"));
