import { createApp } from "./app.js";
import { loadEnv } from "./config/env.js";
import { closePool, createPool } from "./db/pool.js";
import { closeRedis, createRedisBlockingClient, createRedisClient } from "./db/redis.js";
import { RedisAuditJobQueue } from "./services/auditQueue.js";
import {
  createGitHubPrCommentClient,
  RedisPrCommentClaimStore,
} from "./services/githubPrComment.js";
import { HttpScannerClient } from "./services/scannerClient.js";
import { createAuditWorker } from "./workers/auditWorker.js";

const env = loadEnv();
const pool = createPool(env.DATABASE_URL);
const redis = createRedisClient(env.REDIS_URL);
const workerRedis = createRedisBlockingClient(env.REDIS_URL);

const apiAuditQueue = new RedisAuditJobQueue(redis);
const workerAuditQueue = new RedisAuditJobQueue(workerRedis);
const scannerClient = new HttpScannerClient({ baseUrl: env.SCANNER_SERVICE_URL });

const auditWorker = createAuditWorker({
  db: pool,
  queue: workerAuditQueue,
  scannerClient,
  tokenEncryptionKey: env.TOKEN_ENCRYPTION_KEY,
  prCommentClient: createGitHubPrCommentClient(),
  prCommentClaimStore: new RedisPrCommentClaimStore(redis),
  appWebUrl: env.APP_WEB_URL,
  onError: (err) => {
    console.error(
      "[prodvet-worker] job loop error:",
      err instanceof Error ? err.message : "unknown error",
    );
  },
  onStop: () => {
    // Unblock an idle BRPOP immediately once stop() marks the loop stopped.
    workerRedis.disconnect();
  },
});

const app = createApp(env, { db: pool, redis, auditQueue: apiAuditQueue });
auditWorker.start();

const server = app.listen(env.API_PORT, () => {
  console.log(`[prodvet-api] listening on http://localhost:${env.API_PORT}`);
});

async function shutdown(signal: string): Promise<void> {
  console.log(`[prodvet-api] received ${signal}, shutting down...`);
  server.close(async () => {
    await auditWorker.stop();
    await Promise.all([closePool(pool), closeRedis(redis), closeRedis(workerRedis)]);
    process.exit(0);
  });
}

process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("SIGTERM", () => void shutdown("SIGTERM"));
