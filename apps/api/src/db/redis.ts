import { Redis } from "ioredis";

/**
 * Minimal Redis command interface shared by ioredis and test doubles.
 */
export interface RedisExecutor {
  ping(): Promise<string>;
  eval(
    script: string,
    numkeys: number,
    ...args: Array<string | number>
  ): Promise<unknown>;
  del(...keys: string[]): Promise<number>;
  quit(): Promise<string>;
}

/**
 * Minimal Redis list queue interface for audit job producers and consumers.
 */
export interface RedisQueueClient {
  lpush(key: string, ...elements: string[]): Promise<number>;
  rpop(key: string): Promise<string | null>;
  brpop?(key: string, timeoutSeconds: number): Promise<[string, string] | null>;
  llen(key: string): Promise<number>;
  quit(): Promise<string>;
}

/**
 * Create a configured ioredis client for rate limiting and job queuing.
 */
export function createRedisClient(redisUrl: string): Redis {
  return new Redis(redisUrl, {
    maxRetriesPerRequest: 2,
    connectTimeout: 5_000,
    commandTimeout: 3_000,
    lazyConnect: true,
  });
}

/**
 * Create a dedicated ioredis client for blocking queue reads (BRPOP) without
 * a short commandTimeout that would abort idle waits.
 */
export function createRedisBlockingClient(redisUrl: string): Redis {
  return new Redis(redisUrl, {
    maxRetriesPerRequest: null,
    connectTimeout: 5_000,
    lazyConnect: true,
  });
}

/**
 * Check whether Redis responds to PING.
 */
export async function checkRedisReady(redis: RedisExecutor): Promise<boolean> {
  try {
    const response = await redis.ping();
    return response === "PONG";
  } catch {
    return false;
  }
}

/**
 * Gracefully close the Redis connection.
 */
export async function closeRedis(redis: RedisExecutor): Promise<void> {
  try {
    await redis.quit();
  } catch {
    // Ignore quit errors during shutdown if Redis was never connected.
  }
}
