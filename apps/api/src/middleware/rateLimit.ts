import crypto from "node:crypto";
import type { Request } from "express";
import {
  ipKeyGenerator,
  rateLimit,
  type ClientRateLimitInfo,
  type Options,
  type RateLimitRequestHandler,
  type Store,
} from "express-rate-limit";
import type { RedisExecutor } from "../db/redis.js";
import type { AuthenticatedRequest } from "./requireAuth.js";

/**
 * Atomic Redis Lua script implementing a sliding-window sorted set counter.
 * Removes expired hits, inserts the current timestamped hit, counts hits in the
 * window, and computes exact window reset time in a single atomic round-trip.
 */
export const SLIDING_WINDOW_INCREMENT_LUA = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local member = ARGV[3]
local window_start = now - window_ms

redis.call('ZREMRANGEBYSCORE', key, '-inf', window_start)
redis.call('ZADD', key, now, member)
local count = redis.call('ZCARD', key)
local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
redis.call('PEXPIRE', key, window_ms)

local oldest_score = now
if oldest[2] then
  oldest_score = tonumber(oldest[2])
end

return { count, oldest_score + window_ms }
`;

export const SLIDING_WINDOW_DECREMENT_LUA = `
local key = KEYS[1]
redis.call('ZPOPMAX', key, 1)
return 1
`;

export interface RedisSlidingWindowStoreOptions {
  redis: RedisExecutor;
  prefix?: string;
  now?: () => number;
}

/**
 * Distributed express-rate-limit Store backed by atomic Redis Lua sliding-window ops.
 */
export class RedisSlidingWindowStore implements Store {
  public readonly prefix: string;
  public readonly localKeys = false;
  private readonly redis: RedisExecutor;
  private readonly now: () => number;
  private windowMs = 60_000;

  constructor(options: RedisSlidingWindowStoreOptions) {
    this.redis = options.redis;
    this.prefix = options.prefix ?? "prodvet:rl:";
    this.now = options.now ?? (() => Date.now());
  }

  init(options: Options): void {
    this.windowMs = options.windowMs;
  }

  private buildKey(key: string): string {
    return `${this.prefix}${key}`;
  }

  async increment(key: string): Promise<ClientRateLimitInfo> {
    const nowMs = this.now();
    const member = `${nowMs}:${crypto.randomUUID()}`;
    const result = (await this.redis.eval(
      SLIDING_WINDOW_INCREMENT_LUA,
      1,
      this.buildKey(key),
      nowMs,
      this.windowMs,
      member,
    )) as [number | string, number | string];

    const totalHits = Number(result[0]);
    const resetMs = Number(result[1]);

    return {
      totalHits,
      resetTime: new Date(resetMs),
    };
  }

  async decrement(key: string): Promise<void> {
    await this.redis.eval(SLIDING_WINDOW_DECREMENT_LUA, 1, this.buildKey(key));
  }

  async resetKey(key: string): Promise<void> {
    await this.redis.del(this.buildKey(key));
  }
}

/**
 * Derive rate-limit identity from authenticated user ID or normalized client IP.
 */
export function keyByUserOrIp(req: Request): string {
  const authReq = req as AuthenticatedRequest;
  if (authReq.user?.id) {
    return `user:${authReq.user.id}`;
  }
  return `ip:${ipKeyGenerator(req.ip ?? "127.0.0.1")}`;
}

export interface CreateRateLimiterOptions {
  redis?: RedisExecutor;
  prefix?: string;
  windowMs: number;
  limit: number;
  message?: string;
  now?: () => number;
  keyGenerator?: (req: Request) => string;
}

/**
 * Create an Express rate-limiting middleware using Redis when configured,
 * returning standard X-RateLimit-*, RateLimit-*, and Retry-After headers.
 */
export function createRateLimiter(
  options: CreateRateLimiterOptions,
): RateLimitRequestHandler {
  const store = options.redis
    ? new RedisSlidingWindowStore({
        redis: options.redis,
        prefix: options.prefix,
        now: options.now,
      })
    : undefined;

  return rateLimit({
    windowMs: options.windowMs,
    limit: options.limit,
    standardHeaders: "draft-7",
    legacyHeaders: true,
    passOnStoreError: true,
    store,
    keyGenerator: options.keyGenerator ?? keyByUserOrIp,
    message: {
      error: "rate_limited",
      message: options.message ?? "Too many requests, please try again later.",
    },
  });
}
