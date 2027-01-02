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
 * Removes expired hits, inserts new hits only while under the configured limit
 * (so rejected retries do not extend lockouts), and returns the exact timestamp
 * at which capacity becomes available again.
 */
export const SLIDING_WINDOW_INCREMENT_LUA = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local member = ARGV[3]
local limit = tonumber(ARGV[4])
local window_start = now - window_ms

redis.call('ZREMRANGEBYSCORE', key, '-inf', window_start)
local current_count = redis.call('ZCARD', key)

if current_count < limit then
  redis.call('ZADD', key, now, member)
  current_count = current_count + 1
  redis.call('PEXPIRE', key, window_ms)
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local oldest_score = oldest[2] and tonumber(oldest[2]) or now
  return { current_count, oldest_score + window_ms }
end

redis.call('PEXPIRE', key, window_ms)
local release_idx = current_count - limit
local release_entry = redis.call('ZRANGE', key, release_idx, release_idx, 'WITHSCORES')
local release_score = release_entry[2] and tonumber(release_entry[2]) or now
return { current_count + 1, release_score + window_ms }
`;

export const SLIDING_WINDOW_DECREMENT_LUA = `
local key = KEYS[1]
redis.call('ZPOPMAX', key, 1)
return 1
`;

export interface RedisSlidingWindowStoreOptions {
  redis: RedisExecutor;
  prefix?: string;
  limit?: number;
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
  private limit: number;

  constructor(options: RedisSlidingWindowStoreOptions) {
    this.redis = options.redis;
    this.prefix = options.prefix ?? "prodvet:rl:";
    this.limit = options.limit ?? Number.MAX_SAFE_INTEGER;
    this.now = options.now ?? (() => Date.now());
  }

  init(options: Options): void {
    this.windowMs = options.windowMs;
    if (typeof options.limit === "number") {
      this.limit = options.limit;
    }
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
      this.limit,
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
  skip?: (req: Request) => boolean;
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
        limit: options.limit,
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
    skip: options.skip,
    message: {
      error: "rate_limited",
      message: options.message ?? "Too many requests, please try again later.",
    },
  });
}
