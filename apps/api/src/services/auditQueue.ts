import { z } from "zod";
import type { RedisQueueClient } from "../db/redis.js";

export const DEFAULT_AUDIT_QUEUE_KEY = "prodvet:queue:audits";

export const prCommentTargetSchema = z.object({
  owner: z.string().trim().min(1).max(39),
  repo: z.string().trim().min(1).max(100),
  pullNumber: z.number().int().positive(),
  commitSha: z.string().trim().min(1).max(64).optional(),
});

export type PrCommentTarget = z.infer<typeof prCommentTargetSchema>;

export const auditJobSchema = z.object({
  auditRunId: z.string().trim().min(1).max(128),
  repositoryId: z.string().trim().min(1).max(128),
  userId: z.string().trim().min(1).max(128),
  ref: z.string().trim().min(1).max(100),
  prComment: prCommentTargetSchema.optional(),
});

export type AuditJobPayload = z.infer<typeof auditJobSchema>;

/**
 * Queue abstraction for enqueuing and dequeuing repository security scans.
 */
export interface AuditJobQueue {
  enqueue(job: AuditJobPayload): Promise<void>;
  dequeue(timeoutSeconds?: number): Promise<AuditJobPayload | null>;
  length(): Promise<number>;
}

/**
 * Check whether an object implements the Redis list commands needed for queuing.
 */
export function isRedisQueueClient(value: unknown): value is RedisQueueClient {
  if (!value || typeof value !== "object") {
    return false;
  }
  const candidate = value as Partial<RedisQueueClient>;
  return (
    typeof candidate.lpush === "function" &&
    typeof candidate.rpop === "function" &&
    typeof candidate.llen === "function"
  );
}

/**
 * Redis-backed FIFO queue (`LPUSH` producer, `BRPOP`/`RPOP` consumer).
 */
export class RedisAuditJobQueue implements AuditJobQueue {
  private readonly redis: RedisQueueClient;
  private readonly queueKey: string;

  constructor(redis: RedisQueueClient, queueKey: string = DEFAULT_AUDIT_QUEUE_KEY) {
    this.redis = redis;
    this.queueKey = queueKey;
  }

  async enqueue(job: AuditJobPayload): Promise<void> {
    const validated = auditJobSchema.parse(job);
    await this.redis.lpush(this.queueKey, JSON.stringify(validated));
  }

  async dequeue(timeoutSeconds: number = 0): Promise<AuditJobPayload | null> {
    let raw: string | null = null;
    if (timeoutSeconds > 0 && typeof this.redis.brpop === "function") {
      const result = await this.redis.brpop(this.queueKey, timeoutSeconds);
      raw = result ? result[1] : null;
    } else {
      raw = await this.redis.rpop(this.queueKey);
    }

    if (!raw) {
      return null;
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(raw);
    } catch {
      console.warn("[prodvet-worker] discarded non-JSON audit job payload");
      return null;
    }

    const validated = auditJobSchema.safeParse(parsedJson);
    if (!validated.success) {
      console.warn("[prodvet-worker] discarded invalid audit job payload");
      return null;
    }

    return validated.data;
  }

  async length(): Promise<number> {
    return this.redis.llen(this.queueKey);
  }
}
