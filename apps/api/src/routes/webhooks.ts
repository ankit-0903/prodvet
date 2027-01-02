import crypto from "node:crypto";
import { Router, type Request, type Response } from "express";
import { z } from "zod";
import type { Env } from "../config/env.js";
import type { QueryExecutor } from "../db/pool.js";
import type { RedisExecutor } from "../db/redis.js";
import { createRateLimiter } from "../middleware/rateLimit.js";
import { recordAuditLog } from "../repositories/auditLogsRepo.js";
import {
  createQueuedAuditRun,
  markAuditRunFailed,
} from "../repositories/auditRunsRepo.js";
import { listRepositoriesByOwnerAndName } from "../repositories/repositoriesRepo.js";
import type { AuditJobQueue } from "../services/auditQueue.js";
import { sanitizeDiagnosticMessage } from "../services/scannerClient.js";
import { safeEqual } from "../utils/crypto.js";
import { isValidGitBranchName } from "../utils/githubUrl.js";

export type RawBodyRequest = Request & { rawBody?: Buffer };

export interface WebhooksRouterDeps {
  db?: QueryExecutor;
  redis?: RedisExecutor;
  auditQueue?: AuditJobQueue;
}

const SUPPORTED_PR_ACTIONS = new Set(["opened", "synchronize", "reopened"]);
const SHA256_HEADER_RE = /^sha256=[0-9a-f]{64}$/i;

const pullRequestWebhookSchema = z.object({
  action: z.string(),
  repository: z.object({
    name: z.string().trim().min(1).max(100),
    full_name: z.string().trim().min(1).max(200).optional(),
    owner: z.object({
      login: z.string().trim().min(1).max(39),
    }),
  }),
  pull_request: z.object({
    number: z.number().int().positive(),
    head: z.object({
      sha: z
        .string()
        .trim()
        .regex(/^[0-9a-f]{40}$/i, "Invalid pull request commit SHA"),
      ref: z.string().trim().min(1).max(100).optional(),
      repo: z
        .object({
          full_name: z.string().trim().min(1).max(200).optional(),
        })
        .nullable()
        .optional(),
    }),
  }),
});

/**
 * Verify GitHub `X-Hub-Signature-256` HMAC-SHA256 signature in constant time.
 */
export function verifyGitHubWebhookSignature(
  rawBody: Buffer | undefined,
  signatureHeader: string | undefined,
  secret: string,
): boolean {
  if (!rawBody || !Buffer.isBuffer(rawBody) || !secret || !signatureHeader) {
    return false;
  }
  const normalizedHeader = signatureHeader.trim().toLowerCase();
  if (!SHA256_HEADER_RE.test(normalizedHeader)) {
    return false;
  }
  const expectedDigest = crypto
    .createHmac("sha256", secret)
    .update(rawBody)
    .digest("hex");
  return safeEqual(`sha256=${expectedDigest}`, normalizedHeader);
}

/**
 * Create Express router for signed GitHub webhook event ingestion.
 */
export function createWebhooksRouter(env: Env, deps: WebhooksRouterDeps = {}): Router {
  const router = Router();
  const webhookRateLimiter = createRateLimiter({
    redis: deps.redis,
    prefix: "prodvet:rl:webhooks:",
    windowMs: 15 * 60 * 1000,
    limit: 60,
    message: "Too many invalid webhook requests, please try again later.",
    skip: (req) => {
      const configuredSecret = env.GITHUB_WEBHOOK_SECRET;
      if (!configuredSecret) {
        return false;
      }
      return verifyGitHubWebhookSignature(
        (req as RawBodyRequest).rawBody,
        req.get("x-hub-signature-256"),
        configuredSecret,
      );
    },
  });

  router.post(
    "/github",
    webhookRateLimiter,
    async (req: RawBodyRequest, res: Response, next) => {
      const secret = env.GITHUB_WEBHOOK_SECRET;
      if (!secret) {
        res.status(503).json({
          error: "webhook_unconfigured",
          message: "GitHub webhook secret is not configured",
        });
        return;
      }

      const signature = req.get("x-hub-signature-256");
      if (!verifyGitHubWebhookSignature(req.rawBody, signature, secret)) {
        res.status(401).json({
          error: "invalid_signature",
          message: "Invalid or missing GitHub webhook signature",
        });
        return;
      }

      const event = req.get("x-github-event")?.trim();
      if (event === "ping") {
        res.status(200).json({ status: "ok", message: "Webhook verified" });
        return;
      }

      if (event !== "pull_request") {
        res.status(200).json({
          status: "ignored",
          reason: "unsupported_event",
          event: event ?? null,
        });
        return;
      }

      const rawAction =
        req.body &&
        typeof req.body === "object" &&
        "action" in req.body &&
        typeof (req.body as { action?: unknown }).action === "string"
          ? (req.body as { action: string }).action
          : null;

      if (!rawAction || !SUPPORTED_PR_ACTIONS.has(rawAction)) {
        res.status(200).json({
          status: "ignored",
          reason: "unsupported_action",
          action: rawAction,
        });
        return;
      }

      const parsedPayload = pullRequestWebhookSchema.safeParse(req.body);
      if (!parsedPayload.success) {
        res.status(400).json({
          error: "invalid_payload",
          message:
            parsedPayload.error.issues[0]?.message ??
            "Invalid GitHub pull_request webhook payload",
        });
        return;
      }

      if (!deps.db) {
        res.status(503).json({
          error: "database_unconfigured",
          message: "Database is not configured",
        });
        return;
      }

      const { repository: payloadRepo, pull_request: pr } = parsedPayload.data;
      const owner = payloadRepo.owner.login;
      const repoName = payloadRepo.name;

      const baseFullName =
        payloadRepo.full_name?.toLowerCase() ??
        `${owner.toLowerCase()}/${repoName.toLowerCase()}`;
      const headFullName = pr.head.repo?.full_name?.toLowerCase();
      const isFork = !headFullName || headFullName !== baseFullName;
      const scanRef = isFork ? `refs/pull/${pr.number}/head` : pr.head.sha;

      if (!isValidGitBranchName(scanRef)) {
        res.status(400).json({
          error: "invalid_ref",
          message: "Invalid Git reference derived from pull request payload",
        });
        return;
      }

      try {
        const connectedRepos = await listRepositoriesByOwnerAndName(
          deps.db,
          owner,
          repoName,
        );

        if (connectedRepos.length === 0) {
          res.status(200).json({
            status: "ignored",
            reason: "repository_not_connected",
          });
          return;
        }

        if (!deps.auditQueue) {
          res.status(503).json({
            error: "queue_unconfigured",
            message: "Audit job queue is not configured",
          });
          return;
        }

        const auditRunIds: string[] = [];

        for (const targetRepo of connectedRepos) {
          const auditRun = await createQueuedAuditRun(deps.db, {
            repositoryId: targetRepo.id,
            triggeredBy: targetRepo.userId,
          });

          try {
            await deps.auditQueue.enqueue({
              auditRunId: auditRun.id,
              repositoryId: targetRepo.id,
              userId: targetRepo.userId,
              ref: scanRef,
              prComment: {
                owner: targetRepo.owner,
                repo: targetRepo.name,
                pullNumber: pr.number,
                commitSha: pr.head.sha,
              },
            });
          } catch (queueErr) {
            const safeError = sanitizeDiagnosticMessage(
              queueErr instanceof Error
                ? queueErr.message
                : "Failed to enqueue webhook audit job",
              [secret],
            );
            try {
              await markAuditRunFailed(deps.db, auditRun.id, safeError);
            } catch {
              // Keep 503 response even if failure status persistence fails.
            }

            res.status(503).json({
              error: "queue_unavailable",
              message: "Failed to enqueue security audit job",
            });
            return;
          }

          auditRunIds.push(auditRun.id);

          try {
            await recordAuditLog(deps.db, {
              actorUserId: targetRepo.userId,
              action: "webhook.pull_request",
              resourceType: "audit_run",
              resourceId: auditRun.id,
              metadata: {
                repositoryId: targetRepo.id,
                pullNumber: pr.number,
                prAction: rawAction,
                ref: scanRef,
              },
            });
          } catch {
            // Keep queued scan intact if audit log insertion fails.
          }
        }

        res.status(202).json({
          status: "queued",
          auditRunIds,
          pullNumber: pr.number,
        });
      } catch (err) {
        next(err);
      }
    },
  );

  return router;
}
