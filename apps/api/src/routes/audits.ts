import { Router, type NextFunction, type RequestHandler, type Response } from "express";
import { z } from "zod";
import type { Env } from "../config/env.js";
import type { QueryExecutor } from "../db/pool.js";
import type { RedisExecutor } from "../db/redis.js";
import { createRateLimiter } from "../middleware/rateLimit.js";
import {
  createRequireAuth,
  type AuthenticatedRequest,
} from "../middleware/requireAuth.js";
import { recordAuditLog } from "../repositories/auditLogsRepo.js";
import {
  createQueuedAuditRun,
  findAuditRunByIdForUser,
  listAuditRunsByRepositoryForUser,
  markAuditRunFailed,
  type AuditRunRecord,
} from "../repositories/auditRunsRepo.js";
import {
  computeAuditScoreProjection,
  listFindingsByAuditRunForUser,
  summarizeFindingsByCategory,
  summarizeFindingSeverities,
  updateFindingStatusForUser,
} from "../repositories/findingsRepo.js";
import { findRepositoryByIdForUser } from "../repositories/repositoriesRepo.js";
import { compareAuditRuns } from "../services/auditComparison.js";
import type { AuditJobQueue } from "../services/auditQueue.js";
import {
  buildAuditPdfReport,
  buildReportFilename,
  formatAuditMarkdownReport,
  type ReportFormat,
} from "../services/reportExport.js";
import { sanitizeDiagnosticMessage } from "../services/scannerClient.js";
import { isValidGitBranchName } from "../utils/githubUrl.js";

export interface AuditsRouterDeps {
  db?: QueryExecutor;
  redis?: RedisExecutor;
  auditQueue?: AuditJobQueue;
  csrfProtection?: RequestHandler;
}

const resourceIdSchema = z.string().trim().min(1).max(128);

const triggerScanBodySchema = z
  .object({
    ref: z
      .string()
      .trim()
      .min(1)
      .max(100)
      .refine(isValidGitBranchName, "Invalid Git branch or ref format")
      .optional(),
  })
  .optional()
  .default({});

const updateFindingStatusBodySchema = z.object({
  status: z.enum(["open", "acknowledged", "fixed", "false_positive"]),
});

const exportReportFormatSchema = z
  .enum(["markdown", "md", "pdf"])
  .optional()
  .default("markdown");

const compareAuditsQuerySchema = z.object({
  base: resourceIdSchema,
  head: resourceIdSchema,
});

function toPlainAuditRun(audit: AuditRunRecord): AuditRunRecord {
  return {
    id: audit.id,
    repositoryId: audit.repositoryId,
    triggeredBy: audit.triggeredBy,
    commitSha: audit.commitSha,
    status: audit.status,
    riskScore: audit.riskScore,
    verdict: audit.verdict,
    summary: audit.summary,
    startedAt: audit.startedAt,
    completedAt: audit.completedAt,
    createdAt: audit.createdAt,
  };
}

function isInvalidUuidDatabaseError(err: unknown): boolean {
  return (
    err !== null &&
    typeof err === "object" &&
    "code" in err &&
    (err as { code?: unknown }).code === "22P02"
  );
}

function sendInvalidId(res: Response): void {
  res.status(400).json({
    error: "invalid_id",
    message: "Invalid resource identifier format",
  });
}

function requireDatabase(
  deps: AuditsRouterDeps,
  res: Response,
): deps is {
  db: QueryExecutor;
  redis?: RedisExecutor;
  auditQueue?: AuditJobQueue;
  csrfProtection?: RequestHandler;
} {
  if (!deps.db) {
    res.status(503).json({
      error: "database_unconfigured",
      message: "Database is not configured",
    });
    return false;
  }
  return true;
}

/**
 * Create Express router for triggering repository scans, reading audit history
 * and findings, and triaging finding statuses.
 */
export function createAuditsRouter(env: Env, deps: AuditsRouterDeps = {}): Router {
  const router = Router();
  const requireAuth = createRequireAuth(env.JWT_SECRET);
  const auditRateLimiter = createRateLimiter({
    redis: deps.redis,
    prefix: "prodvet:rl:audits:",
    windowMs: 15 * 60 * 1000,
    limit: 60,
    message: "Too many audit requests, please try again later.",
  });

  // Authenticate before CSRF and rate limiting on each explicit audit path so
  // unmatched /api/* routes still fall through to standard 404 handling.
  const routeMiddleware: RequestHandler[] = deps.csrfProtection
    ? [requireAuth, deps.csrfProtection, auditRateLimiter]
    : [requireAuth, auditRateLimiter];

  router.post(
    "/repositories/:id/scans",
    ...routeMiddleware,
    async (req: AuthenticatedRequest, res, next) => {
      if (!requireDatabase(deps, res)) {
        return;
      }

      if (!deps.auditQueue) {
        res.status(503).json({
          error: "queue_unconfigured",
          message: "Audit job queue is not configured",
        });
        return;
      }

      const parsedId = resourceIdSchema.safeParse(req.params.id);
      if (!parsedId.success) {
        sendInvalidId(res);
        return;
      }

      const parsedBody = triggerScanBodySchema.safeParse(req.body ?? {});
      if (!parsedBody.success) {
        res.status(400).json({
          error: "invalid_request",
          message: parsedBody.error.issues[0]?.message ?? "Invalid request body",
        });
        return;
      }

      try {
        const repository = await findRepositoryByIdForUser(
          deps.db,
          parsedId.data,
          req.user!.id,
        );
        if (!repository) {
          res.status(404).json({
            error: "repository_not_found",
            message: "Repository not found",
          });
          return;
        }

        const effectiveRef = parsedBody.data.ref ?? repository.defaultBranch;
        if (!isValidGitBranchName(effectiveRef)) {
          res.status(400).json({
            error: "invalid_request",
            message: "Invalid Git branch or ref format",
          });
          return;
        }

        const auditRun = await createQueuedAuditRun(deps.db, {
          repositoryId: repository.id,
          triggeredBy: req.user!.id,
        });

        try {
          await deps.auditQueue.enqueue({
            auditRunId: auditRun.id,
            repositoryId: repository.id,
            userId: req.user!.id,
            ref: effectiveRef,
          });
        } catch (queueErr) {
          const safeError = sanitizeDiagnosticMessage(
            queueErr instanceof Error ? queueErr.message : "Failed to enqueue audit job",
          );
          try {
            await markAuditRunFailed(deps.db, auditRun.id, safeError);
          } catch {
            // Preserve 503 response even if cleanup status update also fails.
          }

          res.status(503).json({
            error: "queue_unavailable",
            message: "Failed to enqueue security audit job",
          });
          return;
        }

        try {
          await recordAuditLog(deps.db, {
            actorUserId: req.user!.id,
            action: "scan.requested",
            resourceType: "audit_run",
            resourceId: auditRun.id,
            metadata: {
              repositoryId: repository.id,
              ref: effectiveRef,
            },
          });
        } catch {
          // Keep queued audit run intact if audit log insertion fails.
        }

        res.status(202).json({ auditRun });
      } catch (err) {
        if (isInvalidUuidDatabaseError(err)) {
          sendInvalidId(res);
          return;
        }
        next(err);
      }
    },
  );

  router.get(
    "/repositories/:id/audits",
    ...routeMiddleware,
    async (req: AuthenticatedRequest, res, next) => {
      if (!requireDatabase(deps, res)) {
        return;
      }

      const parsedId = resourceIdSchema.safeParse(req.params.id);
      if (!parsedId.success) {
        sendInvalidId(res);
        return;
      }

      const rawLimit = req.query.limit;
      const limit =
        typeof rawLimit === "string" && /^\d+$/.test(rawLimit) ? Number(rawLimit) : 25;

      try {
        const repository = await findRepositoryByIdForUser(
          deps.db,
          parsedId.data,
          req.user!.id,
        );
        if (!repository) {
          res.status(404).json({
            error: "repository_not_found",
            message: "Repository not found",
          });
          return;
        }

        const audits = await listAuditRunsByRepositoryForUser(
          deps.db,
          repository.id,
          req.user!.id,
          limit,
        );
        res.status(200).json({ repository, audits });
      } catch (err) {
        if (isInvalidUuidDatabaseError(err)) {
          sendInvalidId(res);
          return;
        }
        next(err);
      }
    },
  );

  router.get(
    "/repositories/:id/compare",
    ...routeMiddleware,
    async (req: AuthenticatedRequest, res, next) => {
      if (!requireDatabase(deps, res)) {
        return;
      }

      const parsedRepoId = resourceIdSchema.safeParse(req.params.id);
      if (!parsedRepoId.success) {
        sendInvalidId(res);
        return;
      }

      const parsedQuery = compareAuditsQuerySchema.safeParse(req.query);
      if (!parsedQuery.success) {
        res.status(400).json({
          error: "invalid_request",
          message:
            parsedQuery.error.issues[0]?.message ??
            "Both base and head audit IDs are required",
        });
        return;
      }

      try {
        const repository = await findRepositoryByIdForUser(
          deps.db,
          parsedRepoId.data,
          req.user!.id,
        );
        if (!repository) {
          res.status(404).json({
            error: "repository_not_found",
            message: "Repository not found",
          });
          return;
        }

        const [baseAudit, headAudit] = await Promise.all([
          findAuditRunByIdForUser(deps.db, parsedQuery.data.base, req.user!.id),
          findAuditRunByIdForUser(deps.db, parsedQuery.data.head, req.user!.id),
        ]);

        if (!baseAudit) {
          res.status(404).json({
            error: "audit_not_found",
            message: "Base audit run not found",
          });
          return;
        }

        if (!headAudit) {
          res.status(404).json({
            error: "audit_not_found",
            message: "Head audit run not found",
          });
          return;
        }

        if (
          baseAudit.repositoryId !== repository.id ||
          headAudit.repositoryId !== repository.id
        ) {
          res.status(400).json({
            error: "audit_repository_mismatch",
            message: "Both audit runs must belong to the requested repository",
          });
          return;
        }

        if (baseAudit.status !== "completed" || headAudit.status !== "completed") {
          res.status(409).json({
            error: "audit_not_completed",
            message: "Audit comparison is only available after both runs complete",
          });
          return;
        }

        const [baseFindings, headFindings] = await Promise.all([
          listFindingsByAuditRunForUser(deps.db, baseAudit.id, req.user!.id),
          listFindingsByAuditRunForUser(deps.db, headAudit.id, req.user!.id),
        ]);

        const comparison = compareAuditRuns({
          repository,
          baseAudit: toPlainAuditRun(baseAudit),
          baseFindings,
          headAudit: toPlainAuditRun(headAudit),
          headFindings,
        });

        try {
          await recordAuditLog(deps.db, {
            actorUserId: req.user!.id,
            action: "audit.compared",
            resourceType: "repository",
            resourceId: repository.id,
            metadata: {
              baseAuditId: baseAudit.id,
              headAuditId: headAudit.id,
            },
          });
        } catch {
          // Keep comparison response intact if audit log insertion fails.
        }

        res.status(200).json(comparison);
      } catch (err) {
        if (isInvalidUuidDatabaseError(err)) {
          sendInvalidId(res);
          return;
        }
        next(err);
      }
    },
  );

  const handleGetAuditDetail = async (
    req: AuthenticatedRequest,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    if (!requireDatabase(deps, res)) {
      return;
    }

    const parsedAuditId = resourceIdSchema.safeParse(req.params.auditId ?? req.params.id);
    if (!parsedAuditId.success) {
      sendInvalidId(res);
      return;
    }

    try {
      const auditRun = await findAuditRunByIdForUser(
        deps.db,
        parsedAuditId.data,
        req.user!.id,
      );
      if (!auditRun) {
        res.status(404).json({
          error: "audit_not_found",
          message: "Audit run not found",
        });
        return;
      }

      const findings = await listFindingsByAuditRunForUser(
        deps.db,
        auditRun.id,
        req.user!.id,
      );
      const breakdown = summarizeFindingSeverities(findings);
      const isScoredStatus = auditRun.status === "completed";
      const categoryBreakdown = isScoredStatus
        ? summarizeFindingsByCategory(findings)
        : null;
      const scoreProjection = isScoredStatus
        ? computeAuditScoreProjection(findings)
        : null;

      res.status(200).json({
        auditRun,
        findings,
        breakdown,
        categoryBreakdown,
        scoreProjection,
      });
    } catch (err) {
      if (isInvalidUuidDatabaseError(err)) {
        sendInvalidId(res);
        return;
      }
      next(err);
    }
  };

  router.get("/audits/:auditId", ...routeMiddleware, handleGetAuditDetail);
  router.get("/scans/:id", ...routeMiddleware, handleGetAuditDetail);

  const handleExportAuditReport = async (
    req: AuthenticatedRequest,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    if (!requireDatabase(deps, res)) {
      return;
    }

    const parsedAuditId = resourceIdSchema.safeParse(req.params.auditId ?? req.params.id);
    if (!parsedAuditId.success) {
      sendInvalidId(res);
      return;
    }

    const rawFormat =
      typeof req.query.format === "string"
        ? req.query.format.trim().toLowerCase()
        : req.query.format;
    const parsedFormat = exportReportFormatSchema.safeParse(rawFormat);
    if (!parsedFormat.success) {
      res.status(400).json({
        error: "invalid_format",
        message: "Report format must be 'markdown' or 'pdf'",
      });
      return;
    }
    const format: ReportFormat = parsedFormat.data === "pdf" ? "pdf" : "markdown";

    try {
      const auditRun = await findAuditRunByIdForUser(
        deps.db,
        parsedAuditId.data,
        req.user!.id,
      );
      if (!auditRun) {
        res.status(404).json({
          error: "audit_not_found",
          message: "Audit run not found",
        });
        return;
      }

      if (auditRun.status !== "completed") {
        res.status(409).json({
          error: "audit_not_completed",
          message: "Security reports can only be exported for completed audits",
        });
        return;
      }

      const findings = await listFindingsByAuditRunForUser(
        deps.db,
        auditRun.id,
        req.user!.id,
      );
      const breakdown = summarizeFindingSeverities(findings);
      const categoryBreakdown = summarizeFindingsByCategory(findings);
      const scoreProjection = computeAuditScoreProjection(findings);
      const filename = buildReportFilename(auditRun, format);

      try {
        await recordAuditLog(deps.db, {
          actorUserId: req.user!.id,
          action: "report.exported",
          resourceType: "audit_run",
          resourceId: auditRun.id,
          metadata: {
            repositoryId: auditRun.repositoryId,
            format,
          },
        });
      } catch {
        // Do not block report download if auxiliary audit log insertion fails.
      }

      res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
      res.setHeader("Cache-Control", "no-store");

      if (format === "pdf") {
        const pdfBuffer = buildAuditPdfReport({
          auditRun,
          findings,
          breakdown,
          categoryBreakdown,
          scoreProjection,
        });
        res.setHeader("Content-Type", "application/pdf");
        res.status(200).send(pdfBuffer);
        return;
      }

      const markdown = formatAuditMarkdownReport({
        auditRun,
        findings,
        breakdown,
        categoryBreakdown,
        scoreProjection,
      });
      res.setHeader("Content-Type", "text/markdown; charset=utf-8");
      res.status(200).send(markdown);
    } catch (err) {
      if (isInvalidUuidDatabaseError(err)) {
        sendInvalidId(res);
        return;
      }
      next(err);
    }
  };

  router.get("/audits/:auditId/report", ...routeMiddleware, handleExportAuditReport);
  router.get("/scans/:id/report", ...routeMiddleware, handleExportAuditReport);

  router.patch(
    "/findings/:findingId",
    ...routeMiddleware,
    async (req: AuthenticatedRequest, res, next) => {
      if (!requireDatabase(deps, res)) {
        return;
      }

      const parsedFindingId = resourceIdSchema.safeParse(req.params.findingId);
      if (!parsedFindingId.success) {
        sendInvalidId(res);
        return;
      }

      const parsedBody = updateFindingStatusBodySchema.safeParse(req.body);
      if (!parsedBody.success) {
        res.status(400).json({
          error: "invalid_request",
          message: parsedBody.error.issues[0]?.message ?? "Invalid finding status",
        });
        return;
      }

      try {
        const finding = await updateFindingStatusForUser(
          deps.db,
          parsedFindingId.data,
          req.user!.id,
          parsedBody.data.status,
        );
        if (!finding) {
          res.status(404).json({
            error: "finding_not_found",
            message: "Finding not found",
          });
          return;
        }

        try {
          await recordAuditLog(deps.db, {
            actorUserId: req.user!.id,
            action: "finding.status_updated",
            resourceType: "finding",
            resourceId: finding.id,
            metadata: {
              auditRunId: finding.auditRunId,
              status: finding.status,
            },
          });
        } catch {
          // Keep committed triage update intact if audit log insertion fails.
        }

        res.status(200).json({ finding });
      } catch (err) {
        if (isInvalidUuidDatabaseError(err)) {
          sendInvalidId(res);
          return;
        }
        next(err);
      }
    },
  );

  return router;
}
