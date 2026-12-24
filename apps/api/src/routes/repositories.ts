import { Router, type RequestHandler } from "express";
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
  listRepositoriesByUser,
  upsertRepository,
} from "../repositories/repositoriesRepo.js";
import { parseGitHubRepoUrl, registerRepositoryBodySchema } from "../utils/githubUrl.js";

export interface RepositoriesRouterDeps {
  db?: QueryExecutor;
  redis?: RedisExecutor;
  csrfProtection?: RequestHandler;
}

/**
 * Create Express router for listing and registering user-owned GitHub repositories.
 */
export function createRepositoriesRouter(
  env: Env,
  deps: RepositoriesRouterDeps = {},
): Router {
  const router = Router();
  const requireAuth = createRequireAuth(env.JWT_SECRET);
  const repoRateLimiter = createRateLimiter({
    redis: deps.redis,
    prefix: "prodvet:rl:repos:",
    windowMs: 15 * 60 * 1000,
    limit: 60,
    message: "Too many repository requests, please try again later.",
  });

  // Apply auth, CSRF, and rate limiting only to repository routes so nested
  // /api/repositories/:id/scans and /audits requests are not double-counted.
  const routeMiddleware: RequestHandler[] = deps.csrfProtection
    ? [requireAuth, deps.csrfProtection, repoRateLimiter]
    : [requireAuth, repoRateLimiter];

  router.get("/", ...routeMiddleware, async (req: AuthenticatedRequest, res, next) => {
    if (!deps.db) {
      res.status(503).json({
        error: "database_unconfigured",
        message: "Database is not configured",
      });
      return;
    }

    try {
      const repositories = await listRepositoriesByUser(deps.db, req.user!.id);
      res.status(200).json({ repositories });
    } catch (err) {
      next(err);
    }
  });

  router.post("/", ...routeMiddleware, async (req: AuthenticatedRequest, res, next) => {
    if (!deps.db) {
      res.status(503).json({
        error: "database_unconfigured",
        message: "Database is not configured",
      });
      return;
    }

    const parsedBody = registerRepositoryBodySchema.safeParse(req.body);
    if (!parsedBody.success) {
      res.status(400).json({
        error: "invalid_request",
        message: parsedBody.error.issues[0]?.message ?? "Invalid request body",
      });
      return;
    }

    const parsedRepo = parseGitHubRepoUrl(parsedBody.data.githubRepoUrl);
    if (!parsedRepo) {
      res.status(400).json({
        error: "invalid_github_url",
        message: "Provide a valid GitHub repository URL (https://github.com/owner/repo)",
      });
      return;
    }

    try {
      const repository = await upsertRepository(deps.db, {
        userId: req.user!.id,
        githubRepoUrl: parsedRepo.canonicalUrl,
        owner: parsedRepo.owner,
        name: parsedRepo.name,
        defaultBranch: parsedBody.data.defaultBranch,
      });

      try {
        await recordAuditLog(deps.db, {
          actorUserId: req.user!.id,
          action: "repository.registered",
          resourceType: "repository",
          resourceId: repository.id,
          metadata: {
            owner: repository.owner,
            name: repository.name,
            defaultBranch: repository.defaultBranch,
          },
        });
      } catch {
        // Keep committed repository registration intact if audit log insertion fails.
      }

      res.status(201).json({ repository });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
