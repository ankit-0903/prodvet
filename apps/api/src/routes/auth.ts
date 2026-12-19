import crypto from "node:crypto";
import { Router } from "express";
import { z } from "zod";
import type { Env } from "../config/env.js";
import type { QueryExecutor } from "../db/pool.js";
import type { RedisExecutor } from "../db/redis.js";
import { createRateLimiter } from "../middleware/rateLimit.js";
import {
  createOptionalAuth,
  createRequireAuth,
  getSessionUserFromRequest,
  type AuthenticatedRequest,
} from "../middleware/requireAuth.js";
import { recordAuditLog } from "../repositories/auditLogsRepo.js";
import { findUserById, upsertGitHubUser } from "../repositories/usersRepo.js";
import {
  createGitHubOAuthClient,
  type GitHubOAuthClient,
} from "../services/githubOAuth.js";
import { encryptSecret, safeEqual } from "../utils/crypto.js";
import {
  OAUTH_STATE_COOKIE_NAME,
  SESSION_COOKIE_NAME,
  signSessionToken,
} from "../utils/jwt.js";

const OAUTH_STATE_TTL_MS = 10 * 60 * 1000;
const SESSION_COOKIE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

const callbackQuerySchema = z.object({
  code: z.string().min(1),
  state: z.string().min(1),
});

export interface AuthRouterDeps {
  db?: QueryExecutor;
  redis?: RedisExecutor;
  githubOAuth?: GitHubOAuthClient;
}

/**
 * Create Express router for GitHub OAuth login, session lookup, and logout.
 */
export function createAuthRouter(env: Env, deps: AuthRouterDeps = {}): Router {
  const router = Router();
  const requireAuth = createRequireAuth(env.JWT_SECRET);
  const githubOAuth = deps.githubOAuth ?? createGitHubOAuthClient(env);

  const authRateLimiter = createRateLimiter({
    redis: deps.redis,
    prefix: "prodvet:rl:auth:",
    windowMs: 15 * 60 * 1000,
    limit: 60,
    message: "Too many authentication requests, please try again later.",
  });

  router.use(createOptionalAuth(env.JWT_SECRET));
  router.use(authRateLimiter);

  router.get("/github", (_req, res) => {
    if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET) {
      res.status(503).json({
        error: "oauth_unconfigured",
        message: "GitHub OAuth credentials are not configured",
      });
      return;
    }

    const state = crypto.randomBytes(24).toString("hex");
    res.cookie(OAUTH_STATE_COOKIE_NAME, state, {
      httpOnly: true,
      sameSite: "lax",
      secure: true,
      signed: true,
      path: "/",
      maxAge: OAUTH_STATE_TTL_MS,
    });
    res.redirect(githubOAuth.buildAuthorizeUrl(state));
  });

  router.get("/github/callback", async (req, res) => {
    if (!deps.db) {
      res.status(503).json({
        error: "database_unconfigured",
        message: "Database is not configured",
      });
      return;
    }

    const signedCookies = req.signedCookies as Record<string, unknown> | undefined;
    const expectedState = signedCookies?.[OAUTH_STATE_COOKIE_NAME];
    res.clearCookie(OAUTH_STATE_COOKIE_NAME, {
      httpOnly: true,
      sameSite: "lax",
      secure: true,
      signed: true,
      path: "/",
    });

    const parsedQuery = callbackQuerySchema.safeParse(req.query);
    if (!parsedQuery.success) {
      res.status(400).json({
        error: "invalid_oauth_callback",
        message: "Missing or malformed OAuth code or state",
      });
      return;
    }

    if (
      typeof expectedState !== "string" ||
      !safeEqual(expectedState, parsedQuery.data.state)
    ) {
      res.status(400).json({
        error: "invalid_oauth_state",
        message: "OAuth state mismatch or expired",
      });
      return;
    }

    try {
      const accessToken = await githubOAuth.exchangeCodeForToken(parsedQuery.data.code);
      const profile = await githubOAuth.fetchUserProfile(accessToken);
      const encryptedGithubToken = encryptSecret(accessToken, env.TOKEN_ENCRYPTION_KEY);

      const user = await upsertGitHubUser(deps.db, {
        githubId: profile.githubId,
        username: profile.username,
        email: profile.email,
        avatarUrl: profile.avatarUrl,
        encryptedGithubToken,
      });

      await recordAuditLog(deps.db, {
        actorUserId: user.id,
        action: "auth.login",
        resourceType: "user",
        resourceId: user.id,
        metadata: { provider: "github" },
      });

      const sessionJwt = signSessionToken(
        {
          id: user.id,
          githubId: user.githubId,
          username: user.username,
        },
        env.JWT_SECRET,
      );

      res.cookie(SESSION_COOKIE_NAME, sessionJwt, {
        httpOnly: true,
        sameSite: "lax",
        secure: true,
        path: "/",
        maxAge: SESSION_COOKIE_TTL_MS,
      });
      res.redirect(`${env.APP_WEB_URL.replace(/\/+$/, "")}/dashboard`);
    } catch {
      res.status(502).json({
        error: "oauth_exchange_failed",
        message: "Unable to complete GitHub authentication",
      });
    }
  });

  router.get("/me", requireAuth, async (req: AuthenticatedRequest, res, next) => {
    if (!deps.db) {
      res.status(503).json({
        error: "database_unconfigured",
        message: "Database is not configured",
      });
      return;
    }

    try {
      const user = await findUserById(deps.db, req.user!.id);
      if (!user) {
        res.status(401).json({
          error: "unauthorized",
          message: "Session user no longer exists",
        });
        return;
      }

      res.status(200).json({
        user: {
          id: user.id,
          githubId: user.githubId,
          username: user.username,
          email: user.email,
          avatarUrl: user.avatarUrl,
          createdAt: user.createdAt,
        },
      });
    } catch (err) {
      next(err);
    }
  });

  router.post("/logout", async (req, res) => {
    const sessionUser = getSessionUserFromRequest(req, env.JWT_SECRET);

    res.clearCookie(SESSION_COOKIE_NAME, {
      httpOnly: true,
      sameSite: "lax",
      secure: true,
      path: "/",
    });

    if (sessionUser && deps.db) {
      try {
        await recordAuditLog(deps.db, {
          actorUserId: sessionUser.id,
          action: "auth.logout",
          resourceType: "user",
          resourceId: sessionUser.id,
        });
      } catch {
        // Logout must still succeed and clear the session cookie if audit logging fails.
      }
    }

    res.status(200).json({ ok: true });
  });

  return router;
}
