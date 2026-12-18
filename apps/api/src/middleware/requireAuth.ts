import type { NextFunction, Request, RequestHandler, Response } from "express";
import {
  SESSION_COOKIE_NAME,
  verifySessionToken,
  type SessionUser,
} from "../utils/jwt.js";

export interface AuthenticatedRequest extends Request {
  user?: SessionUser;
}

/**
 * Extract and verify the session user from the request cookie without failing.
 */
export function getSessionUserFromRequest(
  req: Request,
  jwtSecret: string,
): SessionUser | null {
  const cookies = req.cookies as Record<string, unknown> | undefined;
  const rawToken = cookies?.[SESSION_COOKIE_NAME];
  if (typeof rawToken !== "string" || rawToken.length === 0) {
    return null;
  }
  return verifySessionToken(rawToken, jwtSecret);
}

/**
 * Express middleware that populates req.user when a valid session cookie is
 * present, without rejecting anonymous requests.
 */
export function createOptionalAuth(jwtSecret: string): RequestHandler {
  return (req: AuthenticatedRequest, _res: Response, next: NextFunction) => {
    if (!req.user) {
      const user = getSessionUserFromRequest(req, jwtSecret);
      if (user) {
        req.user = user;
      }
    }
    next();
  };
}

/**
 * Express middleware that rejects unauthenticated requests with 401.
 */
export function createRequireAuth(jwtSecret: string): RequestHandler {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    const user = req.user ?? getSessionUserFromRequest(req, jwtSecret);
    if (!user) {
      res.status(401).json({
        error: "unauthorized",
        message: "Authentication required",
      });
      return;
    }

    req.user = user;
    next();
  };
}
