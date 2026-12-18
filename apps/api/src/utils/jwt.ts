import jwt from "jsonwebtoken";
import { z } from "zod";

export const SESSION_COOKIE_NAME = "prodvet_session";
export const OAUTH_STATE_COOKIE_NAME = "prodvet_oauth_state";
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days

const sessionPayloadSchema = z.object({
  sub: z.string().min(1),
  githubId: z.number().int().nullable(),
  username: z.string().min(1),
});

export interface SessionUser {
  id: string;
  githubId: number | null;
  username: string;
}

/**
 * Sign a short-lived HS256 JWT representing an authenticated user session.
 */
export function signSessionToken(
  user: SessionUser,
  secret: string,
  expiresInSeconds: number = SESSION_TTL_SECONDS,
): string {
  return jwt.sign(
    {
      sub: user.id,
      githubId: user.githubId,
      username: user.username,
    },
    secret,
    {
      algorithm: "HS256",
      expiresIn: expiresInSeconds,
    },
  );
}

/**
 * Verify and parse an HS256 JWT session token, returning null when invalid or expired.
 */
export function verifySessionToken(token: string, secret: string): SessionUser | null {
  try {
    const decoded = jwt.verify(token, secret, { algorithms: ["HS256"] });
    const parsed = sessionPayloadSchema.safeParse(decoded);
    if (!parsed.success) {
      return null;
    }

    return {
      id: parsed.data.sub,
      githubId: parsed.data.githubId,
      username: parsed.data.username,
    };
  } catch {
    return null;
  }
}
