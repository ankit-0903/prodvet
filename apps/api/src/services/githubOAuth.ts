import { z } from "zod";
import type { Env } from "../config/env.js";

export interface GitHubProfile {
  githubId: number;
  username: string;
  email: string | null;
  avatarUrl: string | null;
}

export interface GitHubOAuthClient {
  buildAuthorizeUrl(state: string): string;
  exchangeCodeForToken(code: string): Promise<string>;
  fetchUserProfile(accessToken: string): Promise<GitHubProfile>;
}

const tokenResponseSchema = z.object({
  access_token: z.string().min(1),
});

const githubUserSchema = z.object({
  id: z.number().int().positive(),
  login: z.string().min(1),
  email: z.string().email().nullable().optional(),
  avatar_url: z.string().url().nullable().optional(),
});

const githubEmailsSchema = z.array(
  z.object({
    email: z.string().email(),
    primary: z.boolean(),
    verified: z.boolean(),
  }),
);

/**
 * Create a GitHub OAuth REST client backed by native fetch.
 */
export function createGitHubOAuthClient(env: Env): GitHubOAuthClient {
  return {
    buildAuthorizeUrl(state: string): string {
      const url = new URL("https://github.com/login/oauth/authorize");
      url.searchParams.set("client_id", env.GITHUB_CLIENT_ID);
      url.searchParams.set("redirect_uri", env.GITHUB_CALLBACK_URL);
      url.searchParams.set("scope", "read:user user:email repo");
      url.searchParams.set("state", state);
      return url.toString();
    },

    async exchangeCodeForToken(code: string): Promise<string> {
      const response = await fetch("https://github.com/login/oauth/access_token", {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          client_id: env.GITHUB_CLIENT_ID,
          client_secret: env.GITHUB_CLIENT_SECRET,
          code,
          redirect_uri: env.GITHUB_CALLBACK_URL,
        }),
      });

      if (!response.ok) {
        throw new Error(`GitHub token exchange failed (${response.status})`);
      }

      const payload = tokenResponseSchema.safeParse(await response.json());
      if (!payload.success) {
        throw new Error("GitHub token response did not contain access_token");
      }

      return payload.data.access_token;
    },

    async fetchUserProfile(accessToken: string): Promise<GitHubProfile> {
      const headers = {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${accessToken}`,
        "User-Agent": "prodvet-api",
      };

      const userResponse = await fetch("https://api.github.com/user", { headers });
      if (!userResponse.ok) {
        throw new Error(`GitHub user fetch failed (${userResponse.status})`);
      }

      const parsedUser = githubUserSchema.parse(await userResponse.json());
      let resolvedEmail = parsedUser.email ?? null;

      if (!resolvedEmail) {
        const emailsResponse = await fetch("https://api.github.com/user/emails", {
          headers,
        });
        if (emailsResponse.ok) {
          const emails = githubEmailsSchema.safeParse(await emailsResponse.json());
          if (emails.success) {
            const primaryVerified = emails.data.find((e) => e.primary && e.verified);
            const anyVerified = emails.data.find((e) => e.verified);
            resolvedEmail = primaryVerified?.email ?? anyVerified?.email ?? null;
          }
        }
      }

      return {
        githubId: parsedUser.id,
        username: parsedUser.login,
        email: resolvedEmail,
        avatarUrl: parsedUser.avatar_url ?? null,
      };
    },
  };
}
