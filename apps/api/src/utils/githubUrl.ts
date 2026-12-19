import { z } from "zod";

const GITHUB_OWNER_REGEX = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?$/;
const GITHUB_REPO_REGEX = /^[a-zA-Z0-9._-]+$/;
const BRANCH_NAME_REGEX = /^[a-zA-Z0-9._/-]{1,100}$/;

export interface ParsedGitHubRepo {
  owner: string;
  name: string;
  canonicalUrl: string;
}

/**
 * Parse and validate an HTTPS GitHub repository URL (`https://github.com/owner/repo`),
 * rejecting non-GitHub hosts, credentials in URLs, traversal segments, and extra subpaths.
 */
export function parseGitHubRepoUrl(rawUrl: string): ParsedGitHubRepo | null {
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.protocol !== "https:") {
    return null;
  }
  if (parsed.hostname.toLowerCase() !== "github.com") {
    return null;
  }
  if (parsed.username || parsed.password || parsed.port) {
    return null;
  }
  if (parsed.search || parsed.hash) {
    return null;
  }

  const segments = parsed.pathname.split("/").filter(Boolean);
  if (segments.length !== 2) {
    return null;
  }

  const owner = segments[0];
  const rawName = segments[1].replace(/\.git$/i, "");

  if (!GITHUB_OWNER_REGEX.test(owner)) {
    return null;
  }
  if (!GITHUB_REPO_REGEX.test(rawName) || rawName === "." || rawName === "..") {
    return null;
  }

  return {
    owner,
    name: rawName,
    canonicalUrl: `https://github.com/${owner}/${rawName}`,
  };
}

export const registerRepositoryBodySchema = z.object({
  githubRepoUrl: z
    .string()
    .trim()
    .min(1, "Repository URL is required")
    .max(300, "Repository URL is too long"),
  defaultBranch: z
    .string()
    .trim()
    .regex(BRANCH_NAME_REGEX, "Invalid branch name")
    .refine((val) => !val.includes("..") && !val.startsWith("/") && !val.endsWith("/"), {
      message: "Invalid branch name",
    })
    .optional(),
});
