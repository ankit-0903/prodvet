import { z } from "zod";

const GITHUB_OWNER_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$/;
const GITHUB_REPO_REGEX = /^[a-z0-9._-]+$/;
const BRANCH_CHAR_REGEX = /^[a-zA-Z0-9._/-]{1,100}$/;

export interface ParsedGitHubRepo {
  owner: string;
  name: string;
  canonicalUrl: string;
}

/**
 * Validate Git branch refname rules (rejects `..`, `//`, leading `-`, `.lock`, etc.).
 */
export function isValidGitBranchName(branch: string): boolean {
  if (!BRANCH_CHAR_REGEX.test(branch)) {
    return false;
  }
  if (
    branch.startsWith("/") ||
    branch.endsWith("/") ||
    branch.startsWith("-") ||
    branch.endsWith(".") ||
    branch.includes("//") ||
    branch.includes("..")
  ) {
    return false;
  }

  const segments = branch.split("/");
  return segments.every(
    (segment) =>
      segment.length > 0 &&
      segment !== "." &&
      !segment.startsWith(".") &&
      !segment.endsWith(".lock"),
  );
}

/**
 * Parse, normalize (lowercase owner/name), and validate an HTTPS GitHub repo URL,
 * checking raw path segments before URL normalization to reject traversal segments.
 */
export function parseGitHubRepoUrl(rawUrl: string): ParsedGitHubRepo | null {
  const trimmed = rawUrl.trim();
  const schemeMatch = /^https:\/\/([^/?#]+)(\/[^?#]*)?([?#].*)?$/i.exec(trimmed);
  if (!schemeMatch) {
    return null;
  }

  const rawPath = schemeMatch[2] ?? "";
  const rawSegments = rawPath.split("/").filter(Boolean);
  if (rawSegments.length !== 2) {
    return null;
  }

  for (const seg of rawSegments) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(seg);
    } catch {
      return null;
    }
    if (
      decoded === "." ||
      decoded === ".." ||
      decoded.includes("/") ||
      decoded.includes("\\")
    ) {
      return null;
    }
  }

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

  const owner = rawSegments[0].toLowerCase();
  const name = rawSegments[1].replace(/\.git$/i, "").toLowerCase();

  if (!GITHUB_OWNER_REGEX.test(owner)) {
    return null;
  }
  if (!GITHUB_REPO_REGEX.test(name) || name === "." || name === "..") {
    return null;
  }

  return {
    owner,
    name,
    canonicalUrl: `https://github.com/${owner}/${name}`,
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
    .refine(isValidGitBranchName, {
      message: "Invalid branch name",
    })
    .optional(),
});
